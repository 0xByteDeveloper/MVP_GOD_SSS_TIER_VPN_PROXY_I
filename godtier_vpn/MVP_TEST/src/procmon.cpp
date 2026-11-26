// ============================================================================
//  MVP_TEST — IP DOĞRULAMA TEST ARACI — src/procmon.cpp
// ============================================================================
#include "procmon.h"
#include "conio.h"
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <cctype>

#ifdef _WIN32
#  define WIN32_LEAN_AND_MEAN 1
#  include <winsock2.h>
#  include <ws2tcpip.h>
#  include <windows.h>
#  include <iphlpapi.h>
#  include <tlhelp32.h>
#  pragma comment(lib, "ws2_32.lib")
#  pragma comment(lib, "iphlpapi.lib")
#else
#  include <dirent.h>
#  include <unistd.h>
#  include <algorithm>
#endif

namespace pm {

static std::string lower(std::string s) {
    for (auto& c : s) c = (char)tolower((unsigned char)c);
    return s;
}

#ifdef _WIN32
// ============================== Win32 (Windows exe) ==========================

std::vector<ProcEntry> list_processes() {
    std::vector<ProcEntry> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return out;
    PROCESSENTRY32W pe;
    memset(&pe, 0, sizeof pe);
    pe.dwSize = sizeof pe;
    if (Process32FirstW(snap, &pe)) {
        do {
            ProcEntry p;
            p.pid = (long)pe.th32ProcessID;
            p.name = tc::to_utf8(std::wstring(pe.szExeFile));
            // tam yol (erişilebilirse — izin gerektirenler boş kalır)
            HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                                    pe.th32ProcessID);
            if (h) {
                wchar_t path[1024]; DWORD sz = 1024;
                if (QueryFullProcessImageNameW(h, 0, path, &sz))
                    p.path = tc::to_utf8(std::wstring(path, sz));
                CloseHandle(h);
            }
            out.push_back(p);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return out;
}

std::vector<TcpRow> tcp_table() {
    std::vector<TcpRow> out;
    ULONG sz = 0;
    GetExtendedTcpTable(nullptr, &sz, FALSE, AF_INET,
                         TCP_TABLE_OWNER_PID_ALL, 0);
    std::vector<char> buf(sz ? sz : 1);
    if (GetExtendedTcpTable(buf.data(), &sz, FALSE, AF_INET,
                            TCP_TABLE_OWNER_PID_ALL, 0) != NO_ERROR)
        return out;
    MIB_TCPTABLE_OWNER_PID* t = (MIB_TCPTABLE_OWNER_PID*)buf.data();
    for (DWORD i = 0; i < t->dwNumEntries; i++) {
        MIB_TCPROW_OWNER_PID& r = t->table[i];
        static const char* states[] = {
            "?", "CLOSED", "LISTEN", "SYN_SENT", "SYN_RCVD", "ESTABLISHED",
            "FIN_WAIT1", "FIN_WAIT2", "CLOSE_WAIT", "CLOSING", "LAST_ACK",
            "TIME_WAIT", "DELETE_TCB"
        };
        TcpRow c;
        in_addr la, ra;
        la.S_un.S_addr = r.dwLocalAddr;
        ra.S_un.S_addr = r.dwRemoteAddr;
        c.local_ip   = inet_ntoa(la);
        c.remote_ip  = inet_ntoa(ra);
        c.local_port  = ntohs((u_short)r.dwLocalPort);
        c.remote_port = ntohs((u_short)r.dwRemotePort);
        c.state = (r.dwState <= 12) ? states[r.dwState] : "?";
        c.pid = (long)r.dwOwningPid;
        out.push_back(c);
    }
    return out;
}

std::vector<UdpRow> udp_table() {
    std::vector<UdpRow> out;
    ULONG sz = 0;
    GetExtendedUdpTable(nullptr, &sz, FALSE, AF_INET,
                         UDP_TABLE_OWNER_PID, 0);
    std::vector<char> buf(sz ? sz : 1);
    if (GetExtendedUdpTable(buf.data(), &sz, FALSE, AF_INET,
                            UDP_TABLE_OWNER_PID, 0) != NO_ERROR)
        return out;
    MIB_UDPTABLE_OWNER_PID* t = (MIB_UDPTABLE_OWNER_PID*)buf.data();
    for (DWORD i = 0; i < t->dwNumEntries; i++) {
        MIB_UDPROW_OWNER_PID& r = t->table[i];
        UdpRow u;
        in_addr la;
        la.S_un.S_addr = r.dwLocalAddr;
        u.local_ip = inet_ntoa(la);
        u.local_port = ntohs((u_short)r.dwLocalPort);
        u.pid = (long)r.dwOwningPid;
        out.push_back(u);
    }
    return out;
}

#else
// ============================== /proc (Linux ikiz) ===========================
static bool proc_read(const char* pfile, long pid,
                      char* out, size_t outsz) {
    char p[64];
    snprintf(p, sizeof p, "/proc/%ld/%s", pid, pfile);
    FILE* f = fopen(p, "r");
    if (!f) return false;
    size_t n = fread(out, 1, outsz - 1, f);
    fclose(f);
    out[n] = 0;
    return true;
}

std::vector<ProcEntry> list_processes() {
    std::vector<ProcEntry> out;
    DIR* d = opendir("/proc");
    if (!d) return out;
    struct dirent* de;
    while ((de = readdir(d)) != nullptr) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        long pid = atol(de->d_name);
        if (pid <= 0) continue;
        ProcEntry p;
        p.pid = pid;
        char stat[512];
        if (proc_read("stat", pid, stat, sizeof stat)) {
            char* p1 = strchr(stat, '(');
            char* p2 = strrchr(stat, ')');
            if (p1 && p2 && p2 > p1) {
                size_t n = (size_t)(p2 - p1 - 1);
                if (n > 60) n = 60;
                p.name.assign(p1 + 1, n);
            }
        }
        char cm[2048];
        if (proc_read("cmdline", pid, cm, sizeof cm)) {
            for (size_t k = 0; cm[k]; k++) if (cm[k] == 0) cm[k] = ' ';
            // cmdline ilk belirteç = tam yol (stat 15 kr. kısaltır)
            std::string c(cm);
            std::string first = c.substr(0, c.find(' '));
            if (!first.empty()) {
                p.path = first;
                size_t sl = first.rfind('/');
                if (sl != std::string::npos && sl + 1 < first.size())
                    p.name = first.substr(sl + 1);
            }
        }
        if (p.name.empty()) p.name = "pid:" + std::to_string(pid);
        out.push_back(p);
    }
    closedir(d);
    return out;
}

// /proc/net/tcp satırı: "sl local rem st ..." (hex, little-endian IPv4)
static void split_hex(const std::string& addr, std::string& ip, int& port) {
    size_t c = addr.rfind(':');
    if (c == std::string::npos) return;
    std::string h = addr.substr(0, c);
    port = (int)strtol(addr.substr(c + 1).c_str(), nullptr, 16);
    if (h.size() == 8) {
        unsigned v = (unsigned)strtoul(h.c_str(), nullptr, 16);
        char b[32];
        snprintf(b, sizeof b, "%u.%u.%u.%u", v & 0xFF, (v >> 8) & 0xFF,
                 (v >> 16) & 0xFF, (v >> 24) & 0xFF);
        ip = b;
    } else ip = "[v6]";
}

std::vector<TcpRow> tcp_table() {
    std::vector<TcpRow> out;
    // pid eşlemesi: inode -> pid
    std::string inode_pid;   // "inode pid" satırları
    DIR* d = opendir("/proc");
    if (d) {
        struct dirent* de;
        while ((de = readdir(d)) != nullptr) {
            if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
            long pid = atol(de->d_name);
            char fdp[64];
            snprintf(fdp, sizeof fdp, "/proc/%ld/fd", pid);
            DIR* fd = opendir(fdp);
            if (!fd) continue;
            struct dirent* fde;
            while ((fde = readdir(fd)) != nullptr) {
                if (fde->d_name[0] == '.') continue;
                char linkp[128];
                snprintf(linkp, sizeof linkp, "/proc/%ld/fd/%s", pid, fde->d_name);
                char target[256];
                ssize_t n = readlink(linkp, target, sizeof target - 1);
                if (n <= 0) continue;
                target[n] = 0;
                if (strncmp(target, "socket:[", 8) == 0) {
                    inode_pid += std::string(target + 8, n - 9) + " " +
                                 std::to_string(pid) + "\n";
                }
            }
            closedir(fd);
        }
        closedir(d);
    }
    FILE* f = fopen("/proc/net/tcp", "r");
    if (f) {
        char line[512];
        fgets(line, sizeof line, f);                       // başlık
        while (fgets(line, sizeof line, f)) {
            char lp[64], rp[64];
            unsigned long sl = 0, inode = 0;
            int st = 0;
            if (sscanf(line, "%lu: %63s %63s %X %*s %*s %*s %*s %*s %lu",
                       &sl, lp, rp, &st, &inode) < 5) continue;
            // Linux /proc/net/tcp durum kodları (net/tcp_states.h):
            // 1=ESTABLISHED 2=SYN_SENT 3=SYN_RECV 4=FIN_WAIT1 5=FIN_WAIT2
            // 6=TIME_WAIT 7=CLOSE 8=CLOSE_WAIT 9=LAST_ACK 10=LISTEN 11=CLOSING
            static const char* states[] = {
                "?", "ESTABLISHED", "SYN_SENT", "SYN_RECV", "FIN_WAIT1",
                "FIN_WAIT2", "TIME_WAIT", "CLOSE", "CLOSE_WAIT", "LAST_ACK",
                "LISTEN", "CLOSING"
            };
            TcpRow c;
            split_hex(lp, c.local_ip, c.local_port);
            split_hex(rp, c.remote_ip, c.remote_port);
            c.state = (st >= 1 && st <= 11) ? states[st] : "?";
            // inode → pid
            std::string key = std::to_string(inode) + " ";
            size_t pos = inode_pid.find(key);
            if (pos != std::string::npos) {
                size_t sp = pos + key.size();
                c.pid = atol(inode_pid.c_str() + sp);
            }
            out.push_back(c);
        }
        fclose(f);
    }
    return out;
}

std::vector<UdpRow> udp_table() {
    std::vector<UdpRow> out;
    // /proc/net/udp — sahiplik: /proc/<pid>/fd taraması (az kullanılır yol)
    std::vector<long> dummy;
    (void)dummy;
    return out;    // Linux ikizinde UDP tablosu Windows davranışını etkilemez
}

#endif

// ---- ortak yardımcılar -------------------------------------------------------
std::string pid_name(long pid) {
    for (auto& p : list_processes())
        if (p.pid == pid) return p.name;
    return "pid:" + std::to_string(pid);
}

std::vector<ProcEntry> find_processes(const std::string& ad_or_pid) {
    std::vector<ProcEntry> out;
    // yalnız rakamlar → PID
    bool digits = !ad_or_pid.empty();
    for (char c : ad_or_pid) if (!isdigit((unsigned char)c)) { digits = false; break; }
    auto all = list_processes();
    if (digits) {
        long pid = atol(ad_or_pid.c_str());
        for (auto& p : all) if (p.pid == pid) out.push_back(p);
        return out;
    }
    std::string q = lower(ad_or_pid);
    if (q.size() > 4 && q.compare(q.size() - 4, 4, ".exe") == 0)
        q = q.substr(0, q.size() - 4);
    // 1) tam ad eşleşmesi ("brave" → brave.exe)
    for (auto& p : all) {
        std::string n = lower(p.name);
        if (n.size() > 4 && n.compare(n.size() - 4, 4, ".exe") == 0)
            n = n.substr(0, n.size() - 4);
        if (n == q) out.push_back(p);
    }
    // 2) yoksa: içeren adlar ("chrome" → chrome.exe + chrome_crashpad_handler.exe)
    if (out.empty()) {
        for (auto& p : all) {
            std::string n = lower(p.name);
            if (n.find(q) != std::string::npos) out.push_back(p);
        }
    }
    return out;
}

std::vector<long> listener_pids(int port) {
    std::vector<long> out;
    for (auto& c : tcp_table())
        if (c.state == "LISTEN" && c.local_port == port &&
            std::find(out.begin(), out.end(), c.pid) == out.end())
            out.push_back(c.pid);
    return out;
}

} // namespace pm
