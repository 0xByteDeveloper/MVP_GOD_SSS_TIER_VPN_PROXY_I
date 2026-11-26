// ============================================================================
//  MVP_TEST — IP DOĞRULAMA TEST ARACI — src/main.cpp
//
//  "Hangi IP'den çıkıyorum?" sorusunu 6 BAĞIMSIZ yöntemle yanıtlar:
//   [1] self-test   — WinHTTP/DNS/TLS sağlık kontrolü
//   [2] direkt IP   — 6 ayrı siteden çapraz doğrulama + konum/ISP
//   [3] proxy IP    — HTTP proxy arkasından çıkış IP'si
//   [4] SOCKS5       — elle yazılmış SOCKS5 istemcisi (RFC 1928)
//   [5] süreç takibi — süreç adı/PID → TCP/UDP bağlantıları, nereden çıkıyor
//   [6] ana uygulama — MVP_GOD_SSS_TIER kutuları + canlı çıkış IP'leri
//
//  Saf C++17 — 3. parti kütüphane YOK (WinHTTP + IP Helper + WinSock)
//  Kullanım:  Test.exe            → interaktif menü
//             Test.exe --direct   → direkt IP raporu
//             Test.exe --socks5 127.0.0.1:9050   → kutu çıkış IP'si
//             Test.exe --proc metin2client.exe   → süreç bağlantı analizi
//             Test.exe --app      → kutular + canlı çıkış IP'leri
//             Test.exe --all      → tam rapor
// ============================================================================
#include "conio.h"
#include "netx.h"
#include "procmon.h"
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <string>
#include <vector>
#include <map>
#include <algorithm>
#include <thread>
#include <chrono>

#ifdef _WIN32
#  define WIN32_LEAN_AND_MEAN 1
#  include <winsock2.h>
#  include <windows.h>
#else
#  include <unistd.h>
#  include <sys/utsname.h>
#endif

using namespace tc;

static const wchar_t* W_VER = L"v1.0";
static const char*  APP_HOST = "127.0.0.1";
static const int    APP_PORT = 7787;

// ---- küçük yardımcılar ------------------------------------------------------
static std::wstring w(const std::string& s) { return to_wide(s); }
static std::string  n(const std::wstring& s) { return to_utf8(s); }

static std::string trim_ip(std::string s) {
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' ||
                          s.back() == ' ' || s.back() == '"'))
        s.pop_back();
    while (!s.empty() && s.front() == ' ') s.erase(s.begin());
    return s;
}

static void header(const std::wstring& t) {
    line();
    color(11);  line(L"═ " + t + L" " + std::wstring(60 > t.size() + 3 ?
               60 - t.size() - 3 : 1, L'═'));
    color(7);
}

static void ok_line(const std::wstring& s)   { color(10); out(L"  [OK]   "); color(7); line(s); }
static void err_line(const std::wstring& s)  { color(12); out(L"  [HATA]  "); color(7); line(s); }
static void info_line(const std::wstring& s) { color(14); out(L"  [BİLGİ] "); color(7); line(s); }
static void warn_line(const std::wstring& s) { color(14); out(L"  [DİKKAT] "); color(7); line(s); }

// ip-api geo özetini yaz (body JSON)
static void show_geo(const std::string& body, int indent = 6) {
    std::wstring pre(indent, L' ');
    std::string ip    = nx::jstr(body, "query");
    std::string cc    = nx::jstr(body, "countryCode");
    std::string cntry = nx::jstr(body, "country");
    std::string city  = nx::jstr(body, "city");
    std::string isp   = nx::jstr(body, "isp");
    std::string org   = nx::jstr(body, "org");
    std::string as_   = nx::jstr(body, "as");
    std::string rev   = nx::jstr(body, "reverse");
    if (!ip.empty())    line(pre + L"IP      : " + w(ip));
    if (!cc.empty())    line(pre + L"Konum   : " + w(city) + L", " + w(cntry) +
                                 L"  (" + w(cc) + L")");
    if (!isp.empty())   line(pre + L"ISP     : " + w(isp));
    if (!org.empty())   line(pre + L"Org     : " + w(org));
    if (!as_.empty())   line(pre + L"AS      : " + w(as_));
    if (!rev.empty())  line(pre + L"Ters DNS: " + w(rev));
    if (nx::jboolv(body, "proxy"))   warn_line(L"bu IP 'proxy' olarak işaretlenmiş (ip-api)");
    if (nx::jboolv(body, "hosting")) warn_line(L"bu IP 'hosting/datacenter' IP'si (VPN/proxy sunucusu)");
}

// ---- [6] kutu taraması için --------------------------------------------------
struct Box {
    int         id = 0;
    int         port = 0;
    std::string label, provider, country, status, exit_ip, enc;
};
static std::vector<Box> fetch_boxes(bool& app_up, std::string& raw) {
    std::vector<Box> out;
    app_up = false;
    nx::HttpReq r;
    r.host = APP_HOST; r.port = APP_PORT; r.path = "/api/instances";
    r.timeout_s = 4;
    nx::HttpResp resp = nx::http_get(r);
    if (resp.status != 200 || resp.body.empty()) return out;
    app_up = true;
    raw = resp.body;
    // "instances" dizisi içindeki en-üst düzey nesneleri ayıkla
    size_t p = raw.find("\"instances\"");
    if (p == std::string::npos) return out;
    p = raw.find('[', p);
    if (p == std::string::npos) return out;
    int depth = 0;
    size_t start = std::string::npos;
    for (size_t i = p; i < raw.size(); i++) {
        if (raw[i] == '{') { if (depth == 0) start = i; depth++; }
        else if (raw[i] == '}') {
            depth--;
            if (depth == 0 && start != std::string::npos) {
                std::string obj = raw.substr(start, i - start + 1);
                Box b;
                b.id     = atoi(nx::jnum(obj, "id").c_str());
                b.port   = atoi(nx::jnum(obj, "port").c_str());
                b.label  = nx::jstr(obj, "label");
                b.provider = nx::jstr(obj, "provider");
                b.country  = nx::jstr(obj, "country");
                b.status   = nx::jstr(obj, "status");
                b.exit_ip  = nx::jstr(obj, "exit_ip");
                b.enc      = nx::jstr(obj, "enc_mode");
                if (b.port > 0) out.push_back(b);
                start = std::string::npos;
            }
        } else if (raw[i] == ']' && depth == 0 && start == std::string::npos)
            break;
    }
    return out;
}

// ============================================================================
//  [1] SELF-TEST
// ============================================================================
static void selftest() {
    header(L"[1] SELF-TEST — bileşen kontrolü");
    line(L"  Araç kendi içini kontrol eder: ağ yığını, DNS, TLS, HTTP, ana uygulama.");
    line();
#ifdef _WIN32
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) == 0) ok_line(L"Winsock başlatma");
    else err_line(L"Winsock başlatılamadı");
#else
    ok_line(L"BSD yuvaları hazır (Linux ikizi)");
#endif
    // DNS
    {
        double ms; std::string err;
        auto ips = nx::dns_resolve("api.ipify.org", ms, err);
        if (!ips.empty()) {
            std::wstring ipsw;
            for (auto& ip : ips) { if (!ipsw.empty()) ipsw += L", "; ipsw += w(ip); }
            ok_line(L"DNS çözümleme — api.ipify.org → " + ipsw +
                    L"  (" + w(std::to_string((int)ms)) + L" ms)");
        } else err_line(L"DNS çözümleme — " + w(err));
    }
    // HTTPS
    {
        nx::HttpReq r; r.host = "api.ipify.org"; r.path = "/";
        r.tls = true; r.timeout_s = 12;
        auto resp = nx::http_get(r);
        if (resp.status == 200)
            ok_line(L"HTTPS (TLS) — api.ipify.org 200 OK  (" +
                    w(std::to_string((int)resp.ms)) + L" ms)");
        else err_line(L"HTTPS — " + w(resp.err) + L" (durum " +
                    w(std::to_string(resp.status)) + L")");
    }
    // HTTP + geo
    {
        nx::HttpReq r; r.host = "ip-api.com";
        r.path = "/json/?fields=status,query,country,countryCode,city,isp,org,as";
        r.timeout_s = 10;
        auto resp = nx::http_get(r);
        if (resp.status == 200 && resp.body.find("\"query\"") != std::string::npos)
            ok_line(L"HTTP + JSON — ip-api.com 200 OK  (" +
                    w(std::to_string((int)resp.ms)) + L" ms)");
        else err_line(L"HTTP — ip-api.com yanıt yok (" + w(resp.err) + L")");
    }
    // ana uygulama
    {
        bool up; std::string raw;
        fetch_boxes(up, raw);
        if (up) ok_line(L"Ana uygulama — 127.0.0.1:7787 çalışıyor");
        else info_line(L"Ana uygulama kapalı (normal — MVP_GOD_SSS_TIER.exe serve 7787)");
    }
    // sistem bilgisi
    {
        line();
        info_line(L"Sistem:");
#ifdef _WIN32
        OSVERSIONINFOW vi; memset(&vi, 0, sizeof vi); vi.dwOSVersionInfoSize = sizeof vi;
        HMODULE nt = GetModuleHandleW(L"ntdll.dll");
        if (nt) {
            typedef LONG (WINAPI *RtlGetVersionFn)(OSVERSIONINFOW*);
            RtlGetVersionFn rtl = (RtlGetVersionFn)GetProcAddress(nt, "RtlGetVersion");
            if (rtl && rtl(&vi) == 0)
                line(w("    Windows ") + w(std::to_string(vi.dwMajorVersion)) + L"." +
                     w(std::to_string(vi.dwMinorVersion)) + L"." +
                     w(std::to_string(vi.dwBuildNumber)));
        }
        char pc[64] = {0}, user[64] = {0};
        DWORD sz = sizeof pc; GetComputerNameA(pc, &sz);
        sz = sizeof user; GetUserNameA(user, &sz);
        line(L"    Bilgisayar: " + w(pc) + L"   Kullanıcı: " + w(user));
#else
        struct utsname u;
        if (uname(&u) == 0)
            line(L"    " + w(u.sysname) + L" " + w(u.release) + L" (" + w(u.machine) + L")");
#endif
    }
    line();
}

// ============================================================================
//  [2] DİREKT IP — 6 site çapraz doğrulaması
// ============================================================================
struct DirectResult {
    bool   ok = false;
    int    hits = 0;
    std::string ip;              // uzlaşılan IP
    std::string geo_body;        // ip-api JSON
};

static DirectResult direct_ip() {
    header(L"[2] DİREKT IP — 6 bağımsız kaynaktan çapraz doğrulama");
    line(L"  Proxy/VPN KAPALI yol: makinenin GERÇEK dış IP'si. Tüm siteler aynı IP'yi");
    line(L"  söylüyorsa sonuç kesindir (tek siteye güvenilmez).");
    line();
    struct Site { const char* host; const char* path; bool tls;
                  const char* ad; int mode; };   // 0=düz IP, 1=ip-api geo, 2=ipinfo
    static const Site sites[] = {
        {"api.ipify.org",         "/",     true,  "api.ipify.org",        0},
        {"ifconfig.me",           "/ip",   true,  "ifconfig.me",          0},
        {"checkip.amazonaws.com", "/",     true,  "checkip.amazonaws.com",0},
        {"icanhazip.com",         "/",     true,  "icanhazip.com",       0},
        {"ip-api.com", "/json/?fields=status,message,query,country,countryCode,"
                       "city,isp,org,as,proxy,hosting,reverse", false, "ip-api.com (HTTP+geo)", 1},
        {"ipinfo.io",             "/json", true,  "ipinfo.io",            2},
    };
    DirectResult res;
    std::vector<std::string> votes;
    for (auto& s : sites) {
        nx::HttpReq r;
        r.host = s.host; r.path = s.path; r.tls = s.tls; r.timeout_s = 12;
    for (int try_i = 0; try_i < 2; try_i++) {          // 1 kez otomatik yeniden dene
        nx::HttpResp resp = nx::http_get(r);
        std::string det = (resp.status > 0 ?
                           "HTTP " + std::to_string(resp.status) : resp.err);
        std::string ip;
        if (resp.status == 200) {
            if (s.mode == 0) ip = trim_ip(resp.body);
            else if (s.mode == 1) ip = nx::jstr(resp.body, "query");
            else ip = nx::jstr(resp.body, "ip");
        }
        bool valid = !ip.empty() && ip.size() <= 45 &&
                     ip.find_first_not_of("0123456789.:abcdefABCDEF") ==
                     std::string::npos;
        if (valid || try_i == 1) {
            std::wstring pad = w(s.ad);
            int fill = 26 - (int)pad.size();
            if (fill < 1) fill = 1;
            pad += std::wstring(fill, L'.') + L" ";
            if (valid) {
                votes.push_back(ip);
                res.hits++;
                if (s.mode == 1) res.geo_body = resp.body;
                color(10); out(L"  [OK]   " + pad); color(7);
                line(w(ip) + L"   (" + w(std::to_string((int)resp.ms)) + L" ms)");
            } else {
                color(12); out(L"  [HATA] " + pad); color(7);
                line(w(det) + L"   (" + w(std::to_string((int)resp.ms)) + L" ms)");
            }
            break;
        }
        // başarısız ilk deneme → 500ms sonra tek seferlik yeniden dene
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }
    }
    line();
    if (res.hits > 0) {
        // uzlaşı: en çok tekrar eden IP
        std::sort(votes.begin(), votes.end());
        std::string best; int bestn = 0;
        for (size_t i = 0; i < votes.size(); ) {
            size_t j = i;
            while (j < votes.size() && votes[j] == votes[i]) j++;
            if ((int)(j - i) > bestn) { bestn = (int)(j - i); best = votes[i]; }
            i = j;
        }
        res.ip = best;
        res.ok = true;
        if (bestn == res.hits) {
            ok_line(L"TUTARLI — " + w(std::to_string(res.hits)) +
                    L"/" + w(std::to_string(res.hits)) +
                    L" kaynak aynı IP'yi raporladı: " + w(best));
        } else {
            warn_line(L"KISMEN TUTARLI — " + w(std::to_string(bestn)) + L"/" +
                    w(std::to_string(res.hits)) + L" kaynak şu IP'yi söylüyor: " +
                    w(best) + L" (diğerleri farklı IP gördü → DNS/CDN farkı olabilir)");
        }
        if (!res.geo_body.empty()) {
            line();
            color(11); line(L"  Konum / kimlik (ip-api.com):"); color(7);
            show_geo(res.geo_body);
        }
    } else {
        err_line(L"Hiçbir site yanıt vermedi — ağ tamamen kapalı olabilir");
    }
    line();
    return res;
}

// ============================================================================
//  [3] PROXY IP (HTTP proxy)
// ============================================================================
static std::string strip_addr(std::string a) {
    if (a.rfind("http://", 0) == 0) a = a.substr(7);
    if (a.rfind("https://", 0) == 0) a = a.substr(8);
    if (a.rfind("socks5://", 0) == 0) a = a.substr(9);
    if (a.rfind("socks://", 0) == 0) a = a.substr(8);
    while (!a.empty() && (a.back() == '/' || a.back() == ' ')) a.pop_back();
    while (!a.empty() && a.front() == ' ') a.erase(a.begin());
    return a;
}

static void proxy_ip_test(const std::string& addr_in) {
    header(L"[3] PROXY IP — HTTP proxy arkasından çıkış");
    std::string addr = strip_addr(addr_in);
    if (addr.find(':') == std::string::npos) {
        err_line(L"Biçim: ip:port  (örn. 127.0.0.1:9050 ya da 1.2.3.4:8080)");
        line();
        return;
    }
    line(L"  Proxy: " + w(addr) + L"  —  istekler BU proxy'den geçecek.");
    line();
    // 1) proxy üzerinden ip-api (http)
    nx::HttpReq r;
    r.host = "ip-api.com";
    r.path = "/json/?fields=status,message,query,country,countryCode,city,isp,org,as,"
             "proxy,hosting,reverse";
    r.proxy = addr; r.timeout_s = 15;
    nx::HttpResp resp = nx::http_get(r);
    std::string exit_ip;
    if (resp.status == 200) {
        exit_ip = nx::jstr(resp.body, "query");
        ok_line(L"Proxy yolu açık — çıkış IP: " + w(exit_ip) +
                L"  (" + w(std::to_string((int)resp.ms)) + L" ms)");
    } else {
        err_line(L"Proxy yolu çalışmadı: " + w(resp.err.empty() ?
                ("HTTP " + std::to_string(resp.status)) : resp.err));
    }
    // 2) https hedef (CONNECT tüneli) — Windows WinHTTP'ta otomatik
    {
        nx::HttpReq r2; r2.host = "api.ipify.org"; r2.path = "/";
        r2.tls = true; r2.proxy = addr; r2.timeout_s = 15;
        auto resp2 = nx::http_get(r2);
        if (resp2.status == 200) {
            std::string ip2 = trim_ip(resp2.body);
            ok_line(L"HTTPS tüneli (CONNECT) — api.ipify.org: " + w(ip2) +
                    L"  (" + w(std::to_string((int)resp2.ms)) + L" ms)");
            if (!exit_ip.empty() && !ip2.empty())
                if (ip2 != exit_ip)
                    warn_line(L"HTTPS/HTTP çıkışları FARKLI — proxy iki protokolü ayrı yoldan çıkartıyor olabilir");
        } else {
            warn_line(L"HTTPS tüneli (CONNECT) yok: " + w(resp2.err.empty() ?
                    ("HTTP " + std::to_string(resp2.status)) : resp2.err) +
                    L" — bazı proxy'ler yalnız 80'e izin verir");
        }
    }
    // 3) direkt karşılaştırma
    if (!exit_ip.empty()) {
        line();
        nx::HttpReq r3; r3.host = "api.ipify.org"; r3.path = "/";
        r3.tls = true; r3.timeout_s = 12;
        auto d = nx::http_get(r3);
        if (d.status == 200) {
            std::string dip = trim_ip(d.body);
            if (dip != exit_ip) {
                ok_line(L"IP DEĞİŞTİ — direkt: " + w(dip) + L"  →  proxy: " +
                        w(exit_ip) + L"   (proxy işliyor)");
            } else {
                warn_line(L"IP AYNI — proxy'ye rağmen çıkış senin IP'n: proxy devrede olmayabilir");
            }
        }
        if (!resp.body.empty() && resp.status == 200) {
            color(11); line(L"  Proxy çıkışı kimliği (ip-api.com):"); color(7);
            show_geo(resp.body);
        }
    }
    line();
}

// ============================================================================
//  [4] SOCKS5 testi
// ============================================================================
static void socks5_test(const std::string& addr_in) {
    header(L"[4] SOCKS5 — elle yazılmış istemci (adım adım iz)");
    std::string addr = strip_addr(addr_in);
    size_t c = addr.rfind(':');
    if (c == std::string::npos) {
        err_line(L"Biçim: ip:port  (örn. 127.0.0.1:9050 — kutu portu da olur)");
        line();
        return;
    }
    std::string host = addr.substr(0, c);
    int port = atoi(addr.substr(c + 1).c_str());
    line(L"  SOCKS5 sunucu: " + w(host) + L":" + w(std::to_string(port)));
    line(L"  Adımlar: TCP → yöntem seçimi → CONNECT → HTTP GET → ip-api.com");
    line();
    nx::Socks5Out out = nx::socks5_exit_ip(host, port, 20);
    for (auto& s : out.steps) line(w(s));
    if (out.ok) {
        line();
        ok_line(L"ÇIKIŞ IP: " + w(nx::jstr(out.body, "query")));
        color(11); line(L"  Çıkış kimliği (ip-api.com):"); color(7);
        show_geo(out.body);
    } else {
        line();
        err_line(L"SOCKS5 akışı tamamlanamadı: " + w(out.err));
    }
    line();
}

// ============================================================================
//  [5] SÜREÇ IP TAKİBİ (metin2client.exe, brave.exe, chrome, PID ...)
// ============================================================================
static void proc_track(const std::string& ad) {
    header(L"[5] SÜREÇ TAKİBİ — hangi süreç nereden çıkıyor?");
    if (ad.empty()) {
        info_line(L"Süreç adı veya PID gir: metin2client.exe | brave.exe | chrome | 1234");
        std::wstring q = ask(L"  Süreç adı / PID: ");
        if (q.empty()) { line(); return; }
        return proc_track(n(q));
    }
    // kutu portları (ana uygulama açıksa)
    bool app_up; std::string raw;
    auto boxes = fetch_boxes(app_up, raw);
    std::map<int, Box> port2box;
    for (auto& b : boxes) port2box[b.port] = b;

    auto hits = pm::find_processes(ad);
    if (hits.empty()) {
        err_line(L"'" + w(ad) + L"' adında çalışan süreç YOK");
        line();
        return;
    }
    ok_line(L"ÇALIŞAN süreçler bulundu — OTO-YAKALA MOD 2 ruhu: adı taşıyan TÜM örnekler:");
    for (auto& h : hits) {
        line();
        color(11); line(L"  ── " + w(h.name) + L"  (PID " +
                        w(std::to_string(h.pid)) + L") ──────────────────────"); color(7);
        if (!h.path.empty()) line(L"     yol: " + w(h.path));
        auto tcps = pm::tcp_table();
        int shown = 0, kutu = 0, dis = 0;
        std::vector<std::string> localips;
        line(L"     TCP bağlantıları:");
        for (auto& c : tcps) {
            if (c.pid != h.pid) continue;
            if (c.state == "TIME_WAIT" || c.state == "CLOSED") continue;
            shown++;
            std::string where;
            if (c.state == "LISTEN") {
                where = "← DİNLER (gelen bağlantı bekliyor)";
            } else if (c.remote_ip == "127.0.0.1") {
                auto it = port2box.find(c.remote_port);
                if (it != port2box.end()) {
                    kutu++;
                    where = "→ KUTU " + it->second.label + " (" +
                             it->second.provider + "/" + it->second.country +
                             ", 127.0.0.1:" + std::to_string(it->second.port) + ")";
                } else {
                    auto lp = pm::listener_pids(c.remote_port);
                    where = "→ YEREL ";
                    if (!lp.empty())
                        where += pm::pid_name(lp[0]) + " (dinliyor 127.0.0.1:" +
                                 std::to_string(c.remote_port) + ")";
                }
            } else {
                dis++;
                where = "→ DIŞ hedef";
            }
            localips.push_back(c.local_ip);
            line(L"       " + w(c.local_ip + ":" + std::to_string(c.local_port)) +
                 L" ── " + w(c.remote_ip + ":" + std::to_string(c.remote_port)) +
                 L"   [" + w(c.state) + L"]  " + w(where));
        }
        if (shown == 0) line(L"       (şu an TCP bağlantısı yok)");
        auto udps = pm::udp_table();
        int ushown = 0;
        for (auto& u : udps) if (u.pid == h.pid) {
            if (ushown == 0) line(L"     UDP uçları:");
            line(L"       " + w(u.local_ip + ":" + std::to_string(u.local_port)));
            ushown++;
        }
        line();
        // analiz
        if (shown > 0) {
            std::sort(localips.begin(), localips.end());
            localips.erase(std::unique(localips.begin(), localips.end()),
                           localips.end());
            std::wstring lip;
            for (auto& ip : localips) { if (!lip.empty()) lip += L", "; lip += w(ip); }
            info_line(L"ANALİZ — bu süreç " + w(std::to_string(shown)) +
                      L" TCP bağlantısı açık; yerel çıkış IP'n: " + lip);
            if (kutu > 0 && dis == 0)
                ok_line(L"→ TÜM trafik yerel KUTU dinleyicisine gidiyor — trafik kutudan çıkıyor ✔");
            else if (kutu > 0 && dis > 0)
                warn_line(L"→ KARIŞIK: " + w(std::to_string(kutu)) +
                          L" bağlantı kutuya, " + w(std::to_string(dis)) +
                          L" tanesi DİREKT dışarıya (proxy dışında kalan trafik var)");
            else if (dis > 0)
                info_line(L"→ Trafik doğrudan dış IP'lere gidiyor (kutu/proxy ARKASINDA DEĞİL)");
        }
    }
    line();
    info_line(L"Not: kutuya giden bağlantı = 127.0.0.1:<kutu portu>; kutunun çıkış IP'sini");
    info_line(L"      [6]'da ya da [4] SOCKS5 ile 127.0.0.1:<port> sorgulayarak doğrula.");
    line();
}

// ============================================================================
//  [6] ANA UYGULAMA KUTULARI
// ============================================================================
static void app_boxes() {
    header(L"[6] ANA UYGULAMA — MVP_GOD_SSS_TIER kutuları (127.0.0.1:7787)");
    bool up; std::string raw;
    auto boxes = fetch_boxes(up, raw);
    if (!up) {
        info_line(L"Ana uygulama çalışmıyor — kutu yok (normal: henüz açılmadıysa).");
        info_line(L"Açmak için: MVP_GOD_SSS_TIER.exe serve 7787  →  tarayıcı: http://127.0.0.1:7787/");
        line();
        return;
    }
    ok_line(L"Ana uygulama çalışıyor — /api/instances yanıt verdi");
    if (boxes.empty()) {
        info_line(L"Kutular: yok henüz (WebGUI'den 'yeni kutu' oluştur)");
        line();
        return;
    }
    ok_line(L"Kutular: " + w(std::to_string(boxes.size())) + L" adet — her kutu CANLI sorgulanıyor:");
    line();
    for (auto& b : boxes) {
        color(11);
        line(L"  ── kutu #" + w(std::to_string(b.id)) + L" '" + w(b.label) + L"'  " +
             w(b.provider) + L"/" + w(b.country) + L"  127.0.0.1:" +
             w(std::to_string(b.port)) + L"  [" + w(b.status) + L"] ──"); color(7);
        if (!b.exit_ip.empty())
            info_line(L"kayıtlı çıkış IP: " + w(b.exit_ip));
        if (b.provider == "vpngate") {
            info_line(L"VPN Gate kutusu — .ovpn modu (OpenVPN istemcisiyle); SOCKS5 sorgusu yok");
            line();
            continue;
        }
        // canlı SOCKS5 kontrolü (kutunun dinleyicisi SOCKS5 no-auth'tır)
        nx::Socks5Out out = nx::socks5_exit_ip("127.0.0.1", b.port, 25);
        if (out.ok) {
            std::string ip = nx::jstr(out.body, "query");
            ok_line(L"CANLI çıkış: " + w(ip) + L"  (" +
                    w(std::to_string((int)out.ms)) + L" ms, SOCKS5→ip-api)");
            std::string cc = nx::jstr(out.body, "countryCode");
            std::string city = nx::jstr(out.body, "city");
            std::string isp = nx::jstr(out.body, "isp");
            line(L"          konum: " + w(city + ", " + cc) + L"   ISP: " + w(isp));
            if (!b.exit_ip.empty() && b.exit_ip != ip)
                warn_line(L"kayıtlı ile canlı FARKLI (tünellenmiş oturum yenilenmiş)");
        } else {
            err_line(L"canlı sorgu başarısız: " + w(out.err));
            info_line(L"(kutu boşta olabilir — kutuya süreç bağlayınca tekrar dene)");
        }
        line();
    }
}

// ============================================================================
//  [7] TÜMÜ
// ============================================================================
static void full_report() {
    line();
    color(13); line(L"╔═══ TAM RAPOR — tüm doğrulamalar sırayla ═════════════════"); color(7);
    selftest();
    DirectResult d = direct_ip();
    app_boxes();
    color(13); line(L"╚═════ RAPOR SONU ═════════════════════════════════════════"); color(7);
    if (d.ok) {
        info_line(L"ÖZET: gerçek IP'n = " + w(d.ip) +
                  L" — doğrulama: " + w(std::to_string(d.hits)) + L" bağımsız kaynak");
    }
}

// ============================================================================
//  MENÜ
// ============================================================================
static void menu_screen() {
    auto boxrow = [](const std::wstring& l) {
        std::wstring t = L"  ║   " + l;
        while (t.size() < 65) t += L" ";
        t += L"║";
        return t;
    };
    color(13);
    line(L"");
    line(L"  ╔" + std::wstring(62, L'═') + L"╗");
    line(boxrow(L"MVP_TEST — IP DOĞRULAMA / TEST ARACI  " + std::wstring(W_VER)));
    line(boxrow(L"MVP_GOD_SSS_TIER için: saf C++17, 3. parti kütüphane yok"));
    line(L"  ╚" + std::wstring(62, L'═') + L"╝");
    color(7);
    line(L"");
    line(L"   Bu araç 6 BAĞIMSIZ yöntemle \"hangi IP'den çıkıyorum?\" sorusunu yanıtlar.");
    line(L"   Her sonuç ekrana VE 'Test_raporu_*.txt' dosyasına yazılır (kanıt).");
    line(L"");
    color(11); line(L"   [1] SELF-TEST ......... bileşen kontrolü (WinHTTP/DNS/TLS)"); color(7);
    line(L"   [2] DİREKT IP ........ 6 siteden çapraz doğrulama + konum/ISP");
    line(L"   [3] PROXY IP ......... HTTP proxy (ip:port) çıkış IP'si + kimlik");
    line(L"   [4] SOCKS5 ........... SOCKS5 proxy testi — adım adım iz");
    line(L"   [5] SÜREÇ TAKİBİ ..... süreç adı/PID: nereye bağlanıyor, kutuda mı");
    line(L"                        (metin2client.exe, brave.exe, chrome, PID...)");
    line(L"   [6] ANA UYGULAMA ..... MVP_GOD_SSS_TIER kutuları + canlı çıkış IP'leri");
    line(L"   [7] TÜMÜNÜ ÇALIŞTIR .. [1]+[2]+[6] tam rapor");
    color(12); line(L"   [0] ÇIKIŞ"); color(7);
    line(L"");
}

int main(int argc, char** argv) {
    tc::init();
    tc::report_open();
    tc::color(7);
    menu_screen();

    // komut satırı modu
    std::string mode;
    std::string arg;
    if (argc > 1) {
        std::string a = argv[1];
        if (a == "--selftest" || a == "--direct" || a == "--proxy" ||
            a == "--socks5" || a == "--proc" || a == "--app" || a == "--all") {
            mode = a.substr(2);
            if (argc > 2) arg = argv[2];
        } else if (a == "--help" || a == "-h") {
            line(L"Kullanım:");
            line(L"  Test.exe                interaktif menü");
            line(L"  Test.exe --direct       direkt IP + konum");
            line(L"  Test.exe --proxy IP:P    HTTP proxy testi");
            line(L"  Test.exe --socks5 IP:P   SOCKS5 testi (kutu portu: 127.0.0.1:P)");
            line(L"  Test.exe --proc AD       süreç takibi (metin2client.exe, PID)");
            line(L"  Test.exe --app           kutular + canlı çıkış IP'leri");
            line(L"  Test.exe --all           tam rapor");
            line(L"  Test.exe --selftest      bileşen kontrolü");
            return 0;
        }
    }

    if (!mode.empty()) {
        if (mode == "selftest") selftest();
        else if (mode == "direct") direct_ip();
        else if (mode == "proxy") proxy_ip_test(arg);
        else if (mode == "socks5") socks5_test(arg);
        else if (mode == "proc") proc_track(arg);
        else if (mode == "app") app_boxes();
        else if (mode == "all") full_report();
        info_line(L"Rapor dosyası: " + tc::report_file());
        return 0;
    }

    // interaktif
    while (true) {
        std::wstring s = ask(L"  Seçim [0-7]: ");
        line();
        if (s.empty() && tc::eof()) break;
        if (s == L"1") selftest();
        else if (s == L"2") direct_ip();
        else if (s == L"3") {
            std::wstring a = ask(L"  Proxy adresi (ip:port): ");
            if (!a.empty()) proxy_ip_test(n(a));
        }
        else if (s == L"4") {
            std::wstring a = ask(L"  SOCKS5 adresi (ip:port — kutu portları da olur): ");
            if (!a.empty()) socks5_test(n(a));
        }
        else if (s == L"5") proc_track("");
        else if (s == L"6") app_boxes();
        else if (s == L"7") full_report();
        else if (s == L"0") break;
        else if (!s.empty()) warn_line(L"geçersiz seçim");
        if (s != L"0") {
            ask(L"  (menüye dönmek için Enter)");
            line();
            menu_screen();
        }
    }
    color(10); line(L"  İyi testler — çıktı: " + tc::report_file()); color(7);
    return 0;
}
