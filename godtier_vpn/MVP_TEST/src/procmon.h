// ============================================================================
//  MVP_TEST — IP DOĞRULAMA TEST ARACI — src/procmon.h
//  Süreç listesi + TCP/UDP bağlantı tabloları (hangi süreç nereye çıkıyor?)
//  Windows: Toolhelp32 + GetExtendedTcpTable/GetExtendedUdpTable (IP Helper)
//  Linux ikizi: /proc (sandbox gerçek testi)
// ============================================================================
#pragma once
#include <string>
#include <vector>

namespace pm {

struct ProcEntry {
    long        pid = 0;
    std::string name;      // "brave.exe" (küçük harf değil — ham)
    std::string path;      // tam yol (erişilebilirse)
};

struct TcpRow {
    std::string local_ip;
    int         local_port = 0;
    std::string remote_ip;
    int         remote_port = 0;
    std::string state;     // ESTABLISHED / LISTEN / SYN_SENT / CLOSE_WAIT ...
    long        pid = 0;
};

struct UdpRow {
    std::string local_ip;
    int         local_port = 0;
    long        pid = 0;
};

std::vector<ProcEntry>   list_processes();
std::vector<TcpRow>      tcp_table();
std::vector<UdpRow>      udp_table();

// eşleşen süreçler: ad ("brave.exe", "brave", "metin2client.exe") veya PID
// — ad verilirse O ADI TAŞIYAN TÜM ÖRNEKLER döner (OTO-YAKALA MOD 2 ruhu)
std::vector<ProcEntry>   find_processes(const std::string& ad_or_pid);

// bir TCP portunu dinleyen süreç(ler)
std::vector<long>        listener_pids(int port);

std::string              pid_name(long pid);

} // namespace pm
