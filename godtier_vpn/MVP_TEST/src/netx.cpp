// ============================================================================
//  MVP_TEST — IP DOĞRULAMA TEST ARACI — src/netx.cpp
// ============================================================================
#include "netx.h"
#include "conio.h"
#include <chrono>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <cmath>

#ifdef _WIN32
#  define WIN32_LEAN_AND_MEAN 1
#  include <winsock2.h>
#  include <ws2tcpip.h>
#  include <windows.h>
#  include <winhttp.h>
#  pragma comment(lib, "ws2_32.lib")
#  pragma comment(lib, "winhttp.lib")
#else
#  include <unistd.h>
#  include <fcntl.h>
#  include <netdb.h>
#  include <sys/socket.h>
#  include <sys/select.h>
#  include <sys/time.h>
#  include <netinet/in.h>
#  include <arpa/inet.h>
#  include <openssl/ssl.h>
#  include <openssl/err.h>
#endif

namespace nx {

double now_ms() {
    using namespace std::chrono;
    return (double)duration_cast<milliseconds>(
        steady_clock::now().time_since_epoch()).count();
}

// ---- mini JSON alan ayıklayıcı ----------------------------------------------
static size_t find_key(const std::string& j, const std::string& key) {
    std::string pat = "\"" + key + "\"";
    size_t p = 0;
    while ((p = j.find(pat, p)) != std::string::npos) {
        size_t q = p + pat.size();
        while (q < j.size() && (j[q] == ' ' || j[q] == '\t')) q++;
        if (q < j.size() && j[q] == ':') return q + 1;
        p += pat.size();
    }
    return std::string::npos;
}
std::string jstr(const std::string& j, const std::string& key) {
    size_t v = find_key(j, key);
    if (v == std::string::npos) return "";
    while (v < j.size() && j[v] != '"' && j[v] != ',' && j[v] != '}' && j[v] != '{') v++;
    if (v >= j.size() || j[v] != '"') return "";
    v++;                                            // açılış tırnağı geç
    std::string out;
    while (v < j.size() && j[v] != '"') {
        if (j[v] == '\\' && v + 1 < j.size()) {
            v++;
            if (j[v] == 'n') out += '\n';
            else if (j[v] == 't') out += '\t';
            else out += j[v];
        } else out += j[v];
        v++;
    }
    return out;
}
std::string jnum(const std::string& j, const std::string& key) {
    size_t v = find_key(j, key);
    if (v == std::string::npos) return "";
    while (v < j.size() && (j[v] == ' ' || j[v] == '\t')) v++;
    size_t s = v;
    while (v < j.size() && j[v] >= '0' && j[v] <= '9') v++;
    if (v == s) return "";
    return j.substr(s, v - s);
}
bool jboolv(const std::string& j, const std::string& key) {
    size_t v = find_key(j, key);
    if (v == std::string::npos) return false;
    return j.compare(v, 4, "true") == 0;
}

// ---- DNS ---------------------------------------------------------------------
std::vector<std::string> dns_resolve(const std::string& host, double& ms,
                                     std::string& err) {
    ms = 0;
    double t0 = now_ms();
    std::vector<std::string> out;
    struct addrinfo hints;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), nullptr, &hints, &res) != 0 || !res) {
        err = "cozumlenemedi";
        ms = now_ms() - t0;
        return out;
    }
    for (struct addrinfo* r = res; r; r = r->ai_next) {
        char ip[64];
        if (!inet_ntop(AF_INET, &((struct sockaddr_in*)r->ai_addr)->sin_addr,
                       ip, sizeof ip))
            continue;
        bool dup = false;
        for (auto& o : out) if (o == ip) { dup = true; break; }
        if (!dup) out.push_back(ip);
    }
    freeaddrinfo(res);
    ms = now_ms() - t0;
    return out;
}

// ---- chunked gövde çözücü -----------------------------------------------------
static std::string dechunk(const std::string& body) {
    std::string out;
    size_t pos = 0;
    while (pos + 2 <= body.size()) {
        size_t eol = body.find("\r\n", pos);
        if (eol == std::string::npos) break;
        long chunk = strtol(body.substr(pos, eol - pos).c_str(), nullptr, 16);
        if (chunk <= 0) break;
        size_t data = eol + 2;
        if (data + (size_t)chunk > body.size()) chunk = (long)(body.size() - data);
        out.append(body, data, (size_t)chunk);
        pos = data + (size_t)chunk + 2;
    }
    return out;
}

#ifdef _WIN32
// ============================================================================
//  Windows — WinHTTP (SChannel TLS; sıfır dış bağımlılık)
// ============================================================================
static std::wstring wide(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w((size_t)n, 0);
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}

static std::string winh_msg(DWORD e) {
    switch (e) {
        case 12002: return "zaman asimi";
        case 12007: return "DNS cozumlenemedi";
        case 12029: return "baglanti kurulamadi";
        case 12030: return "baglanti koptu";
        case 12031: return "istek reddedildi (reset)";
        case 12157: return "TLS el sikismasi hatasi";
        case 12169: return "gecersiz sertifika";
        case 12175: return "sertifika dogrulanamadi";
        default: return "winhttp hatasi";
    }
}

HttpResp http_get(const HttpReq& r_in) {
    HttpReq r = r_in;
    if (r.port <= 0) r.port = r.tls ? 443 : 80;   // tls'e göre varsayılan port
    HttpResp out;
    double t0 = now_ms();
    bool named = !r.proxy.empty();
    std::wstring wproxy = wide(r.proxy);
    HINTERNET sess = WinHttpOpen(wide(r.ua).c_str(),
                                 named ? WINHTTP_ACCESS_TYPE_NAMED_PROXY
                                       : WINHTTP_ACCESS_TYPE_NO_PROXY,
                                 named ? wproxy.c_str() : WINHTTP_NO_PROXY_NAME,
                                 WINHTTP_NO_PROXY_BYPASS, 0);
    if (!sess) { out.err = "WinHttpOpen hatasi"; out.ms = now_ms() - t0; return out; }
    DWORD to = (DWORD)(r.timeout_s * 1000);
    if (to > 25000) to = 25000;
    WinHttpSetTimeouts(sess, to, to, to, to * 2);
    HINTERNET conn = WinHttpConnect(sess, wide(r.host).c_str(),
                                    (INTERNET_PORT)r.port, 0);
    if (!conn) {
        out.err = "WinHttpConnect: " + winh_msg(GetLastError());
        WinHttpCloseHandle(sess); out.ms = now_ms() - t0; return out;
    }
    HINTERNET req = WinHttpOpenRequest(conn, L"GET", wide(r.path).c_str(),
                                       nullptr, WINHTTP_NO_REFERER,
                                       WINHTTP_DEFAULT_ACCEPT_TYPES,
                                       r.tls ? WINHTTP_FLAG_SECURE : 0);
    if (!req) {
        out.err = "WinHttpOpenRequest: " + winh_msg(GetLastError());
        WinHttpCloseHandle(conn); WinHttpCloseHandle(sess);
        out.ms = now_ms() - t0; return out;
    }
    std::wstring hdrs = L"Accept: */*\r\n";
    if (!r.ua.empty()) hdrs += L"User-Agent: " + wide(r.ua) + L"\r\n";
    WinHttpAddRequestHeaders(req, hdrs.c_str(), (ULONG)-1, WINHTTP_ADDREQ_FLAG_ADD);
    if (!WinHttpSendRequest(req, nullptr, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0)) {
        out.err = "WinHttpSendRequest #" + std::to_string((unsigned long)GetLastError())
                + " (" + winh_msg(GetLastError()) + ")";
        WinHttpCloseHandle(req); WinHttpCloseHandle(conn); WinHttpCloseHandle(sess);
        out.ms = now_ms() - t0; return out;
    }
    if (!WinHttpReceiveResponse(req, nullptr)) {
        out.err = "WinHttpReceiveResponse #" +
                  std::to_string((unsigned long)GetLastError());
        WinHttpCloseHandle(req); WinHttpCloseHandle(conn); WinHttpCloseHandle(sess);
        out.ms = now_ms() - t0; return out;
    }
    DWORD status = 0, sz = sizeof status;
    WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &status, &sz,
                        WINHTTP_NO_HEADER_INDEX);
    out.status = (int)status;
    char buf[16384];
    DWORD got = 0;
    while (WinHttpReadData(req, buf, sizeof buf, &got) && got > 0) {
        out.body.append(buf, got);
        got = 0;
    }
    if (out.body.find("chunked") != std::string::npos)
        out.body = dechunk(out.body);
    WinHttpCloseHandle(req); WinHttpCloseHandle(conn); WinHttpCloseHandle(sess);
    out.ms = now_ms() - t0;
    return out;
}

// ---- yuvalama yardımcıları (SOCKS5 istemcisi için) ---------------------------
typedef SOCKET rawsock;
#define BADSOCK INVALID_SOCKET
static void sock_close(rawsock s) { if (s != BADSOCK) closesocket(s); }
static int sock_send(rawsock s, const void* p, int n) {
    return (int)send(s, (const char*)p, n, 0);
}
static int sock_recv(rawsock s, void* p, int n) {
    return (int)recv(s, (char*)p, n, 0);
}
static bool sock_set_timeouts(rawsock s, int seconds) {
    DWORD ms = (DWORD)(seconds * 1000);
    return setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&ms, sizeof ms) == 0
        && setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char*)&ms, sizeof ms) == 0;
}

#else
// ============================================================================
//  Linux ikiz — OpenSSL (sandbox'ta GERÇEK test için; Windows exe aynı mantığı
//  WinHTTP üstünden çalıştırır)
// ============================================================================
typedef int rawsock;
#define BADSOCK (-1)
static void sock_close(rawsock s) { if (s != BADSOCK) close(s); }
static int sock_send(rawsock s, const void* p, int n) {
    return (int)send(s, p, (size_t)n, 0);
}
static int sock_recv(rawsock s, void* p, int n) {
    return (int)recv(s, p, (size_t)n, 0);
}
static bool sock_set_timeouts(rawsock s, int seconds) {
    struct timeval tv; tv.tv_sec = seconds; tv.tv_usec = 0;
    return setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) == 0
        && setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv) == 0;
}

static rawsock tcp_open(const std::string& host, int port, int timeout_s) {
    struct addrinfo hints;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) != 0
            || !res)
        return BADSOCK;
    rawsock s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (s < 0) { freeaddrinfo(res); return BADSOCK; }
    // engelsiz bağlan + select ile zaman aşımı (ana motorun kanıtlanmış deseni)
    int fl = fcntl(s, F_GETFL, 0);
    fcntl(s, F_SETFL, fl | O_NONBLOCK);
    int rc = connect(s, res->ai_addr, res->ai_addrlen);
    freeaddrinfo(res);
    if (rc != 0 && errno != EINPROGRESS && errno != EWOULDBLOCK) {
        sock_close(s); return BADSOCK;
    }
    if (rc != 0) {
        fd_set wf; FD_ZERO(&wf); FD_SET(s, &wf);
        struct timeval tv; tv.tv_sec = timeout_s; tv.tv_usec = 0;
        if (select(s + 1, nullptr, &wf, nullptr, &tv) != 1) {
            sock_close(s); return BADSOCK;
        }
    }
    fcntl(s, F_SETFL, fl);
    sock_set_timeouts(s, timeout_s);
    return s;
}

HttpResp http_get(const HttpReq& r_in) {
    HttpReq r = r_in;
    if (r.port <= 0) r.port = r.tls ? 443 : 80;   // tls'e göre varsayılan port
    HttpResp out;
    double t0 = now_ms();
    // http proxy: mutlak biçimli istek düz yuva üstünden (yalnız http hedef)
    if (!r.proxy.empty()) {
        if (r.tls) {
            out.err = "Linux ikizi: https-üzerinden-proxy desteklenmiyor "
                      "(Windows exe'sinde WinHTTP CONNECT ile tam destekli)";
            out.ms = now_ms() - t0; return out;
        }
        // "ip:port" ayrıştır
        std::string ph = r.proxy; int pport = 80;
        size_t c = ph.rfind(':');
        if (c != std::string::npos) {
            pport = atoi(ph.substr(c + 1).c_str());
            ph = ph.substr(0, c);
        }
        rawsock s = tcp_open(ph, pport, r.timeout_s);
        if (s == BADSOCK) { out.err = "proxy'ye baglanilamadi"; out.ms = now_ms() - t0; return out; }
        std::string req = "GET http://" + r.host + r.path + " HTTP/1.1\r\n"
                          "Host: " + r.host + "\r\nUser-Agent: " + r.ua +
                          "\r\nAccept: */*\r\nConnection: close\r\n\r\n";
        if (sock_send(s, req.data(), (int)req.size()) < 0) {
            sock_close(s); out.err = "proxy istegi yazilamadi"; out.ms = now_ms() - t0; return out;
        }
        std::string raw;
        char b[8192];
        int n;
        while ((n = sock_recv(s, b, sizeof b)) > 0) raw.append(b, (size_t)n);
        sock_close(s);
        size_t hh = raw.find("\r\n\r\n");
        if (hh == std::string::npos) { out.err = "yanit basligi yok"; out.ms = now_ms() - t0; return out; }
        out.body = raw.substr(hh + 4);
        if (raw.find("chunked") != std::string::npos) out.body = dechunk(out.body);
        out.status = atoi(raw.substr(raw.find(' ') + 1, 3).c_str());
        out.ms = now_ms() - t0;
        return out;
    }
    rawsock s = tcp_open(r.host, r.port, r.timeout_s);
    if (s == BADSOCK) { out.err = "baglanilamadi: " + r.host; out.ms = now_ms() - t0; return out; }
    SSL_CTX* ctx = nullptr;
    SSL* ssl = nullptr;
    if (r.tls) {
        static SSL_CTX* g_ctx = nullptr;   // doğrulama kapalı (ana motorla aynı politika)
        if (!g_ctx) {
            SSL_library_init();
            g_ctx = SSL_CTX_new(TLS_client_method());
            if (g_ctx) SSL_CTX_set_verify(g_ctx, SSL_VERIFY_NONE, nullptr);
        }
        ctx = g_ctx;
        ssl = SSL_new(ctx);
        SSL_set_fd(ssl, s);
        SSL_set_tlsext_host_name(ssl, r.host.c_str());
        if (SSL_connect(ssl) != 1) {
            unsigned long e = ERR_get_error();
            SSL_free(ssl); sock_close(s);
            out.err = "TLS el sikismasi hatasi: " + r.host +
                      (e ? std::string(" (") + ERR_error_string(e, nullptr) + ")" : "");
            out.ms = now_ms() - t0; return out;
        }
    }
    std::string req = "GET " + r.path + " HTTP/1.1\r\nHost: " + r.host +
                     "\r\nUser-Agent: " + r.ua + "\r\nAccept: */*\r\n"
                     "Connection: close\r\n\r\n";
    bool failw = false;
    if (r.tls) {
        int off = 0;
        while (off < (int)req.size()) {
            int w = SSL_write(ssl, req.data() + off, (int)req.size() - off);
            if (w <= 0) { failw = true; break; }
            off += w;
        }
    } else failw = sock_send(s, req.data(), (int)req.size()) < 0;
    if (failw) {
        if (ssl) SSL_free(ssl); sock_close(s);
        out.err = "istek yazilamadi"; out.ms = now_ms() - t0; return out;
    }
    std::string raw;
    char b[8192];
    int n;
    if (r.tls) {
        while ((n = SSL_read(ssl, b, sizeof b)) > 0) raw.append(b, (size_t)n);
        SSL_free(ssl);
    } else {
        while ((n = sock_recv(s, b, sizeof b)) > 0) raw.append(b, (size_t)n);
    }
    sock_close(s);
    size_t hh = raw.find("\r\n\r\n");
    if (hh == std::string::npos) { out.err = "yanit basligi yok"; out.ms = now_ms() - t0; return out; }
    out.body = raw.substr(hh + 4);
    if (raw.find("chunked") != std::string::npos) out.body = dechunk(out.body);
    out.status = atoi(raw.substr(raw.find(' ') + 1, 3).c_str());
    out.ms = now_ms() - t0;
    return out;
}
#endif

// ============================================================================
//  SOCKS5 — elle yazılmış istemci (RFC 1928, no-auth)
//  Amaç: verilen SOCKS5 proxy (kendi makinedeki kutu portu dahil) üzerinden
//  ip-api.com'a bağlanıp ÇIKIŞ IP'sini + konumunu sorgulamak.
//  Her adım iz olarak kaydedilir → neyin nerede kırıldığı net görünür.
// ============================================================================
static rawsock socks_tcp_connect(const std::string& host, int port,
                                 int timeout_s, std::string& err) {
#ifdef _WIN32
    WSADATA wd;
    static bool wsa_init = false;
    if (!wsa_init) {
        if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) { err = "WSAStartup"; return BADSOCK; }
        wsa_init = true;
    }
    std::vector<std::string> ips;
    double dns_ms;
    std::string derr;
    if (inet_addr(host.c_str()) == INADDR_NONE) {
        ips = dns_resolve(host, dns_ms, derr);
        if (ips.empty()) { err = "DNS: " + host; return BADSOCK; }
    } else ips.push_back(host);
    for (auto& ip : ips) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
        if (s == INVALID_SOCKET) continue;
        // engelsiz bağlan + bekleme (ana motorun kanıtlanmış deseni)
        u_long nb = 1;
        ioctlsocket(s, FIONBIO, &nb);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_port = htons((u_short)port);
        sa.sin_addr.s_addr = inet_addr(ip.c_str());
        int rc = connect(s, (struct sockaddr*)&sa, sizeof sa);
        if (rc != 0) {
            int e = WSAGetLastError();
            if (e != WSAEWOULDBLOCK && e != WSAEINPROGRESS) {
                closesocket(s); continue;
            }
            fd_set wf; FD_ZERO(&wf); FD_SET(s, &wf);
            struct timeval tv; tv.tv_sec = timeout_s; tv.tv_usec = 0;
            if (select(0, nullptr, &wf, nullptr, &tv) != 1) {
                closesocket(s); continue;
            }
        }
        u_long b0 = 0;
        ioctlsocket(s, FIONBIO, &b0);
        sock_set_timeouts(s, timeout_s);
        return s;
    }
    err = "baglanilamadi: " + host + ":" + std::to_string(port);
    return BADSOCK;
#else
    (void)err;
    return tcp_open(host, port, timeout_s);
#endif
}

static int s5_step(const char* ad, bool ok, std::string detay,
                   std::vector<std::string>& steps, bool verbose) {
    std::wstring w = L"  [";
    w += ok ? L"OK" : L"HATA";
    w += L"] " + tc::to_wide(ad);
    if (!detay.empty()) w += L" — " + tc::to_wide(detay);
    if (verbose) { tc::color(ok ? 10 : 12); tc::line(w); }
    steps.push_back(tc::to_utf8(w));
    return ok ? 0 : -1;
}

Socks5Out socks5_exit_ip(const std::string& host, int port, int timeout_s) {
    Socks5Out out;
    double t0 = now_ms();
    // 1) TCP
    std::string err;
    rawsock s = socks_tcp_connect(host, port, timeout_s, err);
    if (s == BADSOCK) {
        s5_step("TCP baglanti", false, err, out.steps, false);
        out.err = "TCP: " + err;
        out.ms = now_ms() - t0;
        return out;
    }
    s5_step("TCP baglanti", true, host + ":" + std::to_string(port) +
            " (soket acildi)", out.steps, false);
    // 2) greeting
    unsigned char hello[] = {0x05, 0x01, 0x00};
    if (sock_send(s, hello, 3) != 3) {
        sock_close(s);
        out.err = "greeting yazilamadi";
        s5_step("SOCKS5 greeting gonder", false, out.err, out.steps, false);
        out.ms = now_ms() - t0;
        return out;
    }
    unsigned char gr[2] = {0, 0};
    if (sock_recv(s, gr, 2) != 2 || gr[0] != 0x05) {
        sock_close(s);
        out.err = "greeting yalit gecersiz (bu bir SOCKS5 degil olabilir)";
        s5_step("SOCKS5 greeting yalit", false, out.err, out.steps, false);
        out.ms = now_ms() - t0;
        return out;
    }
    if (gr[1] == 0xFF) {
        sock_close(s);
        out.err = "sunucu no-auth kabul etmiyor (yontem=0xFF)";
        s5_step("Yontem secimi", false, out.err, out.steps, false);
        out.ms = now_ms() - t0;
        return out;
    }
    s5_step("Yontem secimi", true, "no-auth (05 00)", out.steps, false);
    // 3) CONNECT ip-api.com:80
    const char* dst = "ip-api.com";
    std::string req;
    req += (char)0x05; req += (char)0x01; req += (char)0x00; req += (char)0x03;
    req += (char)(unsigned char)strlen(dst);
    req += dst;
    req += (char)0x00; req += (char)0x50;              // port 80 (big-endian)
    if (sock_send(s, req.data(), (int)req.size()) != (int)req.size()) {
        sock_close(s);
        out.err = "CONNECT istegi yazilamadi";
        s5_step("CONNECT ip-api.com:80", false, out.err, out.steps, false);
        out.ms = now_ms() - t0;
        return out;
    }
    unsigned char rep[4];
    if (sock_recv(s, rep, 4) != 4 || rep[0] != 0x05) {
        sock_close(s);
        out.err = "CONNECT yaliti bozuk";
        s5_step("CONNECT yaliti", false, out.err, out.steps, false);
        out.ms = now_ms() - t0;
        return out;
    }
    static const char* reps[] = {
        "izin verildi", "genel SOCKS sunucu hatasi", "kurala takildi",
        "ag erisilemez", "host erisilemez", "baglanti reddedildi",
        "TTL suresi doldu", "komut desteklenmiyor", "adres tipi desteklenmiyor"
    };
    if (rep[1] != 0) {
        std::string d = rep[1] <= 8 ? reps[rep[1]] : "bilinmeyen";
        sock_close(s);
        out.err = std::string("CONNECT reddedildi (rep=") +
                  std::to_string((int)rep[1]) + ": " + d + ")";
        s5_step("CONNECT yaliti", false, out.err, out.steps, false);
        out.ms = now_ms() - t0;
        return out;
    }
    // 4) bağlanan adres/portunu raporla (ATYP)
    std::string bnd;
    if (rep[3] == 0x01) {
        unsigned char a[4];
        if (sock_recv(s, a, 4) == 4) {
            char bb[32];
            snprintf(bb, sizeof bb, "%u.%u.%u.%u", a[0], a[1], a[2], a[3]);
            bnd = bb;
        }
    } else if (rep[3] == 0x03) {
        unsigned char len = 0;
        if (sock_recv(s, &len, 1) == 1) {
            std::string nm(len, 0);
            sock_recv(s, &nm[0], len);
            bnd = nm;
        }
    } else { unsigned char a[16]; sock_recv(s, a, 16); bnd = "[v6]"; }
    s5_step("CONNECT", true, "tunel acildi (ip-api.com:80" +
            (bnd.empty() ? std::string() : ", bnd=" + bnd) + ")",
            out.steps, false);
    // 5) HTTP GET
    std::string http =
        "GET /json/?fields=status,message,query,country,countryCode,city,isp,org,"
        "as,proxy,hosting,reverse HTTP/1.1\r\nHost: ip-api.com\r\n"
        "User-Agent: curl/8.5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n";
    if (sock_send(s, http.data(), (int)http.size()) != (int)http.size()) {
        sock_close(s);
        out.err = "HTTP istegi yazilamadi";
        s5_step("HTTP GET gonder", false, out.err, out.steps, false);
        out.ms = now_ms() - t0;
        return out;
    }
    std::string raw;
    char b[8192];
    int n;
    while ((n = sock_recv(s, b, sizeof b)) > 0) raw.append(b, (size_t)n);
    sock_close(s);
    size_t hh = raw.find("\r\n\r\n");
    if (hh == std::string::npos) {
        out.err = "HTTP yaliti yok";
        s5_step("HTTP yaliti", false, out.err, out.steps, false);
        out.ms = now_ms() - t0;
        return out;
    }
    out.body = raw.substr(hh + 4);
    if (raw.find("chunked") != std::string::npos) out.body = dechunk(out.body);
    int st = atoi(raw.substr(raw.find(' ') + 1, 3).c_str());
    if (st != 200) {
        out.err = "ip-api HTTP " + std::to_string(st);
        s5_step("HTTP yaliti", false, out.err, out.steps, false);
        out.ms = now_ms() - t0;
        return out;
    }
    s5_step("HTTP yaliti", true, "ip-api.com 200 OK", out.steps, false);
    out.ok = true;
    out.ms = now_ms() - t0;
    return out;
}

} // namespace nx
