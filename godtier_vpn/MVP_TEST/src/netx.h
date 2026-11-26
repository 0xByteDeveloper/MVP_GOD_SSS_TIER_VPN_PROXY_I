// ============================================================================
//  MVP_TEST — IP DOĞRULAMA TEST ARACI — src/netx.h
//  Ağ katmanı: HTTP(S) istemci, DNS, elle yazılmış SOCKS5 istemcisi, mini JSON
//  Windows: WinHTTP (sıfır dış bağımlılık) — Linux test ikizi: OpenSSL
// ============================================================================
#pragma once
#include <string>
#include <vector>

namespace nx {

// ---- HTTP GET ---------------------------------------------------------------
struct HttpReq {
    std::string host;              // "api.ipify.org"
    int         port   = 0;        // 0 = tls'e göre varsayılan (443/80)
    std::string path   = "/";
    bool        tls    = false;
    std::string proxy;             // http proxy "ip:port" (boş = direkt yol)
    std::string ua     = "curl/8.5.0";
    int         timeout_s = 15;
};
struct HttpResp {
    int         status = 0;         // 0 = taşıma hatası (HTTP yanıtı yok)
    std::string body;
    std::string err;
    double      ms = 0;
};
HttpResp http_get(const HttpReq& r);

// ---- DNS ---------------------------------------------------------------------
std::vector<std::string> dns_resolve(const std::string& host, double& ms,
                                     std::string& err);

// ---- SOCKS5 (elle yazılmış istemci — RFC 1928, no-auth) ----------------------
struct Socks5Out {
    bool                     ok = false;
    std::string              body;     // ip-api JSON gövdesi
    std::string              err;
    std::vector<std::string> steps;    // adım adım iz (her aşamada kayıt)
    double                   ms = 0;
};
Socks5Out socks5_exit_ip(const std::string& host, int port, int timeout_s);

// ---- mini JSON alan ayıklayıcı ----------------------------------------------
std::string jstr(const std::string& j, const std::string& key);   // "key":"değer"
std::string jnum(const std::string& j, const std::string& key);   // "key":123
bool        jboolv(const std::string& j, const std::string& key); // "key":true

// ---- zaman -------------------------------------------------------------------
double now_ms();

} // namespace nx
