// ============================================================================
//  MVP_TEST — IP DOĞRULAMA TEST ARACI — src/conio.cpp
// ============================================================================
#include "conio.h"
#include <cstdio>
#include <cstring>
#include <ctime>
#include <mutex>

#ifdef _WIN32
#  define WIN32_LEAN_AND_MEAN 1
#  include <windows.h>
#else
#  include <unistd.h>
#  include <sys/ioctl.h>
#endif

namespace tc {

static std::mutex g_mu;
static FILE* g_rep = nullptr;
static std::wstring g_rep_name;
static bool g_console = false;      // çıktı gerçek konsol mu (renk + WriteConsoleW)
static bool g_input_console = false;
static bool g_eof = false;          // girdi bitti (pipe/otomatik test modu)

bool eof() { return g_eof; }

// ---- yardımcılar -----------------------------------------------------------
std::string to_utf8(const std::wstring& s) {
#ifdef _WIN32
    if (s.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(),
                                nullptr, 0, nullptr, nullptr);
    std::string out((size_t)n, 0);
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(), &out[0], n,
                        nullptr, nullptr);
    return out;
#else
    // Linux: geniş→UTF-8 (basit, BMP içi)
    std::string out;
    for (wchar_t c : s) {
        if (c < 0x80) out += (char)c;
        else if (c < 0x800) {
            out += (char)(0xC0 | (c >> 6));
            out += (char)(0x80 | (c & 0x3F));
        } else {
            out += (char)(0xE0 | (c >> 12));
            out += (char)(0x80 | ((c >> 6) & 0x3F));
            out += (char)(0x80 | (c & 0x3F));
        }
    }
    return out;
#endif
}

std::wstring to_wide(const std::string& s) {
#ifdef _WIN32
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(),
                                nullptr, 0);
    std::wstring w((size_t)n, 0);
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
#else
    std::wstring out;
    size_t i = 0;
    while (i < s.size()) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x80) { out += (wchar_t)c; i += 1; }
        else if ((c & 0xE0) == 0xC0 && i + 1 < s.size()) {
            out += (wchar_t)(((c & 0x1F) << 6) | (s[i + 1] & 0x3F)); i += 2;
        } else if ((c & 0xF0) == 0xE0 && i + 2 < s.size()) {
            out += (wchar_t)(((c & 0x0F) << 12) |
                             ((s[i + 1] & 0x3F) << 6) | (s[i + 2] & 0x3F)); i += 3;
        } else { out += L'?'; i += 1; }
    }
    return out;
#endif
}

// ---- rapor -----------------------------------------------------------------
std::wstring report_file() { return g_rep_name; }

void report_open() {
    std::lock_guard<std::mutex> g(g_mu);
    if (g_rep) return;
    // dosya adı: Test_raporu_YYYYAAGG_SSAADD.txt
    time_t t = time(nullptr);
    struct tm lt;
#ifdef _WIN32
    localtime_s(&lt, &t);
#else
    localtime_r(&t, &lt);
#endif
    char nm[64];
    snprintf(nm, sizeof nm, "Test_raporu_%04d%02d%02d_%02d%02d%02d.txt",
             lt.tm_year + 1900, lt.tm_mon + 1, lt.tm_mday,
             lt.tm_hour, lt.tm_min, lt.tm_sec);
    g_rep_name = to_wide(std::string(nm));
    g_rep = fopen(nm, "wb");
    if (g_rep) { fwrite("\xEF\xBB\xBF", 1, 3, g_rep); }   // UTF-8 BOM (notepad)
}

void report_line(const std::wstring& s) {
    std::lock_guard<std::mutex> g(g_mu);
    if (!g_rep) return;
    std::string u = to_utf8(s);
    fwrite(u.data(), 1, u.size(), g_rep);
    fwrite("\r\n", 1, 2, g_rep);                          // CRLF (notepad dostu)
    fflush(g_rep);
}

// ---- çıktı ------------------------------------------------------------------
static void raw_out(const std::wstring& s) {
#ifdef _WIN32
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD n = 0;
    WriteConsoleW(h, s.c_str(), (DWORD)s.size(), &n, nullptr);
#else
    std::string u = to_utf8(s);
    fwrite(u.data(), 1, u.size(), stdout);
#endif
}

void out(const std::wstring& s) {
    std::lock_guard<std::mutex> g(g_mu);
    if (g_console) {
#ifdef _WIN32
        raw_out(s);
#else
        std::string u = to_utf8(s);
        fwrite(u.data(), 1, u.size(), stdout);
#endif
    } else {
        std::string u = to_utf8(s);          // yönlendirilmiş çıktı: UTF-8
        fwrite(u.data(), 1, u.size(), stdout);
    }
}

void line(const std::wstring& s) {
    out(s);
    out(L"\n");
    if (g_rep) report_line(s);
}

void color(int c) {
    if (!g_console) return;                  // dosyaya/pipe'a renk kodu YAZMA
#ifdef _WIN32
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    static const int map[] = {0, 4, 2, 6, 4, 5, 4, 7,
                              8, 12, 10, 11, 12, 13, 14, 15};
    int attr = (c >= 0 && c < 16) ? map[c] : 7;
    SetConsoleTextAttribute(h, (WORD)attr);
#else
    static const char* map[] = {"\x1b[0m", "\x1b[31m", "\x1b[32m", "\x1b[33m",
                               "\x1b[34m", "\x1b[35m", "\x1b[36m", "\x1b[0m",
                               "\x1b[90m", "\x1b[91m", "\x1b[92m", "\x1b[96m",
                               "\x1b[91m", "\x1b[95m", "\x1b[93m", "\x1b[97m"};
    if (c >= 0 && c < 16) fputs(map[c], stdout);
#endif
}

// ---- girdi -------------------------------------------------------------------
std::wstring ask(const std::wstring& prompt) {
    color(14);                                 // sarı istem
    out(prompt);
    color(7);
    std::string buf;
    char b[1024];
    size_t got = 0;
#ifdef _WIN32
    HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
    DWORD n = 0;
    BOOL ok = ReadFile(h, b, sizeof b - 1, &n, nullptr);
    if (ok && n > 0) got = n;
    else g_eof = true;
#else
    got = fread(b, 1, sizeof b - 1, stdin);   // tty: satır tamponlu, pipe: akış
    if (got == 0) g_eof = true;
#endif
    b[got] = 0;
    // satır sonlarını kırp
    std::string t(b);
    while (!t.empty() && (t.back() == '\n' || t.back() == '\r')) t.pop_back();
    return to_wide(t);
}

// ---- init --------------------------------------------------------------------
void init() {
#ifdef _WIN32
    SetConsoleOutputCP(65001);                 // UTF-8 (yönlendirme + pipe için)
    HANDLE ho = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    g_console = GetConsoleMode(ho, &mode) != 0;
    HANDLE hi = GetStdHandle(STD_INPUT_HANDLE);
    DWORD im = 0;
    g_input_console = GetConsoleMode(hi, &im) != 0;
    SetConsoleTitleW(L"MVP_TEST — IP Doğrulama / Test Aracı");
#else
    g_console = isatty(STDOUT_FILENO) != 0;
    g_input_console = isatty(STDIN_FILENO) != 0;
#endif
}

} // namespace tc
