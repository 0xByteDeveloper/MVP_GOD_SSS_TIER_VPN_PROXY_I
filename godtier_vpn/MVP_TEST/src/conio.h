// ============================================================================
//  MVP_TEST — IP DOĞRULAMA TEST ARACI — src/conio.h
//  Konsol çıktı/girdi + rapor dosyası (çift platform: Windows / Linux)
//  Windows: WriteConsoleW (Türkçe karakterler CMD'de kusursuz) — mojibake yok
// ============================================================================
#pragma once
#include <string>

namespace tc {

// ---- konsol ---------------------------------------------------------------
void init();                                   // kod sayfası + başlık hazırlığı
void out(const std::wstring& s);               // satır sonu YOK
void line(const std::wstring& s = L"");        // satır sonu VAR + rapora yaz
void color(int c);                             // 7=varsayılan, 10 yeşil, 11 cyan,
                                               // 12 kırmızı, 13 magenta, 14 sarı
std::wstring ask(const std::wstring& prompt);  // kullanıcıdan satır oku
bool eof();                                    // girdi tükendi mi (pipe modu)

// ---- rapor dosyası --------------------------------------------------------
std::wstring report_file();                    // "Test_raporu_YYYYAAGG_SSSDD.txt"
void report_open();                             // yarat (UTF-8 BOM'lu)
void report_line(const std::wstring& s);        // yalnız rapora yaz (ekrana değil)

// ---- dönüştürme -----------------------------------------------------------
std::string to_utf8(const std::wstring& s);   // geniş → UTF-8
std::wstring to_wide(const std::string& s);    // UTF-8 → geniş

} // namespace tc
