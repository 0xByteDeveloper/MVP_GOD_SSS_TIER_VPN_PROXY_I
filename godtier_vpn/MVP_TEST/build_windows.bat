@echo off
REM ============================================================
REM  MVP_TEST — IP Dogrulama / Test Araci — Windows derleme
REM  MSVC (cl) varsa onu kullanir, yoksa MinGW-w64 g++ arar.
REM  Cikti: Test.exe (harici DLL gerektirmez — sistem dll'leri yeter)
REM ============================================================
cd /d "%~dp0"

where cl >nul 2>nul
if not errorlevel 1 goto MSVC

where g++ >nul 2>nul
if not errorlevel 1 goto MINGW

echo [HATA] Derleyici bulunamadi.
echo   - MSVC:  "x64 Native Tools Command Prompt" acip bu .bat'i calistir
echo   - ya da MinGW-w64 kur (https://winlibs.com)
goto END

:MSVC
echo [1/2] MSVC ile derleniyor...
cl /nologo /utf-8 /EHsc /O2 /std:c++17 ^
   src\main.cpp src\conio.cpp src\netx.cpp src\procmon.cpp ^
   /Fe:Test.exe ws2_32.lib winhttp.lib iphlpapi.lib
if errorlevel 1 (echo DERLEME HATASI & goto END)
echo [2/2] Test.exe hazir.
Test.exe
goto END

:MINGW
echo [1/2] MinGW g++ ile derleniyor...
g++ -std=c++17 -O2 -static -static-libgcc -static-libstdc++ ^
    src\main.cpp src\conio.cpp src\netx.cpp src\procmon.cpp ^
    -o Test.exe -lws2_32 -lwinhttp -liphlpapi
if errorlevel 1 (echo DERLEME HATASI & goto END)
echo [2/2] Test.exe hazir.
Test.exe

:END
pause
