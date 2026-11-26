# MVP_TEST — IP Doğrulama / Test Aracı — Makefile
#   make linux   → test_linux  (sandbox/gerçek-test ikizi, OpenSSL)
#   make windows → Test.exe     (x86_64-windows-gnu — zig ile çapraz derleme)
#   make all     → ikisi de
ZIG ?= /home/z/my-project/.tools/zig-linux-x86_64-0.13.0/zig
CXX ?= g++
SRC := src/main.cpp src/conio.cpp src/netx.cpp src/procmon.cpp

linux:
	$(CXX) -std=c++17 -O2 -Wall -o test_linux $(SRC) -lssl -lcrypto

windows:
	$(ZIG) c++ -target x86_64-windows-gnu -std=c++17 -O2 \
	    $(SRC) -lws2_32 -lwinhttp -liphlpapi -o Test.exe

all: linux windows
