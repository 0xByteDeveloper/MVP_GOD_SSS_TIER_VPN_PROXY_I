#!/usr/bin/env python3
"""Mini SOCKS5 no-auth CONNECT relay — Test aracının SOCKS5 istemcisini
gerçek bir SOCKS5 sunucusuna karşı denemek için (sandbox doğrulaması)."""
import socket, struct, threading, sys

LISTEN = ("127.0.0.1", 1080)

def pipe(a, b):
    try:
        while True:
            d = a.recv(8192)
            if not d: break
            b.sendall(d)
    except OSError:
        pass
    finally:
        try: a.close()
        except OSError: pass
        try: b.shutdown(socket.SHUT_RDWR)
        except OSError: pass

def handle(c):
    try:
        hdr = c.recv(3)
        if len(hdr) < 3 or hdr[0] != 5:
            c.sendall(b"\x05\xff"); c.close(); return
        nmethods = hdr[2]
        if nmethods:
            c.recv(nmethods)
        c.sendall(b"\x05\x00")           # no-auth seçildi
        r = c.recv(4)
        if len(r) < 4 or r[1] != 1:      # yalnız CONNECT
            c.close(); return
        atyp = r[3]
        if atyp == 1:
            addr = socket.inet_ntoa(c.recv(4))
        elif atyp == 3:
            ln = c.recv(1)[0]
            addr = c.recv(ln).decode()
        else:
            c.recv(16); addr = "v6"
        port = struct.unpack(">H", c.recv(2))[0]
        try:
            up = socket.create_connection((addr, port), timeout=10)
        except OSError as e:
            c.sendall(b"\x05\x04\x00\x01" + socket.inet_aton("0.0.0.0") + b"\x00\x00")
            c.close()
            print(f"[relay] CONNECT {addr}:{port} FAILED {e}", flush=True)
            return
        c.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("0.0.0.0") + b"\x00\x00")
        print(f"[relay] CONNECT {addr}:{port} OK", flush=True)
        t1 = threading.Thread(target=pipe, args=(c, up), daemon=True)
        t2 = threading.Thread(target=pipe, args=(up, c), daemon=True)
        t1.start(); t2.start()
    except OSError:
        try: c.close()
        except OSError: pass

def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(LISTEN)
    srv.listen(16)
    print(f"[relay] SOCKS5 no-auth dinliyor: {LISTEN[0]}:{LISTEN[1]}", flush=True)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()

if __name__ == "__main__":
    main()
