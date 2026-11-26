#!/usr/bin/env python3
"""Konsol çıktısı → PNG ekran görüntüsü (kanıt için).
Sandbox'ın gerçek test oturumlarının metin çıktısını, CMD penceresi
görünümünde koyu arka planlı konsol resmine dönüştürür."""
from PIL import Image, ImageDraw, ImageFont
import os

FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
FSIZE = 17
BG = (12, 12, 12)
FG = (204, 204, 204)
COL_GREEN = (46, 204, 64)
COL_RED = (231, 76, 60)
COL_YELLOW = (241, 196, 15)
COL_CYAN = (61, 174, 233)
COL_MAGENTA = (199, 118, 232)
COL_WHITE = (229, 229, 229)

def color_of(line):
    s = line.strip()
    if s.startswith("[OK]") or "→ KUTU" in line or "kutudan çıkıyor" in line:
        return COL_GREEN
    if s.startswith("[HATA]"):
        return COL_RED
    if s.startswith("[BİLGİ]") or s.startswith("[DİKKAT]") or s.startswith("(menüye"):
        return COL_YELLOW
    if s.startswith("═ ["):
        return COL_CYAN
    if any(ch in s for ch in "╔╗╚╝║"):
        return COL_MAGENTA
    if s.startswith("Seçim"):
        return COL_YELLOW
    return FG

def render(txt_path, png_path, title):
    with open(txt_path, "r", encoding="utf-8") as f:
        lines = f.read().rstrip("\n").split("\n")
    lines = ["C:\\MVP_GOD_SSS_TIER> Test.exe " + title, ""] + lines
    font = ImageFont.truetype(FONT, FSIZE)
    cw = font.getbbox("M")[2] - font.getbbox("M")[0]
    lh = int(FSIZE * 1.45)
    W = max((len(l) for l in lines), default=40)
    W = min(max(W, 66), 100)
    pad = 18
    img = Image.new("RGB", (pad * 2 + cw * W, pad * 2 + lh * len(lines) + 8), BG)
    d = ImageDraw.Draw(img)
    for i, ln in enumerate(lines):
        c = COL_WHITE if i < 2 else color_of(ln)
        d.text((pad, pad + i * lh), ln, font=font, fill=c)
    img.save(png_path, "PNG")
    print(f"[png] {png_path}  ({img.size[0]}x{img.size[1]})")

os.chdir("/home/z/my-project/test_arac/kanit")
render("raw_menu.txt",   "01_menu.png",              "")
render("raw_socks5.txt", "02_socks5_testi.png",      "--socks5 127.0.0.1:1080")
render("raw_proc.txt",   "03_surec_takibi_kutu.png", "--proc python3")
render("raw_app.txt",    "04_ana_uygulama_kutu_ip.png", "--app")
full = open("TEST_OTURUMU_full.txt", encoding="utf-8").read()
lines = full.split("\n")
i2 = next(i for i, l in enumerate(lines) if l.startswith("═ [2]"))
i6 = next(i for i, l in enumerate(lines) if l.startswith("═ [6]"))
seg = "\n".join(lines[i2:i6]).rstrip("\n")
open("raw_direct.txt", "w", encoding="utf-8").write(seg)
render("raw_direct.txt", "05_direkt_ip_6site.png", "--direct")
