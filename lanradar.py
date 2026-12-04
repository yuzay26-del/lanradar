#!/usr/bin/env python3
"""🛰️ LAN Radar 3.4 — Web-First, Zero-Subprocess Asyncio, Termux & Masaüstü Uyumlu.

Özellikler:
- Tek komutla (`lanradar`) doğrudan Web Panosu + Arka Plan Servisi başlatma
- Sıfır subprocess (`ping` işlemi açmaz) saf asyncio soket tarama motoru (Signal 9 kesin çözümü)
- Pasif mDNS (.local) & SSDP (UPnP) cihaz keşfi ve isim çözümleme
- Arka Plan Nöbetçi Modu (Watchdog): Periyodik tarama + yeni/ayrılan cihazda otomatik Telegram uyarısı
- Canlı Gecikme (Ping/Latency) monitörü (seçili cihaz için anlık grafik/ölçüm)
- Gelişmiş Web Kontrol Paneli: Hedef ağ/port seçimi, cihaz detay çekmecesi (banner + notlar),
  tek tıkla CSV/JSON dışa aktarma, OUI güncelleme, Cloudflare Quick Tunnel & Telegram entegrasyonu
- Cloudflare tüneli açılışta HER ZAMAN otomatik başlar; düşerse yeniden kurulur, yeni link Telegram'a gider
- Güvenlik: zorunlu token (HttpOnly çerez), CSRF/DNS-rebinding koruması, XSS kaçışlama,
  yalnızca yerel ağ hedefleri, cloudflared SHA-256 doğrulaması
- Web terminali (xterm.js, ayrı şifre)
- Telegram kontrol botu: web arayüzünün tamamı düğmeli menülerle (tarama, cihaz kartları,
  ağlar/konumlar, nöbetçi, tünel, durum, dışa aktarma). Yalnızca kayıtlı chat ID'ye yanıt verir.
- Tarama yapılan yerlerin coğrafi konumu: ağlar (Wi-Fi adıyla) haritada; tıklayınca bilgi kartı

Kurulum (Termux):
    pkg install git -y && git clone https://github.com/yuzay26-del/lanradar ~/lanradar
    bash ~/lanradar/scripts/install-termux.sh
    lanradar
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import csv
import hashlib
import html
import io
import ipaddress
import json
import os
import platform
import queue
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

__version__ = "3.4.1"
IN_TERMUX = "com.termux" in os.environ.get("PREFIX", "") or "TERMUX_VERSION" in os.environ
IN_ANDROID_APP = os.environ.get("LANRADAR_ANDROID") == "1"
# Veri klasörü: Android uygulamasında uygulamanın kendi dizini, diğerlerinde ~/.lanradar
APP_HOME = Path(os.environ.get("LANRADAR_HOME") or (Path.home() / ".lanradar"))
NET_LAN_OK: bool | None = None   # Android: Wi-Fi/Ethernet durumu (None = bilinmiyor/masaüstü)

# ═══════════════════════════════════════════════════════════════════════
#  NET HELPERS
# ═══════════════════════════════════════════════════════════════════════
MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")

def local_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()

def default_range() -> str:
    ip = local_ip()
    if ip == "127.0.0.1":
        return "127.0.0.1"
    return str(ipaddress.ip_network(ip + "/24", strict=False))

def gateway_ip() -> str:
    try:
        with open("/proc/net/route") as f:
            for line in f.readlines()[1:]:
                p = line.split()
                if len(p) >= 3 and p[1] == "00000000":
                    return socket.inet_ntoa(struct.pack("<L", int(p[2], 16)))
    except OSError:
        pass
    ip = local_ip()
    return ip.rsplit(".", 1)[0] + ".1" if ip != "127.0.0.1" else ""

def parse_targets(spec: str, max_hosts: int = 4096) -> list[str]:
    out: list[str] = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "/" in part:
            net = ipaddress.ip_network(part, strict=False)
            hosts = [str(h) for h in (net.hosts() if net.prefixlen < 31 else net)]
            out.extend(hosts or [str(net.network_address)])
        elif "-" in part:
            a, b = [x.strip() for x in part.split("-", 1)]
            start = ipaddress.IPv4Address(a)
            end = ipaddress.IPv4Address(b if "." in b else a.rsplit(".", 1)[0] + "." + b)
            if int(end) < int(start):
                raise ValueError(f"Geçersiz aralık: {part}")
            out.extend(str(ipaddress.IPv4Address(i)) for i in range(int(start), int(end) + 1))
        else:
            out.append(str(ipaddress.IPv4Address(part)))
    out = list(dict.fromkeys(out))
    if len(out) > max_hosts:
        raise ValueError(f"{len(out)} hedef çok fazla (sınır {max_hosts}).")
    return out

def is_lan_ip(ip: str) -> bool:
    """Yalnızca yerel/özel ağ adreslerine izin ver (internete karşı tarama kötüye kullanımını engeller)."""
    try:
        a = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return a.is_private or a.is_loopback or a.is_link_local

def ensure_lan_targets(targets: list[str]) -> list[str]:
    bad = [t for t in targets if not is_lan_ip(t)]
    if bad:
        raise ValueError(f"Yalnızca yerel ağ adresleri taranabilir (izinsiz: {', '.join(bad[:3])}"
                         + ("…" if len(bad) > 3 else "") + ")")
    return targets

def ip_key(ip: str):
    try:
        return int(ipaddress.IPv4Address(ip))
    except ValueError:
        return 0

def norm_mac(mac: str) -> str:
    return mac.replace("-", ":").upper()

def is_random_mac(mac: str) -> bool:
    try:
        return bool(int(norm_mac(mac).split(":")[0], 16) & 0x02)
    except (ValueError, IndexError):
        return False

def send_wol(mac: str, broadcast: str = "255.255.255.255") -> None:
    if not MAC_RE.match(mac):
        raise ValueError(f"Geçersiz MAC adresi: {mac}")
    raw = bytes.fromhex(norm_mac(mac).replace(":", ""))
    packet = b"\xff" * 6 + raw * 16
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    try:
        for port in (9, 7):
            s.sendto(packet, (broadcast, port))
    finally:
        s.close()

# ═══════════════════════════════════════════════════════════════════════
#  OUI DATABASE
# ═══════════════════════════════════════════════════════════════════════
CACHE = APP_HOME / "oui_cache.json"
IEEE_URL = "https://standards-oui.ieee.org/oui/oui.csv"

_BUILTIN_OUI = {
 "Raspberry Pi": "B8:27:EB DC:A6:32 E4:5F:01 D8:3A:DD 2C:CF:67",
 "Espressif (IoT/ESP)": "24:0A:C4 24:6F:28 30:AE:A4 84:F3:EB A4:CF:12 EC:FA:BC 7C:9E:BD CC:50:E3 8C:AA:B5 5C:CF:7F 68:C6:3A B4:E6:2D 84:0D:8E 18:FE:34 54:5A:A6 2C:F4:32 A0:20:A6 98:F4:AB 3C:71:BF 48:3F:DA 7C:DF:A1 AC:67:B2 BC:DD:C2 C4:4F:33 C8:2B:96 D8:A0:1D DC:4F:22 F4:CF:A2 FC:F5:C4",
 "Apple": "00:1C:B3 00:1E:52 00:21:E9 00:23:12 00:25:00 00:26:BB 3C:07:54 40:A6:D9 44:2A:60 58:55:CA 6C:40:08 70:56:81 78:31:C1 7C:6D:62 88:66:A5 98:FE:94 A4:B1:97 AC:87:A3 B8:8D:12 C8:69:CD D0:23:DB DC:2B:61 E0:F8:47 F0:B4:79 F4:5C:89",
 "Samsung": "00:12:FB 00:15:99 00:16:32 00:1A:8A 00:1D:25 00:21:19 00:24:54 08:08:C2 10:1D:C0 14:49:E0 18:67:B0 1C:62:B8 24:4B:81 28:BA:B5 30:19:66 34:23:BA 38:0A:94 40:0E:85 50:01:BB 5C:0A:5B 64:77:91 78:47:1D 84:25:DB 8C:71:F8 94:35:0A A0:82:1F AC:5F:3E B4:3A:28 C4:73:1E D0:22:BE E4:7C:F9 F0:25:B7 FC:A1:3E",
 "Xiaomi": "00:9E:C8 04:CF:8C 0C:1D:AF 14:F6:5A 18:59:36 28:E3:1F 34:CE:00 38:A4:ED 4C:49:E3 50:8F:4C 58:44:98 64:09:80 64:B4:73 74:23:44 7C:1D:D9 98:FA:E3 A0:86:C6 AC:C1:EE B0:E2:35 C4:6A:B7 D4:97:0B F0:B4:29 F4:8B:32 F8:A4:5F FC:64:BA",
 "TP-Link": "00:1D:0F 00:23:CD 14:CC:20 18:A6:F7 1C:3B:F3 30:B5:C2 50:C7:BF 54:E6:FC 64:66:B3 6C:E8:73 90:F6:52 98:DA:C4 A0:F3:C1 B0:4E:26 C0:25:E9 C4:6E:1F D8:07:B6 E8:DE:27 F4:F2:6D F8:D1:11",
 "Huawei": "00:1E:10 00:25:9E 00:46:4B 04:BD:70 0C:37:DC 14:B9:68 20:0B:C7 24:09:95 28:6E:D4 34:6B:D3 48:46:FB 54:A5:1B 70:72:3C 80:FB:06 88:53:D4 A4:CA:A0 CC:A2:23 D4:6E:5C E0:24:7F F8:01:13",
 "Intel": "00:1B:21 00:1C:BF 00:1E:64 00:1F:3B 00:22:FA 00:24:D6 3C:F8:62 4C:34:88 5C:51:4F 68:05:CA 80:86:F2 8C:EC:4B 9C:4E:36 A0:A8:CD B4:B6:76 F8:16:54",
 "Amazon": "00:FC:8B 0C:47:C9 18:74:2E 34:D2:70 38:F7:3D 40:A2:DB 44:65:0D 4C:EF:C0 50:DC:E7 68:37:E9 74:C2:46 84:D6:D0 A0:02:DC AC:63:BE F0:27:2D FC:65:DE",
 "Google": "00:1A:11 3C:5A:B4 54:60:09 94:EB:2C F4:F5:D8 F4:F5:E8 30:FD:38 20:DF:B9 48:D6:D5 58:CB:52 A4:77:33 D8:6C:63 F8:8F:CA",
 "Sony": "00:13:A9 00:1D:0D 00:1F:A7 00:24:BE 04:5D:4B 10:4F:A8 24:21:24 30:F9:ED 40:B8:37 54:42:49 78:84:3C AC:9B:0A F8:D0:AC FC:F1:52",
 "Microsoft": "00:0D:3A 00:12:5A 00:17:FA 00:50:F2 28:18:78 60:45:BD 7C:1E:52 B4:AE:2B C8:3F:26 DC:B4:C4",
 "Cisco/Linksys": "00:00:0C 00:1A:A1 00:25:9C 58:6D:8F 68:BC:0C C0:C1:C0",
 "Netgear": "00:09:5B 00:14:6C 00:1B:2F 00:1E:2A 00:1F:33 20:4E:7F 30:46:9A 4C:60:DE A0:40:A0 C0:3F:0E E0:91:F5",
 "D-Link": "00:05:5D 00:0D:88 00:11:95 00:13:46 00:15:E9 00:17:9A 00:19:5B 00:1B:11 00:1C:F0 00:1E:58 00:21:91 00:22:B0 00:24:01 00:26:5A 14:D6:4D 1C:7E:E5 28:10:7B 34:08:04 90:94:E4 B8:A3:86 C8:BE:19 F0:7D:68",
 "ASUS": "00:0C:6E 00:11:2F 00:15:F2 00:1A:92 00:1D:60 00:1E:8C 00:22:15 00:23:54 00:24:8C 04:D4:C4 08:60:6E 10:BF:48 14:DA:E9 1C:87:2C 2C:56:DC 30:85:A9 38:2C:4A 40:16:7E 50:46:5D 54:04:A6 60:45:CB 70:8B:CD 74:D0:2B 78:24:AF 88:D7:F6 90:E6:BA AC:22:0B B0:6E:BF C8:60:00 D0:17:C2 D8:50:E6 E0:3F:49 F0:79:59 F4:6D:04",
 "LG": "00:1C:62 00:1E:75 00:1F:6B 00:22:A9 00:24:83 00:25:E5 00:26:E2 00:34:DA 10:68:3F 14:C9:13 2C:54:CF 34:4D:F7 3C:BD:D8 40:B0:FA 58:A2:B5 64:99:5D 74:A7:22 88:C9:D0 A8:23:FE AC:0D:1B C4:43:8F C8:08:E9 CC:2D:8C E8:92:A4 F8:95:C7",
 "Realtek": "00:E0:4C",
 "Dell": "00:06:5B 00:08:74 00:0B:DB 00:0D:56 00:0F:1F 00:11:43 00:12:3F 00:13:72 00:14:22 00:15:C5 00:16:F0 00:18:8B 00:19:B9 00:1A:A0 00:1C:23 00:1D:09 00:1E:4F 00:21:70 00:21:9B 00:22:19 00:23:AE 00:24:E8 00:25:64 00:26:B9 14:FE:B5 18:03:73 18:A9:9B 24:B6:FD 34:17:EB 44:A8:42 54:9F:35 64:00:6A 78:45:C4 84:2B:2B 90:B1:1C B0:83:FE B8:2A:72 C8:1F:66 D0:67:E5 D4:AE:52 EC:F4:BB F0:1F:AF F8:B1:56 F8:BC:12",
 "HP": "00:01:E6 00:01:E7 00:02:A5 00:04:EA 00:08:02 00:0A:57 00:0B:CD 00:0D:9D 00:0E:7F 00:0F:20 00:0F:61 00:10:83 00:11:0A 00:11:85 00:12:79 00:13:21 00:14:38 00:14:C2 00:15:60 00:16:35 00:17:08 00:17:A4 00:18:71 00:18:FE 00:19:BB 00:1A:4B 00:1B:78 00:1C:C4 00:1E:0B 00:1F:29 00:21:5A 00:22:64 00:23:7D 00:24:81 00:25:B3 00:26:55 00:30:6E 00:50:8B 00:60:B0 08:00:09 1C:C1:DE 2C:27:D7 3C:D9:2B 40:B9:3C 44:31:92 48:DF:37 5C:B9:01 64:51:06 68:B5:99 70:10:6F 78:E3:B5 80:C1:6E 84:34:97 9C:B6:54 A0:D3:C1 A4:5D:36 B0:5A:DA B4:99:BA C0:91:34 C4:34:6B D4:85:64 D8:D3:85 E4:11:5B EC:B1:D7 F4:CE:46 FC:15:B4",
 "Lenovo (LCFC)": "50:7B:9D 68:F7:28",
 "QEMU/KVM (sanal)": "52:54:00",
 "VMware (sanal)": "00:0C:29 00:50:56 00:05:69 00:1C:14",
 "VirtualBox (sanal)": "08:00:27",
 "Xen (sanal)": "00:16:3E",
 "Parallels (sanal)": "00:1C:42",
}

def _build_oui() -> dict:
    db = {}
    for vendor, prefixes in _BUILTIN_OUI.items():
        for p in prefixes.split():
            db[p] = vendor
    try:
        db.update(json.loads(CACHE.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        pass
    return db

_DB = _build_oui()

def oui_lookup(mac: str | None) -> str:
    if not mac:
        return ""
    if is_random_mac(mac):
        return "Rastgele MAC (özel/gizlilik)"
    return _DB.get(norm_mac(mac)[:8], "Bilinmiyor")

def oui_update(timeout: float = 30.0) -> int:
    with urllib.request.urlopen(IEEE_URL, timeout=timeout) as r:
        text = r.read().decode("utf-8", "replace")
    db = {}
    for row in csv.DictReader(io.StringIO(text)):
        if row.get("Registry") == "MA-L":
            a = row.get("Assignment", "")
            if len(a) == 6:
                p = ":".join(a[i:i+2] for i in (0, 2, 4)).upper()
                db[p] = row.get("Organization Name", "").strip()
    CACHE.parent.mkdir(parents=True, exist_ok=True)
    CACHE.write_text(json.dumps(db), encoding="utf-8")
    _DB.update(db)
    return len(db)

# ═══════════════════════════════════════════════════════════════════════
#  STORE (SQLite)
# ═══════════════════════════════════════════════════════════════════════
DB_PATH = APP_HOME / "inventory.db"

class Store:
    def __init__(self, path: Path | str = DB_PATH):
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.db = sqlite3.connect(str(p), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS devices(
            key TEXT PRIMARY KEY, ip TEXT, mac TEXT, hostname TEXT, vendor TEXT,
            type TEXT, ports TEXT, alias TEXT, first_seen REAL, last_seen REAL, online INTEGER);
        CREATE TABLE IF NOT EXISTS scans(ts REAL, hosts_up INTEGER, scanned INTEGER, duration REAL);
        CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE IF NOT EXISTS networks(
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT DEFAULT '', ssid TEXT DEFAULT '',
            bssid TEXT DEFAULT '', subnet TEXT DEFAULT '', gw_ip TEXT DEFAULT '', gw_mac TEXT DEFAULT '',
            lat REAL, lng REAL, acc REAL, loc_src TEXT DEFAULT '', loc_ts REAL, address TEXT DEFAULT '',
            first_seen REAL, last_seen REAL, scan_count INTEGER DEFAULT 0, last_up INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS geocache(key TEXT PRIMARY KEY, address TEXT, ts REAL);
        CREATE TABLE IF NOT EXISTS aps(
            bssid TEXT PRIMARY KEY, ssid TEXT DEFAULT '', security TEXT DEFAULT '', freq INTEGER,
            channel INTEGER, width INTEGER, best_level INTEGER, lat REAL, lng REAL, acc REAL,
            first_seen REAL, last_seen REAL, last_level INTEGER, seen_count INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS wifi_scans(ts REAL, lat REAL, lng REAL, acc REAL, count INTEGER, src TEXT);
        """)
        for table, col, decl in (("devices", "banners", "TEXT DEFAULT '{}'"),
                                 ("devices", "notes", "TEXT DEFAULT ''"),
                                 ("devices", "network_id", "INTEGER"),
                                 ("scans", "network_id", "INTEGER"),
                                 ("scans", "lat", "REAL"), ("scans", "lng", "REAL"),
                                 ("scans", "acc", "REAL"), ("scans", "targets", "TEXT DEFAULT ''")):
            try:
                self.db.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")
            except sqlite3.OperationalError:
                pass
        self.db.commit()

    @staticmethod
    def key_of(dev: dict) -> str:
        return dev.get("mac") or ("ip:" + dev["ip"])

    def snapshot(self) -> dict:
        with self.lock:
            return {r["key"]: dict(r) for r in self.db.execute("SELECT * FROM devices")}

    def upsert_scan(self, devices: list[dict], scanned: int = 0, duration: float = 0.0,
                    scope: set | None = None, network_id: int | None = None,
                    loc: dict | None = None, targets: str = "") -> dict:
        now = time.time()
        prev = self.snapshot()
        diff = {"new": [], "gone": [], "changed": []}
        seen = set()

        def same_net(old) -> bool:
            # Aynı adres aralığını kullanan başka bir ağın (ör. ev/iş 192.168.1.0/24) cihazları
            # "ayrıldı" sayılmaz; yalnızca bu ağın (veya ağı henüz bilinmeyen) cihazları.
            return network_id is None or old.get("network_id") in (None, network_id)

        with self.lock:
            for d in devices:
                k = self.key_of(d)
                seen.add(k)
                old = prev.get(k)
                ports = json.dumps(d.get("ports", []))
                banners = json.dumps(d.get("banner", {}))
                if old is None:
                    diff["new"].append(d)
                    self.db.execute("""INSERT INTO devices(
                        key, ip, mac, hostname, vendor, type, ports, alias, first_seen, last_seen, online, banners, notes)
                        VALUES(?,?,?,?,?,?,?,?,?,?,1,?,?)""",
                        (k, d["ip"], d.get("mac",""), d.get("hostname",""), d.get("vendor",""),
                         d.get("type",""), ports, "", now, now, banners, ""))
                else:
                    for field, new in (("ip", d["ip"]), ("ports", ports)):
                        if old[field] != new and old["online"]:
                            diff["changed"].append({"key": k, "ip": d["ip"], "field": field,
                                                    "old": old[field], "new": new})
                    hn = d.get("hostname") or old.get("hostname") or ""
                    self.db.execute("""UPDATE devices SET ip=?, mac=?, hostname=?, vendor=?, type=?,
                        ports=?, banners=?, last_seen=?, online=1 WHERE key=?""",
                        (d["ip"], d.get("mac",""), hn, d.get("vendor",""),
                         d.get("type",""), ports, banners, now, k))
                if network_id is not None:
                    self.db.execute("UPDATE devices SET network_id=? WHERE key=?", (network_id, k))
            for k, old in prev.items():
                if k in seen or not old["online"]:
                    continue
                if not same_net(old):
                    # Başka ağın cihazı: şu an erişilemez, sessizce çevrimdışı say (uyarı yok)
                    self.db.execute("UPDATE devices SET online=0 WHERE key=?", (k,))
                elif scope is None or old["ip"] in scope:
                    diff["gone"].append(dict(old))
                    self.db.execute("UPDATE devices SET online=0 WHERE key=?", (k,))
            loc = loc or {}
            self.db.execute("INSERT INTO scans(ts, hosts_up, scanned, duration, network_id, lat, lng, acc, targets) "
                            "VALUES(?,?,?,?,?,?,?,?,?)",
                            (now, len(devices), scanned, duration, network_id,
                             loc.get("lat"), loc.get("lng"), loc.get("acc"), targets[:200]))
            if network_id is not None:
                self.db.execute("UPDATE networks SET scan_count=scan_count+1, last_seen=?, last_up=? WHERE id=?",
                                (now, len(devices), network_id))
            self.db.commit()
        return diff

    # ── Ağlar (tarama yapılan yerler) ─────────────────────────────────────
    def match_network(self, ctx: dict) -> int:
        """Ağ kimliği: önce ağ geçidi MAC'i, sonra SSID+alt ağ, en son yalnızca alt ağ.
        Bulunamazsa yeni kayıt açar; eksik alanları (SSID, MAC) sonradan tamamlar."""
        gw_mac = (ctx.get("gw_mac") or "").upper()
        ssid, subnet = ctx.get("ssid") or "", ctx.get("subnet") or ""
        now = time.time()
        with self.lock:
            row = None
            if gw_mac:
                row = self.db.execute("SELECT * FROM networks WHERE gw_mac=? ORDER BY last_seen DESC",
                                      (gw_mac,)).fetchone()
            if row is None and ssid:
                row = self.db.execute("SELECT * FROM networks WHERE ssid=? AND subnet=? ORDER BY last_seen DESC",
                                      (ssid, subnet)).fetchone()
            if row is None and subnet:
                row = self.db.execute(
                    "SELECT * FROM networks WHERE subnet=? AND (ssid='' OR ssid=?) AND (gw_mac='' OR gw_mac=?) "
                    "ORDER BY last_seen DESC", (subnet, ssid, gw_mac)).fetchone()
            if row is None:
                cur = self.db.execute(
                    "INSERT INTO networks(ssid, bssid, subnet, gw_ip, gw_mac, first_seen, last_seen) "
                    "VALUES(?,?,?,?,?,?,?)",
                    (ssid, ctx.get("bssid") or "", subnet, ctx.get("gw_ip") or "", gw_mac, now, now))
                self.db.commit()
                return cur.lastrowid
            upd = {k: v for k, v in (("ssid", ssid), ("bssid", ctx.get("bssid") or ""),
                                     ("gw_mac", gw_mac), ("gw_ip", ctx.get("gw_ip") or ""),
                                     ("subnet", subnet)) if v and v != row[k]}
            if upd:
                sets = ", ".join(f"{k}=?" for k in upd)
                self.db.execute(f"UPDATE networks SET {sets} WHERE id=?", (*upd.values(), row["id"]))
                self.db.commit()
            return row["id"]

    def network(self, nid: int) -> dict | None:
        with self.lock:
            r = self.db.execute("SELECT * FROM networks WHERE id=?", (nid,)).fetchone()
        return self._net_row(r) if r else None

    def networks(self) -> list[dict]:
        with self.lock:
            rows = [dict(r) for r in self.db.execute("SELECT * FROM networks ORDER BY last_seen DESC")]
            counts = {r["network_id"]: (r["total"], r["up"]) for r in self.db.execute(
                "SELECT network_id, COUNT(*) total, SUM(online) up FROM devices GROUP BY network_id")}
        out = []
        for r in rows:
            r = self._net_row(r)
            r["devices_total"], r["devices_online"] = counts.get(r["id"], (0, 0))
            r["devices_online"] = r["devices_online"] or 0
            out.append(r)
        return out

    @staticmethod
    def _net_row(r) -> dict:
        r = dict(r)
        r["label"] = r.get("name") or r.get("ssid") or (f"Ağ {r['subnet']}" if r.get("subnet") else f"Ağ #{r['id']}")
        return r

    def set_network_location(self, nid: int, lat: float | None, lng: float | None,
                             acc: float | None, src: str, force: bool = False) -> bool:
        """Konumu yazar. Elle (harita/Telegram) verilen konum otomatik ölçümlerle ezilmez;
        otomatik ölçümlerde yalnızca daha isabetli olan kabul edilir."""
        with self.lock:
            r = self.db.execute("SELECT lat, acc, loc_src FROM networks WHERE id=?", (nid,)).fetchone()
            if r is None:
                return False
            if not force and r["lat"] is not None:
                if r["loc_src"] == "manual":
                    return False
                if acc is not None and r["acc"] is not None and acc >= r["acc"] * 0.8:
                    return False
            if lat is None:
                self.db.execute("UPDATE networks SET lat=NULL, lng=NULL, acc=NULL, loc_src='', loc_ts=NULL, "
                                "address='' WHERE id=?", (nid,))
            else:
                self.db.execute("UPDATE networks SET lat=?, lng=?, acc=?, loc_src=?, loc_ts=?, address='' "
                                "WHERE id=?", (round(lat, 6), round(lng, 6), acc, src, time.time(), nid))
            self.db.commit()
            return True

    def set_network_field(self, nid: int, field: str, value: str) -> bool:
        if field not in ("name", "address"):
            raise ValueError("alan")
        with self.lock:
            cur = self.db.execute(f"UPDATE networks SET {field}=? WHERE id=?", (value, nid))
            self.db.commit()
            return cur.rowcount > 0

    def delete_network(self, nid: int) -> bool:
        with self.lock:
            cur = self.db.execute("DELETE FROM networks WHERE id=?", (nid,))
            self.db.execute("UPDATE devices SET network_id=NULL WHERE network_id=?", (nid,))
            self.db.execute("UPDATE scans SET network_id=NULL WHERE network_id=?", (nid,))
            self.db.commit()
            return cur.rowcount > 0

    def scan_points(self, limit: int = 500) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.db.execute(
                "SELECT ts, hosts_up, network_id, lat, lng, acc FROM scans WHERE lat IS NOT NULL "
                "ORDER BY ts DESC LIMIT ?", (limit,))]

    # ── Çevredeki Wi-Fi ağları (erişim noktaları) ─────────────────────────
    def record_aps(self, aps: list[dict], loc: dict | None, src: str) -> dict:
        """Bir Wi-Fi taramasının sonuçlarını kaydeder. Erişim noktasının konumu, sinyalin en
        güçlü alındığı yerdir (yaklaşık; telefon o sırada neredeyse modem oraya yakındır)."""
        now = time.time()
        new = 0
        with self.lock:
            for a in aps:
                b = a["bssid"]
                row = self.db.execute("SELECT best_level, lat FROM aps WHERE bssid=?", (b,)).fetchone()
                lvl = a.get("level")
                if row is None:
                    new += 1
                    self.db.execute(
                        "INSERT INTO aps(bssid, ssid, security, freq, channel, width, best_level, lat, lng, acc, "
                        "first_seen, last_seen, last_level, seen_count) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,1)",
                        (b, a["ssid"], a["security"], a.get("freq"), a.get("channel"), a.get("width"), lvl,
                         loc and loc["lat"], loc and loc["lng"], loc and loc.get("acc"), now, now, lvl))
                    continue
                better = loc is not None and (row["lat"] is None or (lvl is not None and
                                                                     (row["best_level"] is None or lvl > row["best_level"])))
                self.db.execute(
                    "UPDATE aps SET ssid=CASE WHEN ?<>'' THEN ? ELSE ssid END, security=?, freq=?, channel=?, width=?, "
                    "last_seen=?, last_level=?, seen_count=seen_count+1 WHERE bssid=?",
                    (a["ssid"], a["ssid"], a["security"], a.get("freq"), a.get("channel"), a.get("width"),
                     now, lvl, b))
                if better:
                    self.db.execute("UPDATE aps SET best_level=?, lat=?, lng=?, acc=? WHERE bssid=?",
                                    (lvl, loc["lat"], loc["lng"], loc.get("acc"), b))
            self.db.execute("INSERT INTO wifi_scans VALUES(?,?,?,?,?,?)",
                            (now, loc and loc["lat"], loc and loc["lng"], loc and loc.get("acc"), len(aps), src))
            self.db.commit()
        return {"count": len(aps), "new": new, "ts": now}

    def aps(self, limit: int = 3000) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.db.execute(
                "SELECT * FROM aps ORDER BY last_seen DESC LIMIT ?", (limit,))]

    def last_wifi_scan(self) -> dict | None:
        with self.lock:
            r = self.db.execute("SELECT * FROM wifi_scans ORDER BY ts DESC LIMIT 1").fetchone()
        return dict(r) if r else None

    def geocache_get(self, key: str) -> str | None:
        with self.lock:
            r = self.db.execute("SELECT address FROM geocache WHERE key=?", (key,)).fetchone()
        return r["address"] if r else None

    def geocache_put(self, key: str, address: str):
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO geocache VALUES(?,?,?)", (key, address, time.time()))
            self.db.commit()

    def set_alias(self, key: str, alias: str) -> bool:
        with self.lock:
            cur = self.db.execute("UPDATE devices SET alias=? WHERE key=?", (alias, key))
            self.db.commit()
            return cur.rowcount > 0

    def set_notes(self, key: str, notes: str) -> bool:
        with self.lock:
            cur = self.db.execute("UPDATE devices SET notes=? WHERE key=?", (notes, key))
            self.db.commit()
            return cur.rowcount > 0

    def devices(self, online_only: bool = False) -> list[dict]:
        with self.lock:
            q = "SELECT * FROM devices" + (" WHERE online=1" if online_only else "")
            rows = [dict(r) for r in self.db.execute(q)]
        for r in rows:
            r["ports"] = json.loads(r["ports"] or "[]")
            r["banners"] = json.loads(r.get("banners") or "{}")
            r["notes"] = r.get("notes") or ""
        return sorted(rows, key=lambda r: ip_key(r["ip"]))

    def history(self, limit: int = 50) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.db.execute(
                "SELECT * FROM scans ORDER BY ts DESC LIMIT ?", (limit,))]

    def get_setting(self, key: str, default: str = "") -> str:
        with self.lock:
            row = self.db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
            return row["value"] if row else default

    def set_setting(self, key: str, value: str) -> None:
        with self.lock:
            self.db.execute(
                "INSERT INTO settings(key,value) VALUES(?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))
            self.db.commit()

# ═══════════════════════════════════════════════════════════════════════
#  SCANNER (Zero-Subprocess Pure Asyncio + mDNS/SSDP Discovery)
# ═══════════════════════════════════════════════════════════════════════
PORT_SETS = {
    "fast":   [21,22,23,25,53,80,110,139,143,443,445,554,993,995,1883,3306,3389,5000,5555,8000,8008,8080,8443,9100],
    "common": sorted(set([21,22,23,25,53,67,80,81,110,111,123,135,137,138,139,143,161,389,443,445,465,515,548,554,587,631,873,993,995,1080,1433,1521,1723,1883,2049,2082,2083,3000,3128,3306,3389,4444,5000,5001,5432,5555,5900,5901,6379,6666,7000,7070,7676,8000,8001,8008,8009,8060,8080,8081,8086,8088,8090,8443,8554,8883,8888,9000,9090,9100,9999,27017,32400,49152,51413])),
    "full":   list(range(1, 1025)),
}
SERVICE_NAMES = {
 21:"ftp",22:"ssh",23:"telnet",25:"smtp",53:"dns",67:"dhcp",80:"http",81:"http-alt",
 110:"pop3",111:"rpcbind",123:"ntp",135:"msrpc",137:"netbios-ns",139:"netbios",
 143:"imap",161:"snmp",389:"ldap",443:"https",445:"smb",465:"smtps",515:"printer",
 548:"afp",554:"rtsp",587:"smtp",631:"ipp",873:"rsync",993:"imaps",995:"pop3s",
 1080:"socks",1433:"mssql",1521:"oracle",1723:"pptp",1883:"mqtt",2049:"nfs",
 3000:"dev-http",3128:"proxy",3306:"mysql",3389:"rdp",5000:"upnp/http",5001:"synology",
 5432:"postgres",5555:"adb",5900:"vnc",6379:"redis",7000:"airplay",7676:"smarttv",
 8000:"http-alt",8008:"chromecast",8009:"castv2",8060:"roku",8080:"http-proxy",
 8081:"http-alt",8086:"influx",8443:"https-alt",8554:"rtsp-alt",8883:"mqtts",
 9000:"sonarqube/php",9090:"prometheus",9100:"jetdirect",27017:"mongodb",32400:"plex"
}

PROBE_PORTS = (80, 443, 22, 445, 139, 8080, 8000, 53, 554, 5555, 8008, 62078)
HTTP_PORTS = {80, 81, 3000, 5000, 8000, 8080, 8081, 8088, 8090, 8888, 9000, 9090}
TLS_PORTS = {443, 8443}

TYPE_META = {
 "router": ("Ağ Geçidi / Router", "🌐"), "printer": ("Yazıcı", "🖨️"),
 "tv": ("TV / Yayın Cihazı", "📺"), "android": ("Android / TV Stick", "🤖"),
 "windows": ("Windows PC", "🖥️"), "apple": ("Apple Cihazı", "🍎"),
 "iot": ("IoT / Akıllı Cihaz", "💡"), "sbc": ("Raspberry Pi / SBC", "🍓"),
 "camera": ("Kamera / RTSP", "📷"), "nas": ("NAS / Dosya Sunucusu", "🗄️"),
 "server": ("Sunucu / Linux", "🐧"), "vm": ("Sanal Makine", "📦"),
 "phone": ("Telefon / Tablet", "📱"), "unknown": ("Bilinmeyen Cihaz", "❓"),
}

def parse_ports(spec: str) -> list[int]:
    if spec in PORT_SETS:
        return PORT_SETS[spec]
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-", 1)
            ports.update(range(int(a), int(b) + 1))
        elif part:
            ports.add(int(part))
    if not ports or [p for p in ports if not 1 <= p <= 65535]:
        raise ValueError(f"Geçersiz port listesi: {spec}")
    return sorted(ports)

async def _async_probe_host(ip: str, timeout: float = 0.35) -> bool:
    """Hiç subprocess (ping) açmadan saf asyncio TCP/UDP yoklaması (Signal 9 korumalı)."""
    # 1. ARP tablosunu uyandırmak için hafif UDP paketi gönder
    try:
        us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        us.setblocking(False)
        us.sendto(b"\x00", (ip, 9))
        us.close()
    except OSError:
        pass

    # 2. En yaygın portlara hızlı TCP bağlantı yoklaması (ConnectionRefusedError bile cihazın canlı olduğunu kanıtlar!)
    for port in PROBE_PORTS:
        writer = None
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
            return True
        except ConnectionRefusedError:
            return True
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            if writer:
                try:
                    writer.close()
                except Exception:
                    pass
    return False

def discover_mdns_ssdp(timeout: float = 1.2) -> dict[str, str]:
    """Sıfır bağımlılıkla mDNS (.local) ve SSDP (UPnP) sorgusu gönderip cihaz isimlerini toplar."""
    names: dict[str, str] = {}

    # 1. SSDP M-SEARCH (Akıllı TV, Chromecast, Router, Kamera, NAS)
    ssdp_msg = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        "MAN: \"ssdp:discover\"\r\n"
        "MX: 1\r\n"
        "ST: ssdp:all\r\n\r\n"
    ).encode("ascii")
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.settimeout(timeout)
        s.sendto(ssdp_msg, ("239.255.255.250", 1900))
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                data, addr = s.recvfrom(2048)
                text = data.decode("utf-8", "replace")
                ip = addr[0]
                m_srv = re.search(r"(?i)^SERVER:\s*(.+)$", text, re.M)
                if m_srv and ip not in names:
                    names[ip] = m_srv.group(1).strip()[:48]
            except socket.timeout:
                break
            except OSError:
                break
        s.close()
    except OSError:
        pass

    # 2. mDNS PTR sorgusu (_services._dns-sd._udp.local)
    mdns_query = (
        b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x09_services\x07_dns-sd\x04_udp\x05local\x00"
        b"\x00\x0c\x00\x01"
    )
    try:
        ms = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        ms.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ms.settimeout(timeout)
        ms.sendto(mdns_query, ("224.0.0.251", 5353))
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                data, addr = ms.recvfrom(2048)
                ip = addr[0]
                # Paket içindeki okunabilir .local / cihaz etiketlerini çıkar
                tokens = re.findall(rb"[A-Za-z0-9_-]{3,32}", data)
                clean = [t.decode("ascii") for t in tokens if t.lower() not in (
                    b"local", b"_tcp", b"_udp", b"_services", b"_dns-sd", b"arpa", b"in-addr")]
                if clean and ip not in names:
                    names[ip] = clean[0] + ".local"
            except socket.timeout:
                break
            except OSError:
                break
        ms.close()
    except OSError:
        pass

    return names

def read_arp() -> dict:
    table = {}
    try:
        with open("/proc/net/arp") as f:
            for line in f.readlines()[1:]:
                p = line.split()
                if len(p) >= 4 and p[3] != "00:00:00:00:00:00":
                    table[p[0]] = norm_mac(p[3])
        if table:
            return table
    except OSError:
        pass
    try:
        out = subprocess.run(["ip", "neigh"], capture_output=True, text=True, timeout=4).stdout
        for line in out.splitlines():
            m = re.search(r"(\d+\.\d+\.\d+\.\d+).*?lladdr\s+([0-9a-fA-F:]{17})", line)
            if m:
                table[m.group(1)] = norm_mac(m.group(2))
        if table:
            return table
    except (OSError, subprocess.TimeoutExpired):
        pass
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=4).stdout
        pat = re.compile(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:-]{17})")
        for m in pat.finditer(out):
            table[m.group(1)] = norm_mac(m.group(2))
    except (OSError, subprocess.TimeoutExpired):
        pass
    return table

async def scan_ports(ip: str, ports: list[int], concurrency: int = 80,
                     timeout: float = 0.45) -> list[int]:
    sem = asyncio.Semaphore(concurrency)
    open_ports: list[int] = []

    async def check(port: int):
        async with sem:
            writer = None
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port), timeout=timeout)
                open_ports.append(port)
            except (OSError, asyncio.TimeoutError):
                pass
            finally:
                if writer is not None:
                    try:
                        writer.close()
                    except Exception:
                        pass

    await asyncio.gather(*(check(p) for p in ports))
    return sorted(open_ports)

async def grab_banner(ip: str, port: int, timeout: float = 1.2) -> str:
    is_tls = port in TLS_PORTS
    try:
        if is_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port, ssl=ctx, server_hostname=""),
                timeout=timeout)
        else:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port), timeout=timeout)
    except (OSError, asyncio.TimeoutError, ssl.SSLError):
        return ""
    try:
        if port in HTTP_PORTS or is_tls:
            try:
                writer.write(
                    f"GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: LanRadar/3.0\r\n\r\n".encode())
                await writer.drain()
                data = await asyncio.wait_for(reader.read(1024), timeout=timeout)
                return data.decode("utf-8", "replace")[:400]
            except Exception:
                return ""
        try:
            data = await asyncio.wait_for(reader.read(512), timeout=0.9)
            return data.decode("utf-8", "replace")[:256]
        except Exception:
            return ""
    finally:
        try:
            writer.close()
        except Exception:
            pass

def resolve_hostname(ip: str, timeout: float = 0.8) -> str:
    old = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        return socket.gethostbyaddr(ip)[0]
    except (OSError, socket.herror, socket.gaierror):
        return ""
    finally:
        socket.setdefaulttimeout(old)

def fingerprint(ip: str, mac: str | None, vendor: str, hostname: str,
                ports: list[int], banners: dict) -> tuple[str, str]:
    banner_text = " ".join(banners.values()).lower()
    hn = (hostname or "").lower()
    v = (vendor or "").lower()
    if ip == gateway_ip():
        return "router", TYPE_META["router"][0]
    if any(p in ports for p in (515, 631, 9100)) or "printer" in banner_text:
        return "printer", TYPE_META["printer"][0]
    if 5555 in ports or "android" in banner_text or "android" in hn:
        return "android", TYPE_META["android"][0]
    if any(p in ports for p in (7676, 8008, 8009, 8060)) or "tv" in hn or "roku" in hn or "bravia" in hn or "tizen" in banner_text:
        return "tv", TYPE_META["tv"][0]
    if 32400 in ports or 5001 in ports or "nas" in hn or "synology" in banner_text:
        return "nas", TYPE_META["nas"][0]
    if 3389 in ports or "windows" in banner_text:
        return "windows", TYPE_META["windows"][0]
    if "apple" in v or 62078 in ports or "iphone" in hn or "ipad" in hn or "macbook" in hn:
        return "apple", TYPE_META["apple"][0]
    if "raspberry" in v or "raspberry" in hn:
        return "sbc", TYPE_META["sbc"][0]
    if 554 in ports or 8554 in ports or "camera" in hn or "hikvision" in v or "dahua" in v:
        return "camera", TYPE_META["camera"][0]
    if any(k in v for k in ("qemu", "vmware", "virtualbox", "xen", "parallels")):
        return "vm", TYPE_META["vm"][0]
    if "espressif" in v or 1883 in ports or "iot" in hn or "esp" in hn:
        return "iot", TYPE_META["iot"][0]
    if "phone" in hn or "galaxy" in hn or "redmi" in hn or "oneplus" in hn or "samsung" in v or "xiaomi" in v:
        return "phone", TYPE_META["phone"][0]
    if "linux" in banner_text or 22 in ports:
        return "server", TYPE_META["server"][0]
    return "unknown", TYPE_META["unknown"][0]

async def _async_scan_network(targets: list[str], ports: list[int],
                              on_device=None, concurrency: int = 80) -> tuple[list[dict], dict]:
    t0 = time.time()
    devices: list[dict] = []
    host_sem = asyncio.Semaphore(40 if IN_TERMUX else 120)
    alive_set: set[str] = set()

    # 1. Pasif/Multicast mDNS & SSDP keşfi
    loop = asyncio.get_running_loop()
    mdns_names = await loop.run_in_executor(None, discover_mdns_ssdp, 1.0)
    for ip in mdns_names:
        if ip in targets:
            alive_set.add(ip)

    # 2. Saf Asyncio TCP/UDP Host Keşfi (Sıfır Subprocess -> Signal 9 olmaz)
    async def probe(ip: str):
        async with host_sem:
            if await _async_probe_host(ip, timeout=0.35):
                alive_set.add(ip)

    await asyncio.gather(*(probe(ip) for ip in targets))

    # 3. ARP / Komşu tablosunu oku (UDP paketleriyle tazelenmiş tablo)
    arp = read_arp()
    for ip in arp:
        if ip in targets:
            alive_set.add(ip)

    alive = sorted(alive_set, key=ip_key)

    # 4. Canlı cihazlarda Port Tarama ve Banner Yakalama
    for ip in alive:
        open_ports = await scan_ports(ip, ports, concurrency=concurrency, timeout=0.45)
        banners: dict[int, str] = {}
        for p in open_ports[:6]:
            if p in HTTP_PORTS or p in TLS_PORTS or p in (21, 22, 23, 25):
                b = await grab_banner(ip, p)
                if b:
                    banners[p] = b
        mac = arp.get(ip)
        vendor = oui_lookup(mac) if mac else ""
        hostname = mdns_names.get(ip) or await loop.run_in_executor(None, resolve_hostname, ip, 0.6)
        dtype, dlabel = fingerprint(ip, mac, vendor, hostname, open_ports, banners)
        dev = {
            "ip": ip, "mac": mac or "", "hostname": hostname or "",
            "vendor": vendor or "", "type": dtype, "type_label": dlabel,
            "ports": open_ports,
            "banners": {str(k): v for k, v in banners.items()},
        }
        devices.append(dev)
        if on_device:
            try:
                on_device(dev)
            except Exception:
                pass

    stats = {
        "scanned": len(targets), "hosts_up": len(alive),
        "duration": round(time.time() - t0, 2),
    }
    return devices, stats

def scan_network(targets: list[str], ports: list[int] | None = None,
                 on_device=None, concurrency: int = 80) -> tuple[list[dict], dict]:
    if ports is None:
        ports = PORT_SETS["fast"]
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(_async_scan_network(targets, ports, on_device, concurrency))
    finally:
        loop.close()

def measure_latency(ip: str, timeout: float = 1.0) -> float | None:
    """Seçili cihazın TCP tepki süresini (ms) ölçer."""
    for port in (80, 443, 22, 445, 8080, 53, 5555, 7):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        t0 = time.perf_counter()
        try:
            s.connect((ip, port))
            return round((time.perf_counter() - t0) * 1000, 1)
        except ConnectionRefusedError:
            return round((time.perf_counter() - t0) * 1000, 1)
        except OSError:
            pass
        finally:
            s.close()
    return None

# ═══════════════════════════════════════════════════════════════════════
#  TUNNEL (Cloudflare Quick Tunnel)
# ═══════════════════════════════════════════════════════════════════════
CLOUDFLARED_DIR = APP_HOME / "bin"
URL_RE = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com")

GH_RELEASE_API = "https://api.github.com/repos/cloudflare/cloudflared/releases/latest"

def _cloudflared_asset_name() -> str:
    sysname = platform.system().lower()
    arch = platform.machine().lower()
    if arch in ("x86_64", "amd64"):        arch = "amd64"
    elif arch in ("aarch64", "arm64"):     arch = "arm64"
    elif arch in ("armv7l", "armv6l", "arm"): arch = "arm"
    elif arch in ("i386", "i686", "x86"):  arch = "386"
    else:                                   arch = "amd64"
    if sysname == "windows":
        return f"cloudflared-windows-{arch}.exe"
    if sysname == "darwin":
        # macOS sürümleri .tgz olarak yayınlanıyor; elle kurulum öneriyoruz.
        raise RuntimeError("macOS için cloudflared'i 'brew install cloudflared' ile kurun.")
    return f"cloudflared-linux-{arch}"

def ensure_cloudflared() -> str:
    """cloudflared'i bulur; yoksa GitHub'dan indirir ve SHA-256 özetini doğrular."""
    env_path = os.environ.get("CLOUDFLARED_PATH")      # Android APK: nativeLibraryDir içindeki ikili
    if env_path and os.access(env_path, os.X_OK):
        return env_path
    path = shutil.which("cloudflared")
    if path:
        return path
    CLOUDFLARED_DIR.mkdir(parents=True, exist_ok=True)
    exe = CLOUDFLARED_DIR / ("cloudflared.exe" if platform.system() == "Windows" else "cloudflared")
    if exe.exists():
        return str(exe)
    if IN_TERMUX:
        raise RuntimeError("Termux'ta önce kurun: pkg install cloudflared")

    name = _cloudflared_asset_name()
    req = urllib.request.Request(GH_RELEASE_API, headers={
        "Accept": "application/vnd.github+json", "User-Agent": "LanRadar"})
    with urllib.request.urlopen(req, timeout=30) as r:
        release = json.loads(r.read())
    asset = next((a for a in release.get("assets", []) if a.get("name") == name), None)
    if not asset:
        raise RuntimeError(f"cloudflared sürümünde '{name}' bulunamadı.")
    digest = (asset.get("digest") or "")
    if not digest.startswith("sha256:"):
        raise RuntimeError("cloudflared için SHA-256 özeti alınamadı; güvenlik nedeniyle "
                           "indirme iptal edildi. Lütfen cloudflared'i elle kurun.")
    expected = digest.split(":", 1)[1].lower()

    tmp = exe.with_suffix(exe.suffix + ".part")
    h = hashlib.sha256()
    with urllib.request.urlopen(asset["browser_download_url"], timeout=120) as r, open(tmp, "wb") as f:
        while True:
            chunk = r.read(1 << 16)
            if not chunk:
                break
            h.update(chunk)
            f.write(chunk)
    if h.hexdigest().lower() != expected:
        tmp.unlink(missing_ok=True)
        raise RuntimeError("cloudflared SHA-256 doğrulaması BAŞARISIZ — dosya silindi.")
    if platform.system() != "Windows":
        os.chmod(tmp, 0o755)
    os.replace(tmp, exe)
    return str(exe)

class QuickTunnel:
    def __init__(self, port: int):
        self.port = port
        self.proc: subprocess.Popen | None = None
        self.url: str | None = None
        self._ready = threading.Event()

    def start(self, timeout: float = 30.0) -> str:
        if self.proc:
            return self.url or ""
        exe = ensure_cloudflared()
        cmd = [exe, "tunnel", "--url", f"http://127.0.0.1:{self.port}", "--no-autoupdate"]
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, text=True, bufsize=1)
        def reader():
            assert self.proc and self.proc.stdout
            for line in self.proc.stdout:
                m = URL_RE.search(line)
                if m and not self.url:
                    self.url = m.group(0)
                    self._ready.set()
                if self.proc.poll() is not None:
                    break
            self._ready.set()
        threading.Thread(target=reader, daemon=True).start()
        if not self._ready.wait(timeout):
            self.stop()
            raise TimeoutError("Cloudflare tüneli zaman aşımına uğradı.")
        if not self.url:
            self.stop()
            raise RuntimeError("Tünel URL'si alınamadı.")
        return self.url

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc = None
        self.url = None
        self._ready.clear()

    @property
    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

# ═══════════════════════════════════════════════════════════════════════
#  TELEGRAM
# ═══════════════════════════════════════════════════════════════════════
TG_API = "https://api.telegram.org/bot{token}/{method}"

def _tg_call(token: str, method: str, payload: dict, timeout: float = 15,
             files: dict | None = None) -> dict:
    url = TG_API.format(token=token, method=method)
    if files:                                   # multipart (sendDocument)
        boundary = "lanradar" + secrets.token_hex(12)
        parts = []
        for k, v in payload.items():
            parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n'
                         f'{v if isinstance(v, str) else json.dumps(v)}\r\n'.encode())
        for k, (fname, data, ctype) in files.items():
            parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"; filename="{fname}"\r\n'
                         f'Content-Type: {ctype}\r\n\r\n'.encode() + data + b"\r\n")
        parts.append(f"--{boundary}--\r\n".encode())
        req = urllib.request.Request(url, data=b"".join(parts),
                                     headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})
    else:
        req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
        try:
            desc = json.loads(body).get("description", body)
        except ValueError:
            desc = body
        hints = {401: "bot token yanlış", 404: "bot token yanlış",
                 400: "chat ID yanlış ya da bota henüz /start yazılmadı",
                 403: "bot engellenmiş ya da gruba eklenmemiş"}
        raise RuntimeError(f"Telegram {e.code}: {desc}"
                           + (f" ({hints[e.code]})" if e.code in hints else "")) from e
    except urllib.error.URLError as e:
        r = e.reason
        if isinstance(r, ssl.SSLError) or "CERTIFICATE" in str(r).upper():
            raise RuntimeError(f"HTTPS sertifika hatası: {r}") from e
        raise RuntimeError(f"Telegram'a ulaşılamadı (internet/DNS): {r}") from e

def tg_esc(value) -> str:
    """Telegram HTML modu için güvenli kaçış (cihaz adındaki _ * < > mesajı bozmaz)."""
    return html.escape(str(value if value is not None else ""), quote=False)

def tg_send_message(token: str, chat_id: str, text: str, reply_markup: dict | None = None) -> dict:
    """`text` HTML biçimindedir; içine eklenen dış veriler tg_esc() ile kaçışlanmalıdır."""
    if not token or not chat_id:
        raise ValueError("Telegram token ve chat_id zorunlu.")
    payload: dict = {"chat_id": chat_id, "text": text, "parse_mode": "HTML",
                     "disable_web_page_preview": True}
    if reply_markup:
        payload["reply_markup"] = reply_markup
    return _tg_call(token, "sendMessage", payload)

def tg_send_tunnel_link(token: str, chat_id: str, url: str,
                        label: str = "🛰️ LAN Radar Panosu") -> dict:
    keyboard = {"inline_keyboard": [[{"text": label, "url": url}]]}
    return tg_send_message(
        token, chat_id,
        f"🛰️ <b>LAN Radar v{tg_esc(__version__)}</b> yayında!\n\n"
        f"Geçici bağlantı (kimseyle paylaşmayın):\n<code>{tg_esc(url)}</code>",
        reply_markup=keyboard
    )

def tg_test(token: str) -> dict:
    return _tg_call(token, "getMe", {})

# ═══════════════════════════════════════════════════════════════════════
#  KONUM (tarama yapılan yerler) + Wi-Fi adı
# ═══════════════════════════════════════════════════════════════════════
# Cihazın o anki Wi-Fi adı ve konumu. Kaynaklar: Android uygulaması (GPS/ağ konumu + SSID),
# tarayıcı (navigator.geolocation), Telegram'dan gönderilen konum, Termux:API.
_CTX_LOCK = threading.Lock()
DEVICE_CTX: dict = {"ssid": "", "bssid": "", "lat": None, "lng": None, "acc": None,
                    "src": "", "loc_ts": 0.0, "wifi_ts": 0.0}
LOC_FRESH_S = 300          # bu süreden eski konum yeni taramaya iliştirilmez

def _valid_coord(lat, lng) -> bool:
    try:
        lat, lng = float(lat), float(lng)
    except (TypeError, ValueError):
        return False
    return -90 <= lat <= 90 and -180 <= lng <= 180 and not (lat == 0 and lng == 0)

def clean_ssid(s) -> str:
    s = str(s or "").strip()
    if s.startswith('"') and s.endswith('"') and len(s) >= 2:
        s = s[1:-1]
    return "" if s.lower() in ("<unknown ssid>", "unknown ssid", "0x") else s[:64]

def set_device_context(ssid=None, bssid=None, lat=None, lng=None, acc=None, src: str = "") -> bool:
    """Yeni Wi-Fi/konum bilgisi. Konum geçersizse yalnızca Wi-Fi bilgisi güncellenir."""
    now = time.time()
    with _CTX_LOCK:
        if ssid is not None:
            DEVICE_CTX["ssid"] = clean_ssid(ssid)
            DEVICE_CTX["bssid"] = (str(bssid or "").upper()[:17]
                                   if bssid and str(bssid) != "02:00:00:00:00:00" else "")
            DEVICE_CTX["wifi_ts"] = now
        if lat is not None and _valid_coord(lat, lng):
            DEVICE_CTX.update(lat=round(float(lat), 6), lng=round(float(lng), 6),
                              acc=round(float(acc), 1) if acc not in (None, "") else None,
                              src=src or "device", loc_ts=now)
            return True
    return False

def fresh_location() -> dict | None:
    with _CTX_LOCK:
        c = dict(DEVICE_CTX)
    if c["lat"] is None or time.time() - c["loc_ts"] > LOC_FRESH_S:
        return None
    return {"lat": c["lat"], "lng": c["lng"], "acc": c["acc"], "src": c["src"]}

def wifi_info() -> tuple[str, str]:
    with _CTX_LOCK:
        if time.time() - DEVICE_CTX["wifi_ts"] > 6 * 3600:
            return "", ""
        return DEVICE_CTX["ssid"], DEVICE_CTX["bssid"]

def _termux_json(cmd: list[str], timeout: float) -> dict | None:
    if not shutil.which(cmd[0]):
        return None
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
        return json.loads(out) if out.strip().startswith("{") else None
    except (OSError, subprocess.SubprocessError, ValueError):
        return None

def termux_probe(on_location=None, on_aps=None):
    """Termux:API kuruluysa Wi-Fi adını ve konumu okur (arka planda; taramayı bekletmez).
    Gerekenler: 'pkg install termux-api' + Termux:API uygulaması + konum izni."""
    if not IN_TERMUX or IN_ANDROID_APP:
        return
    def run():
        w = _termux_json(["termux-wifi-connectioninfo"], 10)
        if w:
            set_device_context(ssid=w.get("ssid"), bssid=w.get("bssid"))
        loc = _termux_json(["termux-location", "-p", "network", "-r", "once"], 25) \
            or _termux_json(["termux-location", "-p", "gps", "-r", "last"], 10)
        if loc and set_device_context(lat=loc.get("latitude"), lng=loc.get("longitude"),
                                      acc=loc.get("accuracy"), src="termux") and on_location:
            on_location()
        if on_aps:
            aps = termux_wifi_scan()             # çevredeki Wi-Fi ağları (konumdan sonra: konum taze olsun)
            if aps:
                on_aps(aps, "termux")
    threading.Thread(target=run, daemon=True).start()

def wifi_security(caps: str) -> str:
    """Android 'capabilities' metninden şifreleme türü: [WPA2-PSK-CCMP][RSN-SAE-CCMP][ESS] → WPA3/WPA2."""
    c = (caps or "").upper()
    if "SAE" in c or "WPA3" in c:
        return "WPA3" + ("/WPA2" if "PSK" in c else "")
    if "EAP" in c:
        return "WPA2-Kurumsal" if ("RSN" in c or "WPA2" in c) else "WPA-Kurumsal"
    if "RSN" in c or "WPA2" in c:
        return "WPA2"
    if "WPA" in c:
        return "WPA"
    if "WEP" in c:
        return "WEP"
    if "OWE" in c:
        return "Açık (OWE şifreli)"
    return "Açık"

def wifi_channel(freq) -> int | None:
    try:
        f = int(freq)
    except (TypeError, ValueError):
        return None
    if f == 2484:
        return 14
    if 2412 <= f < 2484:
        return (f - 2407) // 5
    if 5150 <= f <= 5900:
        return (f - 5000) // 5
    if 5925 <= f <= 7125:
        return (f - 5950) // 5
    return None

def normalize_aps(raw: list) -> list[dict]:
    """Android/Termux tarama sonuçlarını tek biçime getirir; geçersizleri atar, BSSID'ye göre tekilleştirir."""
    out: dict = {}
    for r in raw if isinstance(raw, list) else []:
        if not isinstance(r, dict):
            continue
        b = str(r.get("bssid") or "").upper().strip()
        if not MAC_RE.match(b) or b in ("00:00:00:00:00:00", "02:00:00:00:00:00"):
            continue
        freq = r.get("freq") or r.get("frequency") or r.get("frequency_mhz")
        try:
            level = int(r.get("level", r.get("rssi")))
        except (TypeError, ValueError):
            level = None
        caps = r.get("capabilities", r.get("caps"))
        try:
            width = int(r.get("width") or r.get("channel_bandwidth_mhz") or 0) or None
        except (TypeError, ValueError):
            width = None
        a = {"bssid": b, "ssid": clean_ssid(r.get("ssid"))[:64], "level": level,
             "freq": int(freq) if str(freq or "").isdigit() else None,
             "security": wifi_security(caps) if caps is not None else "?",
             "width": width}
        a["channel"] = wifi_channel(a["freq"])
        if b not in out or (level or -999) > (out[b]["level"] or -999):
            out[b] = a
    return list(out.values())[:500]

def termux_wifi_scan() -> list[dict] | None:
    """Termux:API ile çevredeki Wi-Fi ağları (termux-wifi-scaninfo)."""
    if not shutil.which("termux-wifi-scaninfo"):
        return None
    try:
        out = subprocess.run(["termux-wifi-scaninfo"], capture_output=True, text=True, timeout=20).stdout
        data = json.loads(out) if out.strip().startswith("[") else None
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    return normalize_aps(data) if data is not None else None

def maps_url(lat: float, lng: float) -> str:
    return f"https://www.google.com/maps/search/?api=1&query={lat:.6f},{lng:.6f}"

def dir_url(lat: float, lng: float) -> str:
    return f"https://www.google.com/maps/dir/?api=1&destination={lat:.6f},{lng:.6f}"

def osm_url(lat: float, lng: float) -> str:
    return f"https://www.openstreetmap.org/?mlat={lat:.6f}&mlon={lng:.6f}#map=18/{lat:.6f}/{lng:.6f}"

class Geocoder:
    """Koordinattan kısa adres (OpenStreetMap Nominatim). Kullanım kuralları gereği: uygulamayı
    tanıtan User-Agent, saniyede en fazla 1 istek, sonuçlar önbellekte. Ayarlardan kapatılabilir."""
    URL = "https://nominatim.openstreetmap.org/reverse"

    def __init__(self, store: Store, on_done=None):
        self.store = store
        self.on_done = on_done
        self.q: queue.Queue = queue.Queue(maxsize=64)
        self._last = 0.0
        threading.Thread(target=self._worker, daemon=True).start()

    @property
    def enabled(self) -> bool:
        return self.store.get_setting("geocode", "1") == "1"

    @staticmethod
    def key(lat: float, lng: float) -> str:
        return f"{lat:.4f},{lng:.4f}"            # ~11 m

    @staticmethod
    def format(data: dict) -> str:
        a = data.get("address") or {}
        street = " ".join(x for x in (a.get("road") or a.get("pedestrian") or "", a.get("house_number") or "") if x)
        hood = a.get("neighbourhood") or a.get("suburb") or a.get("quarter") or ""
        town = a.get("town") or a.get("city_district") or a.get("county") or ""
        city = a.get("city") or a.get("province") or a.get("state") or ""
        parts = [p for p in (hood, street, town, city) if p]
        parts = list(dict.fromkeys(parts))
        return ", ".join(parts) or (data.get("display_name") or "")[:160]

    def lookup(self, lat: float, lng: float) -> str | None:
        k = self.key(lat, lng)
        hit = self.store.geocache_get(k)
        if hit is not None:
            return hit
        wait = 1.1 - (time.time() - self._last)
        if wait > 0:
            time.sleep(wait)
        self._last = time.time()
        qs = urllib.parse.urlencode({"lat": f"{lat:.6f}", "lon": f"{lng:.6f}", "format": "jsonv2",
                                     "zoom": 18, "addressdetails": 1, "accept-language": "tr"})
        req = urllib.request.Request(f"{self.URL}?{qs}", headers={
            "User-Agent": f"LANRadar/{__version__} (+https://github.com/yuzay26-del/lanradar)"})
        with urllib.request.urlopen(req, timeout=10) as r:
            addr = self.format(json.loads(r.read()))
        self.store.geocache_put(k, addr)
        return addr

    def enqueue(self, nid: int):
        if self.enabled:
            try:
                self.q.put_nowait(nid)
            except queue.Full:
                pass

    def _worker(self):
        while True:
            nid = self.q.get()
            n = self.store.network(nid)
            if not n or n["lat"] is None or n.get("address"):
                continue
            try:
                addr = self.lookup(n["lat"], n["lng"])
            except Exception as e:
                print(f"⚠️ Adres bulunamadı: {e}", file=sys.stderr)
                continue
            if addr:
                self.store.set_network_field(nid, "address", addr)
                if self.on_done:
                    self.on_done(nid)

# ═══════════════════════════════════════════════════════════════════════
#  WEB DASHBOARD (HTML + CSS + JS)
# ═══════════════════════════════════════════════════════════════════════
INDEX_HTML = r"""<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>🛰️ LAN Radar 3.4</title>
<style>
  :root { --bg:#090d12; --panel:#111720; --card:#0d131b; --border:#1c2633;
          --accent:#00e5a0; --blue:#29b6f6; --warn:#ffb300; --danger:#ff4d5e;
          --text:#d0dce8; --muted:#78899e; }
  * { box-sizing: border-box; }
  body { margin:0; background:var(--bg); color:var(--text);
         font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif; }
  .wrap { display:grid; grid-template-columns:1fr 460px; height:100vh; }
  .radar-col { position:relative; display:flex; flex-direction:column; align-items:center;
               justify-content:center; padding:16px; overflow:hidden; }
  canvas { max-width:100%; max-height:calc(100vh - 110px); }
  .latency-bar { position:absolute; bottom:14px; left:16px; right:16px;
                 background:rgba(17,23,32,0.92); border:1px solid var(--border);
                 border-radius:8px; padding:8px 14px; display:flex; align-items:center;
                 justify-content:space-between; gap:12px; font-size:12px; }
  .side { background:var(--panel); border-left:1px solid var(--border);
          display:flex; flex-direction:column; min-height:0; }
  .side header { padding:14px 18px; border-bottom:1px solid var(--border);
                 display:flex; justify-content:space-between; align-items:center; gap:8px; }
  .side h1 { font-size:17px; margin:0; letter-spacing:.5px; display:flex; align-items:center; gap:6px; }
  .side h1 span { color:var(--accent); }
  .badge { font-size:10px; background:#192533; color:var(--accent); padding:2px 6px; border-radius:4px; }
  .scan-controls { padding:10px 16px; background:#0d1219; border-bottom:1px solid var(--border);
                   display:grid; grid-template-columns:1fr 105px auto; gap:6px; }
  input, select, textarea { background:var(--bg); border:1px solid var(--border); color:var(--text);
                            padding:7px 9px; border-radius:6px; font-size:12px; outline:none; }
  input:focus, select:focus, textarea:focus { border-color:var(--accent); }
  .btn { background:var(--accent); color:#090d12; border:0; padding:7px 14px;
         border-radius:6px; font-weight:700; font-size:12px; cursor:pointer; white-space:nowrap; }
  .btn:disabled { opacity:.45; cursor:wait; }
  .btn-ghost { background:transparent; border:1px solid var(--border); color:var(--text);
               padding:6px 10px; border-radius:6px; font-size:12px; cursor:pointer; }
  .btn-ghost:hover { background:#18212d; }
  .btn-danger { background:var(--danger); color:#fff; border:0; padding:7px 14px;
                border-radius:6px; font-weight:600; font-size:12px; cursor:pointer; }
  .stats-bar { padding:9px 18px; font-size:12px; color:var(--muted); border-bottom:1px solid var(--border);
               display:flex; justify-content:space-between; align-items:center; }
  .watchdog-pill { display:flex; align-items:center; gap:5px; font-size:11px; cursor:pointer;
                   padding:3px 8px; border-radius:12px; border:1px solid var(--border); }
  .watchdog-pill.active { border-color:var(--accent); color:var(--accent); background:rgba(0,229,160,0.08); }
  .devices { overflow-y:auto; flex:1; padding:10px; min-height:0; }
  .device { padding:10px 13px; background:var(--card); border-radius:8px; margin-bottom:7px;
            border-left:3px solid var(--accent); cursor:pointer; transition:background .15s; }
  .device:hover { background:#131b26; }
  .device .row1 { display:flex; justify-content:space-between; align-items:center; }
  .device .ip { font-weight:700; color:#fff; font-size:13px; }
  .device .type { font-size:10px; color:var(--muted); text-transform:uppercase; }
  .device .row2 { font-size:11.5px; color:var(--muted); margin-top:4px; display:flex; gap:8px; flex-wrap:wrap; }
  .device .mac { font-family:ui-monospace,monospace; font-size:11px; color:#94a6bc; }
  .port-tag { background:#15202e; color:var(--blue); padding:1px 6px; border-radius:4px;
              font-family:ui-monospace,monospace; font-size:10.5px; }
  .log { padding:8px 14px; font-size:11px; font-family:ui-monospace,monospace;
         color:var(--muted); height:105px; overflow-y:auto; border-top:1px solid var(--border); background:#080b0f; }
  .log div { padding:1.5px 0; }
  .modal-bg { display:none; position:fixed; inset:0; background:rgba(0,0,0,.75); z-index:100;
              align-items:center; justify-content:center; padding:12px; }
  .modal { background:var(--panel); border:1px solid var(--border); border-radius:12px;
           padding:20px; width:min(500px, 95vw); max-height:88vh; overflow-y:auto; }
  .modal h2 { margin:0 0 12px; font-size:17px; color:var(--accent); display:flex; justify-content:space-between; }
  .sec-title { font-size:12px; font-weight:700; color:#fff; margin:16px 0 8px;
               text-transform:uppercase; letter-spacing:.5px; border-bottom:1px solid var(--border); padding-bottom:4px; }
  .field-lbl { display:block; font-size:11px; color:var(--muted); margin-bottom:4px; }
  pre.banner-box { background:var(--bg); border:1px solid var(--border); padding:8px; border-radius:6px;
                   font-size:11px; overflow-x:auto; color:#a5d6a7; white-space:pre-wrap; max-height:120px; }
  .device, .device .row1 > *, .device .row2 > * { min-width:0; }
  .device .ip, .device .row2 { overflow-wrap:anywhere; }
  .device .type { flex:none; margin-left:8px; }
  .modal { overflow-wrap:anywhere; }
  .row-wrap { display:flex; gap:8px; flex-wrap:wrap; align-items:center; }
  .hdr-btns { display:flex; gap:6px; flex:none; }
  .note-box { font-size:12px; background:var(--bg); border:1px solid var(--border); border-radius:6px;
              padding:8px 10px; margin-bottom:10px; color:var(--muted); }
  .note-box b { color:var(--text); }
  .msg { font-size:12.5px; margin-top:8px; min-height:0; }
  .msg.ok { color:var(--accent); } .msg.err { color:var(--danger); }
  .login-bg { position:fixed; inset:0; z-index:200; background:var(--bg); display:none;
              align-items:center; justify-content:center; padding:16px; }
  .login-bg.show { display:flex; }
  .login-card { background:var(--panel); border:1px solid var(--border); border-radius:14px;
                padding:22px 18px; width:min(420px, 100%); }
  .login-card h2 { margin:0 0 6px; font-size:19px; color:var(--accent); }
  .login-card p { margin:0 0 14px; font-size:13px; color:var(--muted); line-height:1.45; }
  .login-card input { width:100%; font-size:16px; padding:12px; margin-bottom:10px;
                      font-family:ui-monospace,monospace; }
  .login-card .btn { width:100%; min-height:46px; font-size:15px; }
  /* ---------- Ağ çubuğu ---------- */
  .net-bar { padding:8px 16px; border-bottom:1px solid var(--border); display:flex; gap:8px;
             align-items:center; background:var(--panel); }
  .net-chip { flex:1; min-width:0; text-align:left; background:#0d1520; border:1px solid var(--border);
              color:var(--text); border-radius:16px; padding:5px 11px; font-size:12px; cursor:pointer;
              white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
  .net-chip b { color:var(--accent); }
  .net-bar select { flex:none; padding:5px 8px; }
  /* ---------- HARİTA (fototakip haritasıyla aynı yapı) ---------- */
  .mapview { position:fixed; inset:0; z-index:150; background:var(--bg); display:none; isolation:isolate; }
  .mapview.show { display:block; }
  #leaf { position:absolute; inset:0; background:#0b1016; }
  .leaflet-container { font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif; }
  .leaflet-control-attribution { font-size:10px; }
  .leaflet-tile-pane { filter:brightness(.72) contrast(1.08) saturate(.8); }
  .map-top { position:absolute; z-index:700; top:max(10px, env(safe-area-inset-top)); left:10px; right:64px;
             display:grid; gap:8px; pointer-events:none; }
  .map-top > * { pointer-events:auto; }
  .map-bar { display:flex; gap:8px; width:min(480px, 100%); }
  .map-bar input { flex:1; min-width:0; box-shadow:0 2px 8px rgba(0,0,0,.4); }
  .map-bar .btn-ghost { background:var(--panel); box-shadow:0 2px 8px rgba(0,0,0,.4); flex:none; }
  .map-chips { display:flex; gap:6px; flex-wrap:wrap; }
  .chip { background:var(--panel); border:1px solid var(--border); color:var(--text); border-radius:16px;
          padding:5px 11px; font-size:12px; cursor:pointer; box-shadow:0 2px 8px rgba(0,0,0,.4); }
  .chip[aria-pressed="true"] { border-color:var(--accent); color:var(--accent); }
  .map-fabs { position:absolute; z-index:700; right:10px; top:max(96px, calc(env(safe-area-inset-top) + 86px));
              display:grid; gap:10px; }
  .fab { width:44px; height:44px; border-radius:50%; background:var(--panel); border:1px solid var(--border);
         color:var(--text); font-size:19px; cursor:pointer; box-shadow:0 2px 8px rgba(0,0,0,.45); }
  .fab.on { color:#4da3ff; border-color:#4da3ff; }
  .map-panel { position:absolute; z-index:750; left:10px; right:10px; bottom:max(10px, env(safe-area-inset-bottom));
               max-height:46%; overflow-y:auto; background:var(--panel); border:1px solid var(--border);
               border-radius:14px; box-shadow:0 6px 24px rgba(0,0,0,.5); overflow-wrap:anywhere; }
  .map-panel.min .mp-body { display:none; }
  .mp-head { display:flex; justify-content:space-between; align-items:flex-start; gap:8px; padding:12px 14px 8px;
             position:sticky; top:0; background:var(--panel); z-index:1; }
  .mp-title { font-size:15.5px; color:#fff; }
  .mp-sub { font-size:12px; color:var(--muted); margin-top:2px; }
  .mp-body { padding:0 14px 14px; display:grid; gap:9px; font-size:13px; }
  .mp-x { flex:none; background:transparent; border:1px solid var(--border); color:var(--text);
          border-radius:8px; width:34px; height:34px; cursor:pointer; font-size:15px; }
  .mini { display:flex; align-items:center; gap:10px; width:100%; text-align:left; background:var(--card);
          border:1px solid var(--border); color:var(--text); border-radius:10px; padding:9px 11px; cursor:pointer; }
  .mini:hover { background:#131b26; }
  .mini .grow { flex:1; min-width:0; }
  .mini .sub { display:block; color:var(--muted); font-size:11.5px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  .cdot { flex:none; min-width:26px; height:26px; padding:0 6px; border-radius:13px; display:grid; place-items:center;
          background:var(--accent); color:#06231a; font-weight:800; font-size:12px; }
  .cdot.idle { background:#55616f; color:#fff; } .cdot.nol { background:transparent; border:1px dashed #55616f; color:var(--muted); }
  .kv { display:grid; grid-template-columns:repeat(2, minmax(0,1fr)); gap:8px; background:var(--bg);
        border-radius:10px; padding:10px; }
  .kv span { display:block; color:var(--muted); font-size:11px; }
  .kv b { font-size:12.5px; }
  .mp-addr { font-size:13.5px; color:#fff; }
  .muted { color:var(--muted); }
  .gps-src { font-size:11px; color:var(--muted); border:1px solid var(--border); border-radius:6px; padding:0 5px; }
  .mp-actions { display:flex; gap:6px; flex-wrap:wrap; }
  .mp-actions a { text-decoration:none; display:inline-flex; align-items:center; }
  .cur-badge { font-size:10.5px; color:var(--accent); border:1px solid var(--accent); border-radius:6px; padding:0 5px;
               margin-left:6px; vertical-align:2px; }
  .cpin-wrap { background:none; border:0; }
  .cpin { position:absolute; left:-17px; top:-44px; width:34px; height:34px; border-radius:50% 50% 50% 4px;
          transform:rotate(-45deg); background:var(--accent); border:3px solid #fff; box-shadow:0 2px 6px rgba(0,0,0,.45);
          cursor:pointer; }
  .cpin b { display:grid; place-items:center; width:100%; height:100%; transform:rotate(45deg); color:#06231a;
            font-size:12.5px; font-weight:800; }
  .cpin.idle { background:#6b7785; } .cpin.idle b { color:#fff; }
  .cpin.cur { background:#ffb300; } .cpin.cur b { color:#241800; }
  .cpin.sel { transform:rotate(-45deg) scale(1.2); border-color:#ffd34d; z-index:2; }
  .cpin.new { background:#b76e00; } .cpin.new b { color:#fff; }
  .cpin-label { position:absolute; left:0; top:0; transform:translateX(-50%); white-space:nowrap;
                font:650 12px system-ui,sans-serif; color:#141c24; background:rgba(255,255,255,.95);
                padding:2px 7px; border-radius:7px; box-shadow:0 1px 3px rgba(0,0,0,.3); pointer-events:none;
                max-width:180px; overflow:hidden; text-overflow:ellipsis; }
  .leaflet-tooltip.ap-label { background:rgba(13,19,27,.88); color:#e6eef7; border:1px solid #2a3a4d;
                              font:600 11px system-ui,sans-serif; padding:1px 6px; box-shadow:none; }
  .leaflet-tooltip.ap-label::before { display:none; }
  .sig { font-family:ui-monospace,monospace; font-size:11.5px; color:var(--muted); }
  .sec-dot { display:inline-block; width:9px; height:9px; border-radius:50%; margin-right:4px; vertical-align:0; }
  @media (min-width:900px) {
    .map-panel { left:10px; right:auto; top:max(110px, calc(env(safe-area-inset-top) + 100px)); bottom:auto;
                 width:380px; max-height:calc(100vh - 130px); }
  }
  @media (min-width:721px) and (max-width:920px) {
    .wrap { grid-template-columns:1fr; height:auto; min-height:100vh; }
    .radar-col { height:46vh; }
    .side { border-left:0; border-top:1px solid var(--border); height:54vh; }
  }
  /* ---------- TELEFON: tek sütun, sayfa doğal kayar, üst çubuk sabit ---------- */
  @media (max-width:720px) {
    .wrap { display:flex; flex-direction:column; height:auto; min-height:100vh; }
    .side { display:contents; }
    .side header { order:1; position:sticky; top:0; z-index:20; background:var(--panel);
                   padding:10px 12px; padding-top:max(10px, env(safe-area-inset-top)); }
    .side h1 { font-size:18px; white-space:nowrap; }
    .scan-controls { order:2; grid-template-columns:1fr auto; gap:8px; padding:10px 12px; }
    .scan-controls input { grid-column:1 / -1; }
    .scan-controls select { min-width:0; }
    .net-bar { order:3; padding:8px 12px; }
    .net-chip { font-size:13px; padding:7px 12px; }
    .stats-bar { order:3; background:var(--panel); padding:8px 12px; gap:8px; font-size:13px; }
    .map-panel { max-height:50%; }
    .stats-bar #stats { min-width:0; overflow-wrap:anywhere; }
    .watchdog-pill { flex:none; font-size:12px; padding:5px 10px; }
    .radar-col { order:4; height:auto; padding:12px 12px 4px; overflow:visible; }
    canvas { max-height:none; }
    .latency-bar { position:static; width:100%; margin-top:10px; font-size:13px; flex-wrap:wrap;
                   padding:10px 12px; }
    .latency-bar > div:first-child { min-width:0; flex:1 1 200px; overflow-wrap:anywhere; }
    .devices { order:5; overflow:visible; flex:none; padding:8px 12px 12px; }
    .device { padding:12px 14px; margin-bottom:9px; }
    .device .ip { font-size:15px; }
    .device .type { font-size:11px; }
    .device .row2 { font-size:13px; gap:6px; margin-top:6px; }
    .device .mac { font-size:12px; }
    .port-tag { font-size:12px; padding:2px 7px; }
    .log { order:6; height:auto; max-height:180px; font-size:12px;
           padding-bottom:max(8px, env(safe-area-inset-bottom)); }
    input, select, textarea { font-size:16px; padding:10px 12px; }
    .btn, .btn-ghost, .btn-danger { min-height:42px; font-size:14px; padding:8px 14px; }
    .side header .btn-ghost { display:inline-flex; align-items:center; padding:8px 11px; }
    .modal-bg { align-items:flex-end; padding:0; }
    .modal { width:100%; max-height:92vh; border-radius:16px 16px 0 0; padding:16px 14px;
             padding-bottom:max(16px, env(safe-area-inset-bottom)); }
    .modal h2 { font-size:16px; align-items:center; gap:8px; }
    .modal .row-wrap > select { flex:1 1 140px; width:auto !important; }
    .modal p, .field-lbl { font-size:13px; }
  }
  @media (max-width:420px) {
    .hdr-txt { display:none; }          /* üst çubukta yalnızca simgeler */
    .side h1 { font-size:17px; }
  }
</style>
</head>
<body>
<div class="wrap">
  <div class="radar-col">
    <canvas id="radar"></canvas>
    <div class="latency-bar">
      <div>📡 <b>Canlı Gecikme:</b> <span id="pingTarget">Seçilmedi (listeden cihaza tıklayın)</span></div>
      <div id="pingResult" style="font-family:monospace;color:var(--accent)">— ms</div>
    </div>
  </div>
  <div class="side">
    <header>
      <h1>🛰️ LAN <span>Radar</span> <span class="badge">v3.4</span></h1>
      <div class="hdr-btns">
        <button class="btn-ghost" id="mapBtn" title="Harita">🗺️<span class="hdr-txt"> Harita</span></button>
        <a class="btn-ghost" href="/terminal" style="text-decoration:none" title="Terminal">💻<span class="hdr-txt"> Terminal</span></a>
        <button class="btn-ghost" id="settingsBtn" title="Ayarlar">⚙️<span class="hdr-txt"> Ayarlar</span></button>
      </div>
    </header>
    <div class="scan-controls">
      <input id="targetInput" type="text" placeholder="Hedef ağ (ör. 192.168.1.0/24)">
      <select id="portMode">
        <option value="fast">Hızlı (24 port)</option>
        <option value="common">Geniş (75 port)</option>
        <option value="full">Tam (1-1024)</option>
      </select>
      <button class="btn" id="scanBtn">▶ Tara</button>
    </div>
    <div class="net-bar">
      <button class="net-chip" id="netChip" title="Ağ ve konum (haritada aç)">📶 Ağ: <b>—</b></button>
      <select id="netFilter" title="Listelenecek cihazlar">
        <option value="cur">Bu ağ</option>
        <option value="all">Tüm ağlar</option>
      </select>
    </div>
    <div class="stats-bar">
      <span id="stats">Hazır</span>
      <div class="watchdog-pill" id="wdPill" title="Arka planda periyodik tarama ve Telegram alarmı">
        <span id="wdDot">⚪</span> <span id="wdLabel">Nöbetçi: Kapalı</span>
      </div>
    </div>
    <div class="devices" id="devices"></div>
    <div class="log" id="log"></div>
  </div>
</div>

<!-- AYARLAR & ARAÇLAR MODALI -->
<div class="modal-bg" id="settingsModal">
  <div class="modal">
    <h2>⚙️ Kontrol Merkezi & Ayarlar <button class="btn-ghost" onclick="closeModal('settingsModal')">✕</button></h2>

    <div class="sec-title">🛡️ Otomatik Nöbetçi Modu (Watchdog)</div>
    <p style="font-size:11.5px;color:var(--muted);margin:0 0 8px">Açık olduğunda ağı arka planda periyodik tarar; yeni cihaz katıldığında veya cihaz ayrıldığında Telegram'a otomatik uyarı atar.</p>
    <div class="row-wrap">
      <select id="wdEnabled" style="flex:1 1 180px">
        <option value="0">Kapalı (Manuel Tarama)</option>
        <option value="1">Açık (Otomatik Nöbetçi)</option>
      </select>
      <select id="wdInterval" style="width:130px">
        <option value="60">Her 1 dk</option>
        <option value="300" selected>Her 5 dk</option>
        <option value="900">Her 15 dk</option>
        <option value="1800">Her 30 dk</option>
      </select>
      <button class="btn" id="wdSaveBtn">Uygula</button>
    </div>

    <div class="sec-title">📨 Telegram Bildirim Botu</div>
    <div id="tgSaved" class="note-box">Kayıtlı ayar yükleniyor…</div>
    <label class="field-lbl">Bot Token (@BotFather)</label>
    <input id="tgToken" type="password" placeholder="123456789:ABCdef..." style="width:100%;margin-bottom:8px">
    <label class="field-lbl">Chat ID (@userinfobot)</label>
    <input id="tgChat" type="text" placeholder="123456789" style="width:100%;margin-bottom:8px">
    <div class="row-wrap">
      <button class="btn" id="tgSave">Kaydet</button>
      <button class="btn-ghost" id="tgTest">Bağlantıyı Test Et</button>
    </div>
    <div id="tgMsg" class="msg"></div>

    <div class="sec-title">🌐 Cloudflare Uzaktan Erişim Tüneli</div>
    <div style="font-size:12px;margin-bottom:8px">Durum: <b id="tunnelState" style="color:var(--danger)">kapalı</b></div>
    <div style="display:flex;gap:6px;flex-wrap:wrap">
      <button class="btn" id="tunnelStart">▶ Tüneli Başlat</button>
      <button class="btn-danger" id="tunnelStop">⏹ Durdur</button>
      <button class="btn-ghost" id="tgSend">📨 Linki Telegram'a At</button>
    </div>
    <div id="tunnelMsg" class="msg"></div>
    <div id="tunnelBox" style="display:none;margin-top:8px">
      <label class="field-lbl">Uzaktan giriş linki (anahtar dahil — kimseyle paylaşmayın)</label>
      <div class="row-wrap">
        <input id="tunnelUrl" type="text" readonly style="flex:1 1 200px;font-family:ui-monospace,monospace;font-size:12px">
        <button class="btn-ghost" id="tunnelCopy">📋 Kopyala</button>
      </div>
    </div>
    <label class="field-lbl" style="margin-top:10px">Panel anahtarı (link yerine giriş ekranına yazılabilir)</label>
    <div class="row-wrap">
      <input id="panelKey" type="password" readonly style="flex:1 1 200px;font-family:ui-monospace,monospace;font-size:12px">
      <button class="btn-ghost" id="panelKeyShow">👁 Göster</button>
      <button class="btn-ghost" id="panelKeyCopy">📋 Kopyala</button>
    </div>

    <div class="sec-title">📍 Konum ve Harita</div>
    <p style="font-size:11.5px;color:var(--muted);margin:0 0 8px">Tarama yapılan yerin konumu ağla birlikte kaydedilir
      (Android uygulamasında telefon konumu, tarayıcıda izin verirseniz tarayıcı konumu, Termux'ta Termux:API).</p>
    <label class="row-wrap" style="font-size:12.5px;margin-bottom:6px"><input type="checkbox" id="optGeoBrowser"> Taramada bu tarayıcının konumunu kullan</label>
    <label class="row-wrap" style="font-size:12.5px;margin-bottom:8px"><input type="checkbox" id="optGeocode"> Koordinattan adres bul (OpenStreetMap Nominatim'e koordinat gönderilir)</label>
    <button class="btn-ghost" onclick="closeModal('settingsModal');openMap()">🗺️ Haritayı aç</button>

    <div class="sec-title">⬆️ Güncelleme (GitHub)</div>
    <div id="updBox" class="note-box">Yükleniyor…</div>
    <label class="row-wrap" style="font-size:12.5px;margin-bottom:8px"><input type="checkbox" id="optUpdAuto"> Otomatik güncelle (6 saatte bir denetlenir)</label>
    <div class="row-wrap">
      <button class="btn-ghost" id="updCheck">🔄 Şimdi denetle</button>
      <button class="btn" id="updApply" style="display:none">⬆️ Güncelle</button>
    </div>
    <div id="updMsg" class="msg"></div>

    <div class="sec-title">📦 Veri Yönetimi & Veritabanı</div>
    <div style="display:flex;gap:6px;flex-wrap:wrap">
      <button class="btn-ghost" onclick="window.open('/api/export.csv')">📄 CSV İndir</button>
      <button class="btn-ghost" onclick="window.open('/api/export.json')">📋 JSON İndir</button>
      <button class="btn-ghost" id="ouiUpdateBtn">🔄 IEEE Üretici (OUI) Güncelle</button>
    </div>
  </div>
</div>

<!-- HARİTA: tarama yapılan yerler (ağlar) -->
<div class="mapview" id="mapView" aria-label="Harita">
  <div id="leaf"></div>
  <div class="map-top">
    <div class="map-bar">
      <button class="btn-ghost" id="mapClose">← Pano</button>
      <input id="mapQ" type="search" placeholder="Ağ, Wi-Fi adı veya adres ara…" autocomplete="off">
    </div>
    <div class="map-chips">
      <button class="chip" id="chipPts" aria-pressed="false">• Tarama noktaları</button>
      <button class="chip" id="chipNoLoc" aria-pressed="false">❔ Konumsuz ağlar</button>
      <button class="chip" id="chipAps" aria-pressed="true">📶 Çevre Wi-Fi</button>
    </div>
  </div>
  <div class="map-fabs">
    <button class="fab" id="fabMe" title="Konumum (Buradasın)">◎</button>
    <button class="fab" id="fabFit" title="Tüm ağları göster">⤢</button>
  </div>
  <div class="map-panel" id="mapPanel"></div>
</div>

<!-- GİRİŞ EKRANI (token'sız açılışta) -->
<div class="login-bg" id="loginBg">
  <form class="login-card" id="loginForm" autocomplete="off">
    <h2>🔒 LAN Radar girişi</h2>
    <p>Panel anahtarını (token) yazın ya da Telegram'dan / uygulamadan aldığınız linkin tamamını yapıştırın.<br>
       Anahtar: Android uygulamasında menü → <b>Uzaktan erişim bilgileri</b>; Termux'ta açılışta yazılır.</p>
    <input id="loginKey" type="password" placeholder="Panel anahtarı veya link" autocapitalize="off"
           autocorrect="off" spellcheck="false" required>
    <button class="btn" type="submit" id="loginBtn">Giriş yap</button>
    <div id="loginMsg" class="msg err"></div>
  </form>
</div>

<!-- CİHAZ DETAY MODALI -->
<div class="modal-bg" id="deviceModal">
  <div class="modal">
    <h2 id="devModalTitle">Cihaz Detayı <button class="btn-ghost" onclick="closeModal('deviceModal')">✕</button></h2>
    <div id="devModalBody" style="font-size:12.5px"></div>
  </div>
</div>

<script>
// Token yalnızca ilk açılışta URL'de gelir; sunucu onu HttpOnly çereze yazar.
// Adres çubuğundan/geçmişten hemen silinir (#harita gibi bölüm adı korunur).
if (location.search.includes('token=')) history.replaceState(null, '', location.pathname + location.hash);

// HTML kaçışlama: cihaz adı, hostname (SSDP/mDNS), alias vb. dış veriler asla ham basılmaz.
function esc(v) {
  return String(v ?? '').replace(/[&<>"'`]/g, c => ({
    '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;', '`':'&#96;'
  })[c]);
}

let authWarned = false;
function showAuthError() {
  if (authWarned) return;
  authWarned = true;
  document.getElementById('loginBg').classList.add('show');
  setTimeout(() => document.getElementById('loginKey').focus(), 50);
}

document.getElementById('loginForm').onsubmit = async (ev) => {
  ev.preventDefault();
  const msg = document.getElementById('loginMsg');
  const btn = document.getElementById('loginBtn');
  let key = document.getElementById('loginKey').value.trim();
  const m = key.match(/[?&]token=([^&#\s]+)/);          // linkin tamamı yapıştırıldıysa
  if (m) key = decodeURIComponent(m[1]);
  if (!key) return;
  btn.disabled = true; msg.textContent = '';
  try {
    const r = await fetch('/api/login', {method: 'POST', credentials: 'same-origin',
      headers: {'Content-Type': 'application/json', 'X-Requested-With': 'lanradar'},
      body: JSON.stringify({token: key})});
    const d = await r.json().catch(() => ({}));
    if (r.ok && d.ok) { location.replace('/'); return; }
    msg.textContent = d.error || ('Giriş başarısız (' + r.status + ')');
  } catch (e) {
    msg.textContent = 'Sunucuya ulaşılamadı: ' + e.message;
  }
  btn.disabled = false;
};

function setMsg(id, text, ok) {
  const el = document.getElementById(id);
  el.textContent = text || '';
  el.className = 'msg ' + (ok ? 'ok' : 'err');
}
async function copyText(text) {
  try { await navigator.clipboard.writeText(text); return true; } catch (e) {}
  const t = document.createElement('textarea');           // http:// veya eski WebView için yedek
  t.value = text; document.body.appendChild(t); t.select();
  let ok = false; try { ok = document.execCommand('copy'); } catch (e) {}
  t.remove(); return ok;
}

// Tüm API çağrıları: çerezle kimlik + CSRF başlığı + JSON gövde
async function api(url, opts = {}) {
  const headers = {'X-Requested-With': 'lanradar', ...(opts.headers || {})};
  const init = {credentials: 'same-origin', ...opts, headers};
  if ((init.method || 'GET') !== 'GET') {
    headers['Content-Type'] = 'application/json';
    if (init.body === undefined) init.body = '{}';
  }
  const r = await fetch(url, init);
  if (r.status === 401) { showAuthError(); throw new Error('unauthorized'); }
  return r;
}
function postJSON(url, data) { return api(url, {method: 'POST', body: JSON.stringify(data || {})}); }

function closeModal(id) { document.getElementById(id).style.display = 'none'; }

const SERVICE_MAP = {
  21:'ftp',22:'ssh',23:'telnet',25:'smtp',53:'dns',80:'http',110:'pop3',139:'netbios',
  143:'imap',443:'https',445:'smb',554:'rtsp',631:'ipp',1883:'mqtt',3306:'mysql',
  3389:'rdp',5000:'upnp',5555:'adb',5900:'vnc',8000:'http-alt',8008:'chromecast',
  8080:'http-proxy',8443:'https-alt',9100:'printer',32400:'plex'
};

// RADAR CANVAS
const cvs = document.getElementById('radar');
const ctx = cvs.getContext('2d');
const blips = [];
let sweep = 0;
let RS = 300;   // tuvalin CSS piksel boyutu
const mobileMQ = window.matchMedia('(max-width:720px)');
function resize() {
  const rect = cvs.parentElement.getBoundingClientRect();
  const size = Math.round(mobileMQ.matches
    ? Math.max(220, Math.min(rect.width - 24, window.innerHeight * 0.5, 480))
    : Math.max(200, Math.min(rect.width - 20, rect.height - 75)));
  const dpr = Math.min(window.devicePixelRatio || 1, 3);   // telefonda bulanıklığı önler
  RS = size;
  cvs.width = Math.round(size * dpr); cvs.height = Math.round(size * dpr);
  cvs.style.width = size + 'px'; cvs.style.height = size + 'px';
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
}
window.addEventListener('resize', resize);
window.addEventListener('orientationchange', () => setTimeout(resize, 200));
resize();

// Etiket yerleşimi: her etiket için sağ/sol/üst/alt denenir; diğer etiket ve noktalarla
// çakışan veya tuvalden taşan konumlar atlanır. Yer yoksa etiket çizilmez (listede zaten var).
function overlaps(a, b) {
  return a.x < b.x + b.w && a.x + a.w > b.x && a.y < b.y + b.h && a.y + a.h > b.y;
}
function blipLabel(b, small) {
  let t = b.label;
  if (small && t === b.ip) t = '.' + (b.ip.split('.')[3] || b.ip);   // dar ekranda yalnızca son hane
  return t.length > 16 ? t.slice(0, 15) + '…' : t;
}

const colorByType = {
  router:'#00e5a0', printer:'#00b0ff', tv:'#ffb300', android:'#76ff03',
  windows:'#29b6f6', apple:'#cfd8dc', iot:'#ff7043', sbc:'#e91e63',
  camera:'#ab47bc', nas:'#26a69a', server:'#42a5f5', vm:'#78909c',
  phone:'#ffca28', unknown:'#9e9e9e'
};

function draw() {
  const w = RS, h = RS;
  const cx = w / 2, cy = h / 2, R = Math.min(w, h) / 2 - 10;
  ctx.fillStyle = '#090d12';
  ctx.fillRect(0, 0, w, h);
  ctx.strokeStyle = 'rgba(0,229,160,0.16)';
  ctx.lineWidth = 1;
  for (let i = 1; i <= 4; i++) {
    ctx.beginPath(); ctx.arc(cx, cy, R * i / 4, 0, Math.PI * 2); ctx.stroke();
  }
  ctx.beginPath();
  ctx.moveTo(cx - R, cy); ctx.lineTo(cx + R, cy);
  ctx.moveTo(cx, cy - R); ctx.lineTo(cx, cy + R);
  ctx.stroke();

  sweep = (sweep + 0.022) % (Math.PI * 2);
  if (ctx.createConicGradient) {
    const g = ctx.createConicGradient(sweep, cx, cy);
    g.addColorStop(0, 'rgba(0,229,160,0.42)');
    g.addColorStop(0.16, 'rgba(0,229,160,0)');
    ctx.fillStyle = g;
    ctx.beginPath(); ctx.arc(cx, cy, R, 0, Math.PI * 2); ctx.fill();
  }

  const small = w < 460;
  const dotR = small ? 5 : 5.5;
  const fs = small ? 11 : 10.5;
  const pts = blips.map(b => ({
    b, x: cx + Math.cos(b.angle) * b.r * R, y: cy + Math.sin(b.angle) * b.r * R,
  }));
  const taken = pts.map(p => ({x: p.x - dotR - 1, y: p.y - dotR - 1, w: dotR * 2 + 2, h: dotR * 2 + 2}));
  for (const p of pts) {
    ctx.globalAlpha = p.b.alpha = Math.max(0.3, p.b.alpha - 0.002);
    ctx.beginPath(); ctx.arc(p.x, p.y, dotR, 0, Math.PI * 2);
    ctx.fillStyle = p.b.color; ctx.fill();
  }
  ctx.globalAlpha = 1;
  ctx.font = fs + 'px system-ui, sans-serif';
  ctx.textBaseline = 'middle';
  ctx.lineJoin = 'round';
  // Seçili cihaz ve yönlendirici önce yerleşsin
  pts.sort((a, c) => (c.b.ip === state.pingIp) - (a.b.ip === state.pingIp) || a.b.r - c.b.r);
  for (const p of pts) {
    const text = blipLabel(p.b, small);
    const tw = ctx.measureText(text).width, th = fs + 3, g = dotR + 3;
    const cands = [
      {x: p.x + g, y: p.y - th / 2}, {x: p.x - g - tw, y: p.y - th / 2},
      {x: p.x - tw / 2, y: p.y - g - th}, {x: p.x - tw / 2, y: p.y + g},
    ];
    const spot = cands.map(c => ({...c, w: tw, h: th})).find(r =>
      r.x >= 2 && r.y >= 2 && r.x + r.w <= w - 2 && r.y + r.h <= h - 2 && !taken.some(t => overlaps(r, t)));
    if (!spot) continue;
    taken.push(spot);
    ctx.strokeStyle = 'rgba(9,13,18,0.9)'; ctx.lineWidth = 3;
    ctx.strokeText(text, spot.x, spot.y + th / 2);
    ctx.fillStyle = p.b.ip === state.pingIp ? '#00e5a0' : '#d0dce8';
    ctx.fillText(text, spot.x, spot.y + th / 2);
  }
  requestAnimationFrame(draw);
}
requestAnimationFrame(draw);   // ilk kare betik bitince (state tanımlandıktan sonra)

const logEl = document.getElementById('log');
function log(msg) {
  const div = document.createElement('div');
  div.textContent = '[' + new Date().toLocaleTimeString() + '] ' + msg;
  logEl.insertBefore(div, logEl.firstChild);
  while (logEl.children.length > 40) logEl.removeChild(logEl.lastChild);
}

function addBlip(dev) {
  const existing = blips.find(b => b.ip === dev.ip);
  const label = dev.alias || dev.ip;
  if (existing) { existing.label = label; existing.alpha = 1; return; }
  blips.push({
    ip: dev.ip, label,
    angle: (parseInt(dev.ip.split('.')[3] || '1', 10) * 137.5) * (Math.PI / 180),
    r: dev.type === 'router' ? 0.12 : (0.28 + ((parseInt(dev.ip.split('.')[3] || '1', 10) % 65) / 100)),
    alpha: 1,
    color: colorByType[dev.type] || '#9e9e9e',
  });
}

const state = { devices: [], pingIp: null };
const icons = {router:'🌐', printer:'🖨️', tv:'📺', android:'🤖', windows:'🖥️',
               apple:'🍎', iot:'💡', sbc:'🍓', camera:'📷', nas:'🗄️',
               server:'🐧', vm:'📦', phone:'📱', unknown:'❓'};

state.netFilter = 'cur';
state.currentNet = null;
state.nets = {};
function devVisible(d) {
  return state.netFilter === 'all' || d.network_id == null || d.network_id === state.currentNet;
}
function renderDevices() {
  const el = document.getElementById('devices');
  const vis = state.devices.map((d, idx) => [d, idx]).filter(([d]) => devVisible(d));
  if (!vis.length) {
    el.innerHTML = '<div style="text-align:center;color:var(--muted);padding:40px;font-size:13px">' +
      (state.devices.length ? 'Bu ağda henüz cihaz yok. "Tüm ağlar"ı seçin ya da "▶ Tara"ya basın.'
                            : 'Henüz cihaz yok. Yukarıdan "▶ Tara" butonuna basın.') + '</div>';
    return;
  }
  el.innerHTML = vis.map(([d, idx]) => `
    <div class="device" onclick="openDeviceDetail(${idx})" style="border-left-color:${d.online ? 'var(--accent)' : 'var(--danger)'}">
      <div class="row1">
        <span class="ip">${icons[d.type] || '❓'} ${esc(d.alias || d.ip)}</span>
        <span class="type" lang="en">${esc(d.type)}</span>
      </div>
      <div class="row2">
        ${d.alias ? `<span>${esc(d.ip)}</span>` : ''}
        ${d.mac ? `<span class="mac">${esc(d.mac)}</span>` : ''}
        ${d.vendor ? `<span>${esc(d.vendor)}</span>` : ''}
      </div>
      ${d.hostname ? `<div class="row2">🏷️ ${esc(d.hostname)}</div>` : ''}
      <div class="row2">
        ${(d.ports || []).length ? d.ports.map(p => `<span class="port-tag">${esc(p)}${SERVICE_MAP[p] ? ' ('+SERVICE_MAP[p]+')' : ''}</span>`).join('') : '<span>Açık port yok</span>'}
      </div>
    </div>
  `).join('');
}

function openDeviceDetail(idx) {
  const d = state.devices[idx];
  if (!d) return;
  state.pingIp = d.ip;
  state.detailIdx = idx;
  document.getElementById('pingTarget').textContent = `${d.alias || d.ip} (${d.ip})`;
  runLatencyCheck();

  document.getElementById('devModalTitle').innerHTML = `${icons[d.type] || '❓'} ${esc(d.alias || d.ip)} <button class="btn-ghost" onclick="closeModal('deviceModal')">✕</button>`;
  const bannerEntries = Object.entries(d.banners || {});
  const bannerHtml = bannerEntries.length
    ? bannerEntries.map(([p, b]) => `<div style="margin-top:6px"><b>Port ${esc(p)}:</b><pre class="banner-box">${esc(b)}</pre></div>`).join('')
    : '<div style="color:var(--muted);font-size:11.5px">Banner yakalanmadı.</div>';

  // Not: onclick içine cihaz verisi (key/mac) yazılmaz; yalnızca sayısal indeks kullanılır.
  document.getElementById('devModalBody').innerHTML = `
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:12px;background:var(--bg);padding:10px;border-radius:8px">
      <div><span style="color:var(--muted)">IP Adresi:</span><br><b>${esc(d.ip)}</b></div>
      <div><span style="color:var(--muted)">MAC Adresi:</span><br><b style="font-family:monospace">${esc(d.mac || '—')}</b></div>
      <div><span style="color:var(--muted)">Üretici:</span><br><b>${esc(d.vendor || '—')}</b></div>
      <div><span style="color:var(--muted)">Hostname:</span><br><b>${esc(d.hostname || '—')}</b></div>
      <div style="grid-column:1/-1"><span style="color:var(--muted)">Ağ:</span><br><b>${esc((state.nets[d.network_id] || {}).label || '—')}</b>
        ${d.network_id != null ? `<button class="btn-ghost" style="margin-left:6px" onclick="closeModal('deviceModal');openMap(${d.network_id})">🗺️ Haritada</button>` : ''}</div>
    </div>
    <label class="field-lbl">Takma Ad (Alias)</label>
    <div style="display:flex;gap:6px;margin-bottom:10px">
      <input id="editAlias" type="text" value="${esc(d.alias)}" placeholder="Örn: Salon TV, ESP32 Sensör" style="flex:1" maxlength="64">
      <button class="btn" onclick="saveAlias(${idx})">Kaydet</button>
    </div>
    <label class="field-lbl">Cihaz Notları</label>
    <div style="display:flex;gap:6px;margin-bottom:12px">
      <input id="editNotes" type="text" value="${esc(d.notes)}" placeholder="Örn: Sabit IP, Çocuk odası" style="flex:1" maxlength="500">
      <button class="btn-ghost" onclick="saveNotes(${idx})">Notu Kaydet</button>
    </div>
    <div class="row-wrap" style="margin-bottom:12px">
      ${d.mac ? `<button class="btn" onclick="sendWol(${idx})">⚡ Wake-on-LAN Gönder</button>` : ''}
      <button class="btn-ghost" onclick="runLatencyCheck()">📡 Gecikme Ölç</button>
    </div>
    <div class="sec-title">🔍 Yakalanan Servis Bannerları</div>
    ${bannerHtml}
  `;
  document.getElementById('deviceModal').style.display = 'flex';
}

async function saveAlias(idx) {
  const d = state.devices[idx]; if (!d) return;
  const alias = document.getElementById('editAlias').value;
  await postJSON('/api/alias', {key: d.key, alias});
  log(`✏️ Takma ad güncellendi: ${alias}`);
  await loadDevices();
}

async function saveNotes(idx) {
  const d = state.devices[idx]; if (!d) return;
  const notes = document.getElementById('editNotes').value;
  await postJSON('/api/notes', {key: d.key, notes});
  log(`📝 Cihaz notu kaydedildi.`);
  await loadDevices();
}

async function sendWol(idx) {
  const d = state.devices[idx]; if (!d || !d.mac) return;
  const r = await postJSON('/api/wol', {mac: d.mac});
  log(`⚡ Wake-on-LAN gönderildi → ${d.mac} (${r.status})`);
}

async function runLatencyCheck() {
  if (!state.pingIp) return;
  const r = await api('/api/ping?ip=' + encodeURIComponent(state.pingIp));
  const d = await r.json();
  document.getElementById('pingResult').textContent = d.ms != null ? `${d.ms} ms` : 'Yanıt yok';
}
setInterval(() => { if (state.pingIp && !authWarned) runLatencyCheck().catch(() => {}); }, 4000);

async function loadDevices() {
  const r = await api('/api/devices');
  state.devices = await r.json();
  renderDevices();
  syncBlips();
}
function syncBlips() {
  // Radar yalnızca listede görünen (seçili ağın) çevrimiçi cihazları gösterir
  const keep = new Set(state.devices.filter(d => d.online && devVisible(d)).map(d => d.ip));
  for (let i = blips.length - 1; i >= 0; i--) if (!keep.has(blips[i].ip)) blips.splice(i, 1);
  for (const d of state.devices) if (keep.has(d.ip)) addBlip(d);
}

async function loadStatus() {
  const r = await api('/api/status');
  const s = await r.json();
  if (!document.getElementById('targetInput').value && s.default_range) {
    document.getElementById('targetInput').value = s.default_range;
  }
  updateWatchdogUI(s.watchdog_enabled, s.watchdog_interval);
  showCurrentNet(s.current_network);
}

function showCurrentNet(n) {
  state.currentNet = n ? n.id : null;
  if (n) state.nets[n.id] = n;
  const chip = document.getElementById('netChip');
  chip.innerHTML = n
    ? `📶 Ağ: <b>${esc(n.label)}</b> ${n.lat != null ? '· 📍 ' + esc(n.address || 'konum kayıtlı') : '· ❔ konum yok'}`
    : '📶 Ağ: <b>henüz taranmadı</b>';
}
document.getElementById('netChip').onclick = () => openMap(state.currentNet);
document.getElementById('netFilter').onchange = e => {
  state.netFilter = e.target.value;
  try { localStorage.setItem('lr_netFilter', state.netFilter); } catch (_) {}
  renderDevices();
  syncBlips();
};
try {
  const f = localStorage.getItem('lr_netFilter');
  if (f) { state.netFilter = f; document.getElementById('netFilter').value = f; }
} catch (_) {}

// ── Konum (tarayıcı) ─────────────────────────────────────────────────
// Güvenli bağlamda (localhost, tünel https://, Android uygulaması) tarayıcı konumu kullanılır.
const GEO_OK = window.isSecureContext && 'geolocation' in navigator;
function getPos(timeout = 6000, highAcc = true) {
  return new Promise(res => {
    if (!GEO_OK) return res(null);
    navigator.geolocation.getCurrentPosition(
      p => res({lat: +p.coords.latitude.toFixed(6), lng: +p.coords.longitude.toFixed(6),
                acc: Math.round(p.coords.accuracy)}),
      () => res(null), {enableHighAccuracy: highAcc, timeout, maximumAge: 60000});
  });
}
function geoAllowed() { try { return localStorage.getItem('lr_geo') !== 'off'; } catch (_) { return true; } }

function updateWatchdogUI(enabled, interval) {
  const pill = document.getElementById('wdPill');
  const dot = document.getElementById('wdDot');
  const lbl = document.getElementById('wdLabel');
  document.getElementById('wdEnabled').value = enabled ? '1' : '0';
  if (interval) document.getElementById('wdInterval').value = String(interval);
  if (enabled) {
    pill.classList.add('active'); dot.textContent = '🟢';
    lbl.textContent = `Nöbetçi: Açık (${Math.round(interval/60)}dk)`;
  } else {
    pill.classList.remove('active'); dot.textContent = '⚪';
    lbl.textContent = 'Nöbetçi: Kapalı';
  }
}

document.getElementById('wdPill').onclick = () => {
  document.getElementById('settingsBtn').click();
};

document.getElementById('scanBtn').onclick = async () => {
  const btn = document.getElementById('scanBtn');
  btn.disabled = true; btn.textContent = 'Taranıyor...';
  const targets = document.getElementById('targetInput').value.trim();
  const ports = document.getElementById('portMode').value;
  // Tarama yapılan yerin konumu (izin verilmişse; en fazla 4 sn beklenir)
  const pos = geoAllowed() ? await getPos(4000, false) : null;
  try {
    const r = await postJSON('/api/scan', {targets, ports, ...(pos || {})});
    if (r.status === 400) {
      const d = await r.json();
      log('❌ ' + d.error);
      btn.disabled = false; btn.textContent = '▶ Tara';
    }
  } catch (e) { btn.disabled = false; btn.textContent = '▶ Tara'; }
};

function showTunnel(s) {
  const st = document.getElementById('tunnelState');
  st.textContent = s.running ? 'açık' : (s.error ? 'kapalı — ' + s.error : 'kapalı');
  st.style.color = s.running ? '#00e5a0' : '#ff4d5e';
  document.getElementById('tunnelBox').style.display = s.full_url ? 'block' : 'none';
  document.getElementById('tunnelUrl').value = s.full_url || '';
  if (s.token) document.getElementById('panelKey').value = s.token;
}
async function refreshTunnel() {
  const r = await api('/api/tunnel/status');
  showTunnel(await r.json());
}
async function refreshTelegram() {
  const r = await api('/api/telegram/config');
  const d = await r.json();
  const box = document.getElementById('tgSaved');
  if (d.token_set) {
    box.innerHTML = '✅ Kayıtlı bot token: <b>' + esc(d.token_hint) + '</b><br>' +
      (d.chat_id ? '✅ Kayıtlı chat ID: <b>' + esc(d.chat_id) + '</b>' : '⚠️ Chat ID girilmemiş') +
      '<br><span style="font-size:11px">Değiştirmek için yeni değeri yazıp Kaydet\'e basın; boş bırakılan alan korunur.</span>';
  } else {
    box.innerHTML = d.chat_id ? '⚠️ Bot token girilmemiş · chat ID: <b>' + esc(d.chat_id) + '</b>'
                              : 'ℹ️ Henüz Telegram ayarı kaydedilmedi.';
  }
  document.getElementById('tgChat').placeholder = d.chat_id || '123456789';
  box.innerHTML += '<br>🤖 Kontrol botu: <b>' + esc(d.bot_status || '—') + '</b>' +
    (d.token_set && d.chat_id ? '<br><span style="font-size:11px">Telegram\'da bota <b>/menu</b> yazarak her şeyi oradan yönetebilirsiniz.</span>' : '');
}
function showUpdate(s) {
  const box = document.getElementById('updBox');
  if (!s || s.disabled) { box.textContent = 'Güncelleme denetimi kapalı (--no-update).'; return; }
  const how = {apk: 'Android uygulaması: yeni APK, uygulama açılınca kurulum için sunulur.',
               git: 'Yeni kod GitHub\'dan çekilir, test edilir ve LAN Radar yeniden başlatılır.',
               files: 'Sürüm arşivi indirilir, test edilir ve LAN Radar yeniden başlatılır.'}[s.mode] || '';
  box.innerHTML = `Kurulu: <b>v${esc(s.current)}</b> · GitHub: <b>${s.latest ? 'v' + esc(s.latest) : '—'}</b>
    ${s.newer ? ' · <b style="color:var(--accent)">🆕 yeni sürüm var</b>' : (s.latest ? ' · ✅ güncel' : '')}
    <br><span style="font-size:11px">${esc(how)} Son denetim: ${esc(ago(s.last_check))}.</span>
    ${s.error ? '<br>⚠️ ' + esc(s.error) : ''}
    ${s.newer && s.notes ? '<br><span style="font-size:11.5px;white-space:pre-wrap">' + esc(s.notes.slice(0, 600)) + '</span>' : ''}`;
  document.getElementById('optUpdAuto').checked = !!s.auto;
  const ap = document.getElementById('updApply');
  ap.style.display = s.newer && s.mode !== 'apk' ? '' : 'none';
  ap.textContent = '⬆️ v' + (s.latest || '') + ' sürümüne güncelle';
}
async function refreshUpdate() {
  const r = await api('/api/update');
  showUpdate(await r.json());
}
document.getElementById('updCheck').onclick = async () => {
  setMsg('updMsg', '⏳ GitHub denetleniyor…', true);
  const r = await postJSON('/api/update', {action: 'check'});
  const d = await r.json();
  showUpdate(d);
  setMsg('updMsg', d.error ? '⚠️ ' + d.error : (d.newer ? '🆕 v' + d.latest + ' hazır.' : '✅ Güncel.'), !d.error);
};
document.getElementById('updApply').onclick = async () => {
  if (!confirm('LAN Radar güncellenip yeniden başlatılacak (tünel linki değişir, açık terminaller kapanır). Devam?')) return;
  setMsg('updMsg', '⏳ İndiriliyor ve test ediliyor…', true);
  const r = await postJSON('/api/update', {action: 'apply'});
  const d = await r.json();
  setMsg('updMsg', (d.ok ? '✅ ' : '❌ ') + d.message + (d.ok ? ' — sayfa birazdan yenilenecek.' : ''), d.ok);
  if (d.ok) setTimeout(() => location.reload(), 15000);
};
document.getElementById('optUpdAuto').onchange = e => postJSON('/api/update', {action: 'auto', auto: e.target.checked});

document.getElementById('optGeoBrowser').onchange = e => {
  try { localStorage.setItem('lr_geo', e.target.checked ? 'on' : 'off'); } catch (_) {}
};
document.getElementById('optGeocode').onchange = e => postJSON('/api/settings', {geocode: e.target.checked});

document.getElementById('settingsBtn').onclick = async () => {
  document.getElementById('settingsModal').style.display = 'flex';
  setMsg('tgMsg', ''); setMsg('tunnelMsg', '');
  const gb = document.getElementById('optGeoBrowser');
  gb.checked = geoAllowed(); gb.disabled = !GEO_OK;
  if (!GEO_OK) gb.parentElement.title = 'Tarayıcı konumu yalnızca güvenli bağlantıda (localhost / https) çalışır';
  document.getElementById('optGeocode').checked = MAP.data.geocode !== false;
  setMsg('updMsg', '');
  await Promise.all([refreshTunnel(), refreshTelegram(), refreshUpdate()]).catch(() => {});
};
document.getElementById('tunnelCopy').onclick = async () => {
  const ok = await copyText(document.getElementById('tunnelUrl').value);
  setMsg('tunnelMsg', ok ? '📋 Link kopyalandı.' : 'Kopyalanamadı; kutudan elle seçin.', ok);
};
document.getElementById('panelKeyShow').onclick = () => {
  const k = document.getElementById('panelKey');
  k.type = k.type === 'password' ? 'text' : 'password';
};
document.getElementById('panelKeyCopy').onclick = async () => {
  const ok = await copyText(document.getElementById('panelKey').value);
  setMsg('tunnelMsg', ok ? '📋 Panel anahtarı kopyalandı.' : 'Kopyalanamadı.', ok);
};

document.getElementById('wdSaveBtn').onclick = async () => {
  const enabled = document.getElementById('wdEnabled').value === '1';
  const interval = parseInt(document.getElementById('wdInterval').value, 10);
  await postJSON('/api/watchdog', {enabled, interval});
  updateWatchdogUI(enabled, interval);
  log(enabled ? `🛡️ Nöbetçi modu başlatıldı (${interval}s)` : '🛡️ Nöbetçi modu durduruldu');
};

document.getElementById('tgSave').onclick = async () => {
  const btn = document.getElementById('tgSave');
  // Telefon klavyelerinin eklediği boşluk/satır sonu temizlenir
  const token = document.getElementById('tgToken').value.replace(/\s+/g, '');
  const chat_id = document.getElementById('tgChat').value.replace(/\s+/g, '');
  // Boş alan gönderilirse kayıtlı değer korunur (token tarayıcıya geri okunmaz).
  const payload = {};
  if (token) payload.token = token;
  if (chat_id) payload.chat_id = chat_id;
  if (!token && !chat_id) { setMsg('tgMsg', 'Bot token veya chat ID yazın.'); return; }
  btn.disabled = true; setMsg('tgMsg', '⏳ Kaydediliyor ve Telegram ile deneniyor…', true);
  try {
    const r = await postJSON('/api/telegram/config', payload);
    const d = await r.json();
    if (!d.ok) { setMsg('tgMsg', '❌ Kaydedilmedi: ' + d.error); log('❌ ' + d.error); return; }
    document.getElementById('tgToken').value = '';
    document.getElementById('tgChat').value = '';
    let m = '✅ Kaydedildi.';
    if (d.bot) m += ' Bot: @' + d.bot + '.';
    if (d.sent) m += ' Test mesajı gönderildi — Telegram\'ı kontrol edin.';
    if (d.warn) m += ' ⚠️ ' + d.warn;
    setMsg('tgMsg', m, !d.warn);
    log(m);
    await refreshTelegram();
  } catch (e) {
    setMsg('tgMsg', '❌ ' + e.message);
  } finally { btn.disabled = false; }
};

document.getElementById('tgTest').onclick = async () => {
  setMsg('tgMsg', '⏳ Deneniyor…', true);
  const r = await postJSON('/api/telegram/send', {test: true});
  const d = await r.json();
  const m = d.ok ? '✅ Telegram çalışıyor: @' + d.bot + (d.sent ? ' — test mesajı gönderildi.' : '')
                 : '❌ Hata: ' + d.error;
  setMsg('tgMsg', m, d.ok);
  log(m);
};

document.getElementById('tunnelStart').onclick = async () => {
  const btn = document.getElementById('tunnelStart');
  btn.disabled = true; btn.textContent = 'Başlatılıyor...';
  const r = await postJSON('/api/tunnel/start');
  const d = await r.json();
  btn.disabled = false; btn.textContent = '▶ Tüneli Başlat';
  if (d.error) { setMsg('tunnelMsg', '❌ ' + d.error); log('❌ Tünel hatası: ' + d.error); return; }
  setMsg('tunnelMsg', '🌐 Tünel açık.', true);
  log('🌐 Cloudflare tüneli açıldı: ' + d.url);
  refreshTunnel();
};

document.getElementById('tunnelStop').onclick = async () => {
  await postJSON('/api/tunnel/stop');
  setMsg('tunnelMsg', '⏹ Tünel durduruldu.', true);
  refreshTunnel();
  log('⏹ Tünel kapatıldı (otomatik yeniden başlatma duraklatıldı; ▶ ile devam eder).');
};

document.getElementById('tgSend').onclick = async () => {
  const r = await postJSON('/api/telegram/send');
  const d = await r.json();
  const m = d.ok ? '📨 Tünel linki Telegram\'a gönderildi.' : '❌ ' + d.error;
  setMsg('tunnelMsg', m, d.ok);
  log(m);
};

document.getElementById('ouiUpdateBtn').onclick = async () => {
  const btn = document.getElementById('ouiUpdateBtn');
  btn.disabled = true; btn.textContent = '⏳ İndiriliyor...';
  const r = await postJSON('/api/oui/update');
  const d = await r.json();
  btn.disabled = false; btn.textContent = '🔄 IEEE Üretici (OUI) Güncelle';
  log(d.ok ? `✅ IEEE OUI veritabanı güncellendi (${d.count} kayıt)` : '❌ ' + d.error);
};

// ═════════════ HARİTA ═════════════
const MAP = {map: null, nets: null, pts: null, apLayer: null, me: null, meAcc: null, temp: null, watch: null,
             data: {networks: [], points: [], current: null}, sel: null, mode: null, pick: null,
             showPts: false, showNoLoc: false, didFit: false, here: null,
             aps: {aps: [], last: null, connected: {}}, selAp: null, showAps: true};
const SRC_TR = {android: 'telefon GPS', browser: 'tarayıcı', termux: 'Termux:API', telegram: 'Telegram',
                manual: 'elle', device: 'cihaz'};
function ago(ts) {
  if (!ts) return '—';
  const s = Math.max(0, Math.round(Date.now() / 1000 - ts));
  if (s < 60) return s + ' sn önce';
  if (s < 3600) return Math.floor(s / 60) + ' dk önce';
  if (s < 86400) return Math.floor(s / 3600) + ' sa önce';
  return new Date(ts * 1000).toLocaleString('tr-TR', {dateStyle: 'short', timeStyle: 'short'});
}
function distM(a, b, c, d) {
  const R = 6371000, r = x => x * Math.PI / 180;
  const h = Math.sin(r(c - a) / 2) ** 2 + Math.cos(r(a)) * Math.cos(r(c)) * Math.sin(r(d - b) / 2) ** 2;
  return 2 * R * Math.asin(Math.sqrt(h));
}
function fmtDist(m) { return m < 1000 ? Math.round(m) + ' m' : (m / 1000).toFixed(m < 10000 ? 1 : 0) + ' km'; }
function dirUrl(n) { return `https://www.google.com/maps/dir/?api=1&destination=${n.lat},${n.lng}`; }

function loadLeaflet() {
  if (window.L) return Promise.resolve();
  return new Promise((res, rej) => {
    const css = document.createElement('link');
    css.rel = 'stylesheet'; css.href = '/static/leaflet.css';
    css.onerror = () => { css.onerror = null; css.href = 'https://unpkg.com/leaflet@1.9.4/dist/leaflet.css'; };
    document.head.appendChild(css);
    const js = document.createElement('script');
    js.src = '/static/leaflet.js';
    js.onload = res;
    js.onerror = () => {
      const b = document.createElement('script');
      b.src = 'https://unpkg.com/leaflet@1.9.4/dist/leaflet.js';
      b.onload = res; b.onerror = () => rej(new Error('Harita kütüphanesi yüklenemedi'));
      document.head.appendChild(b);
    };
    document.head.appendChild(js);
  });
}

async function openMap(selectId) {
  document.getElementById('mapView').classList.add('show');
  if (location.hash !== '#harita') history.replaceState(null, '', location.pathname + '#harita');
  try { await loadLeaflet(); } catch (e) {
    document.getElementById('mapPanel').innerHTML = `<div class="mp-head"><b class="mp-title">❌ ${esc(e.message)}</b></div>`;
    return;
  }
  if (!MAP.map) initMap();
  if (selectId != null) { MAP.sel = selectId; MAP.selAp = null; MAP.mode = null; }
  await refreshAps().catch(() => {});
  await refreshNetworks();
  setTimeout(() => MAP.map.invalidateSize(), 50);
  const n = netById(MAP.sel);
  if (n && n.lat != null) MAP.map.setView([n.lat, n.lng], Math.max(MAP.map.getZoom(), 16));
}
function closeMap() {
  document.getElementById('mapView').classList.remove('show');
  if (MAP.watch != null) { navigator.geolocation.clearWatch(MAP.watch); MAP.watch = null; }
  document.getElementById('fabMe').classList.remove('on');
  cancelPick();
  history.replaceState(null, '', location.pathname);
}
function initMap() {
  const map = L.map('leaf', {zoomControl: false, attributionControl: true, tap: true}).setView([39.0, 35.2], 6);
  L.control.zoom({position: 'topright'}).addTo(map);
  L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', {
    maxZoom: 19, referrerPolicy: 'strict-origin-when-cross-origin',
    attribution: '&copy; <a href="https://www.openstreetmap.org/copyright" target="_blank" rel="noopener">OpenStreetMap</a> katkıda bulunanlar'
  }).addTo(map);
  MAP.apLayer = L.layerGroup().addTo(map);      // ağ iğnelerinin altında kalsın diye önce eklenir
  MAP.nets = L.layerGroup().addTo(map);
  MAP.pts = L.layerGroup();
  map.on('click', e => onMapClick(e.latlng));
  map.on('zoomend moveend', () => drawAps());     // etiket çakışması ekran konumuna göre hesaplanır
  MAP.map = map;
}
function netById(id) { return MAP.data.networks.find(n => n.id === id) || null; }

// ── Çevredeki Wi-Fi ağları (erişim noktaları) ──
async function refreshAps() {
  const r = await api('/api/aps');
  MAP.aps = await r.json();
  if (MAP.map) { drawAps(); if (MAP.mode !== 'pick') renderMapPanel(); }
}
function apById(b) { return MAP.aps.aps.find(a => a.bssid === b) || null; }
const SEC_COLOR = s => s.startsWith('Açık') ? '#ff7043' : s === 'WEP' ? '#ffb300' : s.startsWith('WPA3') ? '#00e5a0'
                       : s === '?' ? '#9e9e9e' : '#29b6f6';
function apMine(a) {
  const c = MAP.aps.connected || {};
  return c.bssid ? a.bssid === c.bssid : (!!c.ssid && a.ssid === c.ssid);
}
// Erişim noktasının yaklaşık yeri: sinyalin en güçlü alındığı noktadan, sinyal gücüne göre
// birkaç metre ile ~120 m arası uzaklıkta (yön BSSID'den sabit türetilir; iğneler üst üste binmez).
function apPos(a) {
  let h = 0;
  for (const ch of a.bssid) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
  const lvl = a.best_level ?? -70;
  const d = Math.min(120, Math.max(8, Math.pow(10, (-35 - lvl) / 25)));
  const ang = (h % 3600) / 3600 * 2 * Math.PI;
  return [a.lat + d * Math.cos(ang) / 111320, a.lng + d * Math.sin(ang) / (111320 * Math.cos(a.lat * Math.PI / 180))];
}
function apMatch(a) {
  const q = (document.getElementById('mapQ').value || '').trim().toLocaleLowerCase('tr');
  return !q || [a.ssid, a.bssid, a.vendor, a.security].some(x => (x || '').toLocaleLowerCase('tr').includes(q));
}
function drawAps() {
  if (!MAP.apLayer) return;
  MAP.apLayer.clearLayers();
  if (!MAP.showAps) return;
  const z = MAP.map.getZoom();
  const shown = MAP.aps.aps.filter(a => a.lat != null && apMatch(a))
                  .sort((a, b) => (b.bssid === MAP.selAp) - (a.bssid === MAP.selAp) || (b.best_level ?? -999) - (a.best_level ?? -999));
  const labels = z >= 16 && shown.length <= 600;
  const taken = [];          // etiket kutuları (ekran pikseli): çakışan etiket gösterilmez
  for (const a of shown) {
    const sel = a.bssid === MAP.selAp, mine = apMine(a);
    const pos = apPos(a);
    let perm = false;
    if (labels) {
      const p = MAP.map.latLngToContainerPoint(pos);
      const name = a.ssid || '(gizli ağ)';
      const r = {x: p.x + 7, y: p.y - 9, w: Math.min(180, name.length * 6.6 + 14), h: 18};
      perm = !taken.some(t => r.x < t.x + t.w && r.x + r.w > t.x && r.y < t.y + t.h && r.y + r.h > t.y);
      if (perm) taken.push(r);
    }
    const m = L.circleMarker(pos, {radius: sel ? 9 : (mine ? 8 : 6), color: sel ? '#ffd34d' : '#fff',
      weight: sel || mine ? 3 : 1.5, fillColor: SEC_COLOR(a.security), fillOpacity: .9});
    m.bindTooltip(esc(a.ssid || '(gizli ağ)') + (perm ? '' : ` · ${a.best_level ?? '?'} dBm`),
                  {permanent: perm, direction: 'right', offset: [7, 0], className: 'ap-label'});
    m.on('click', ev => { L.DomEvent.stopPropagation(ev); selectAp(a.bssid); });
    m.addTo(MAP.apLayer);
  }
}
function selectAp(b) {
  MAP.selAp = b; MAP.sel = null; MAP.mode = null; removeTemp();
  document.getElementById('mapPanel').classList.remove('min');
  drawNets(); renderMapPanel();
}
function sigBars(l) {
  if (l == null) return '?';
  return '▂▄▆█'.slice(0, Math.max(1, Math.min(4, Math.floor((l + 100) / 12))));
}
function band(f) { return !f ? '?' : f >= 5925 ? '6 GHz' : f >= 5000 ? '5 GHz' : '2,4 GHz'; }
function panelAp(a) {
  const pos = apPos(a);
  const net = MAP.data.networks.find(n => (n.bssid && n.bssid === a.bssid) || (n.ssid && n.ssid === a.ssid));
  return panelHead(`<span class="sec-dot" style="background:${SEC_COLOR(a.security)}"></span>${esc(a.ssid || '(gizli ağ)')}`
                   + (apMine(a) ? '<span class="cur-badge">bağlısınız</span>' : ''),
                   esc(a.bssid) + (a.vendor && a.vendor !== 'Bilinmiyor' ? ' · ' + esc(a.vendor) : ''),
                   'MAP.selAp=null;drawNets();renderMapPanel()')
    + `<div class="mp-body">
      <div class="kv">
        <div><span>Şifreleme</span><b>${esc(a.security)}</b></div>
        <div><span>Bant / kanal</span><b>${band(a.freq)} · k${a.channel ?? '?'}${a.width ? ' · ' + a.width + ' MHz' : ''}</b></div>
        <div><span>En güçlü sinyal</span><b>${sigBars(a.best_level)} ${a.best_level ?? '?'} dBm</b></div>
        <div><span>Son sinyal</span><b>${sigBars(a.last_level)} ${a.last_level ?? '?'} dBm</b></div>
        <div><span>Görülme</span><b>${a.seen_count} kez</b></div>
        <div><span>Son görülme</span><b>${esc(ago(a.last_seen))}</b></div>
      </div>
      <div class="muted" style="font-size:12px">📍 Yaklaşık yer: sinyalin en güçlü alındığı noktanın yakını
        (${pos[0].toFixed(5)}, ${pos[1].toFixed(5)}${a.acc ? ', ölçüm ±' + Math.round(a.acc) + ' m' : ''}). İlk görülme: ${esc(ago(a.first_seen))}.</div>
      <div class="mp-actions">
        <a class="btn" href="${dirUrl({lat: pos[0], lng: pos[1]})}" target="_blank" rel="noopener">🧭 Yol tarifi</a>
        ${net ? `<button class="btn-ghost" onclick="selectNet(${net.id})">📶 Ağ kartı: ${esc(net.label)}</button>` : ''}
      </div>
    </div>`;
}
function apListHtml() {
  const last = MAP.aps.last;
  if (!MAP.showAps || !last) return '';
  const recent = MAP.aps.aps.filter(a => a.last_seen >= last.ts - 5 && apMatch(a))
                   .sort((a, b) => (b.last_level ?? -999) - (a.last_level ?? -999));
  return `<div class="sec-title" style="margin:8px 0 0;text-transform:none">📶 Son Wi-Fi taraması · ${recent.length} ağ · ${esc(ago(last.ts))}</div>
    ${recent.slice(0, 15).map(a => `<button class="mini" onclick="selectAp('${a.bssid}');${a.lat != null ? `MAP.map.setView(apPos(apById('${a.bssid}')), Math.max(MAP.map.getZoom(), 17))` : ''}">
        <span class="sec-dot" style="background:${SEC_COLOR(a.security)}"></span>
        <span class="grow"><b>${esc(a.ssid || '(gizli ağ)')}</b>${apMine(a) ? '<span class="cur-badge">bağlı</span>' : ''}
          <span class="sub">${esc(a.security)} · ${band(a.freq)} k${a.channel ?? '?'}${a.vendor && a.vendor !== 'Bilinmiyor' ? ' · ' + esc(a.vendor) : ''}</span></span>
        <span class="sig">${sigBars(a.last_level)} ${a.last_level ?? ''}</span></button>`).join('')}
    ${recent.length > 15 ? `<div class="muted" style="font-size:12px">+${recent.length - 15} ağ daha haritada.</div>` : ''}`;
}

async function refreshNetworks() {
  const r = await api('/api/networks');
  MAP.data = await r.json();
  for (const n of MAP.data.networks) state.nets[n.id] = n;
  if (MAP.data.here) MAP.here = MAP.here || MAP.data.here;
  showCurrentNet(netById(MAP.data.current));
  if (MAP.map) { drawNets(); renderMapPanel(); }
}

function pinIcon(n) {
  const cls = [n.id === MAP.data.current ? 'cur' : '', n.devices_online ? '' : 'idle', n.id === MAP.sel ? 'sel' : ''].join(' ');
  return L.divIcon({className: 'cpin-wrap', iconSize: [0, 0], iconAnchor: [0, 0],
    html: `<div class="cpin ${cls}"><b>${n.devices_online || 0}</b></div><span class="cpin-label">${esc(n.label)}</span>`});
}
function netMatch(n) {
  const q = (document.getElementById('mapQ').value || '').trim().toLocaleLowerCase('tr');
  return !q || [n.label, n.ssid, n.subnet, n.address, n.gw_ip].some(x => (x || '').toLocaleLowerCase('tr').includes(q));
}
function drawNets() {
  MAP.nets.clearLayers();
  const shown = MAP.data.networks.filter(n => n.lat != null && netMatch(n));
  for (const n of shown) {
    const m = L.marker([n.lat, n.lng], {icon: pinIcon(n), keyboard: true, title: n.label, riseOnHover: true,
                                        zIndexOffset: n.id === MAP.sel ? 1000 : 0});
    m.on('click', ev => { L.DomEvent.stopPropagation(ev); selectNet(n.id); });
    m.addTo(MAP.nets);
    if (n.acc && n.acc < 2000 && n.id === MAP.sel) {
      L.circle([n.lat, n.lng], {radius: n.acc, color: '#ffb300', weight: 1, fillOpacity: .08, interactive: false}).addTo(MAP.nets);
    }
  }
  MAP.pts.clearLayers();
  if (MAP.showPts) {
    MAP.pts.addTo(MAP.map);
    for (const p of MAP.data.points) {
      const n = netById(p.network_id);
      L.circleMarker([p.lat, p.lng], {radius: 5, color: '#fff', weight: 1.5, fillColor: '#29b6f6', fillOpacity: .9})
        .bindTooltip(`${esc(n ? n.label : 'Ağ')} · ${esc(ago(p.ts))} · ${p.hosts_up} cihaz`, {direction: 'top', offset: [0, -5]})
        .on('click', ev => { L.DomEvent.stopPropagation(ev); if (n) selectNet(n.id); })
        .addTo(MAP.pts);
    }
  } else MAP.pts.remove();
  drawAps();
  if (!MAP.didFit) {
    MAP.didFit = true;
    fitAll();
  }
}
function fitAll() {
  const pts = MAP.data.networks.filter(n => n.lat != null).map(n => [n.lat, n.lng]);
  if (MAP.here) pts.push([MAP.here.lat, MAP.here.lng]);
  const last = MAP.aps.last;
  if (last && last.lat != null) pts.push([last.lat, last.lng]);      // son Wi-Fi taramasının yeri
  const wide = innerWidth >= 900;
  const pad = wide ? {paddingTopLeft: [410, 110], paddingBottomRight: [60, 40]}
                   : {paddingTopLeft: [40, 150], paddingBottomRight: [60, Math.round(innerHeight * 0.48)]};
  if (pts.length) MAP.map.fitBounds(pts.length === 1 ? [pts[0], pts[0]] : pts, {...pad, maxZoom: 16});
}
function selectNet(id) {
  MAP.sel = id; MAP.selAp = null; MAP.mode = null; removeTemp();
  document.getElementById('mapPanel').classList.remove('min');
  drawNets(); renderMapPanel();
}

function panelHead(title, sub, close) {
  return `<div class="mp-head"><div style="min-width:0"><b class="mp-title">${title}</b>${sub ? `<div class="mp-sub">${sub}</div>` : ''}</div>
    <button class="mp-x" onclick="${close || 'togglePanel()'}" aria-label="Kapat">${close ? '✕' : (document.getElementById('mapPanel').classList.contains('min') ? '▴' : '▾')}</button></div>`;
}
function togglePanel() { document.getElementById('mapPanel').classList.toggle('min'); renderMapPanel(); }

function renderMapPanel() {
  const box = document.getElementById('mapPanel');
  if (MAP.mode === 'pick') { box.innerHTML = panelPick(); return; }
  const ap = MAP.selAp && apById(MAP.selAp);
  if (ap) { box.innerHTML = panelAp(ap); return; }
  const n = netById(MAP.sel);
  if (n) { box.innerHTML = panelNet(n); return; }
  const here = MAP.here;
  let list = MAP.data.networks.filter(netMatch).filter(x => MAP.showNoLoc || x.lat != null || x.id === MAP.data.current);
  list = list.map(x => ({n: x, d: here && x.lat != null ? distM(here.lat, here.lng, x.lat, x.lng) : null}));
  list.sort((a, b) => (b.n.id === MAP.data.current) - (a.n.id === MAP.data.current) ||
                      (here ? (a.d ?? 9e12) - (b.d ?? 9e12) : b.n.last_seen - a.n.last_seen));
  const noLoc = MAP.data.networks.filter(x => x.lat == null).length;
  box.innerHTML = panelHead(here ? 'Yakınımdaki ağlar' : 'Tarama yapılan yerler',
      `${MAP.data.networks.length} ağ · ${MAP.data.networks.length - noLoc} tanesi haritada`)
    + `<div class="mp-body">${list.length ? list.map(({n: x, d}) => `
      <button class="mini" onclick="selectNet(${x.id})">
        <span class="cdot ${x.lat == null ? 'nol' : (x.devices_online ? '' : 'idle')}">${x.devices_online || 0}</span>
        <span class="grow"><b>${esc(x.label)}</b>${x.id === MAP.data.current ? '<span class="cur-badge">şu an</span>' : ''}
          <span class="sub">${esc(x.address || (x.lat == null ? '❔ konum yok' : x.lat.toFixed(4) + ', ' + x.lng.toFixed(4)))}</span></span>
        <span class="muted">${d != null ? fmtDist(d) : ''}</span></button>`).join('')
      : '<div class="muted" style="padding:6px 2px">Henüz konumu olan ağ yok. Tarama yaparken konum izni verin ya da bir ağı seçip “Konum ekle”ye basın.</div>'}
      ${noLoc && !MAP.showNoLoc ? `<div class="muted" style="font-size:12px">❔ ${noLoc} ağın konumu yok — üstteki “Konumsuz ağlar” ile listeleyin.</div>` : ''}
      ${apListHtml()}
    </div>`;
}

function panelNet(n) {
  const here = MAP.here;
  const d = here && n.lat != null ? distM(here.lat, here.lng, n.lat, n.lng) : null;
  const devs = state.devices.map((x, i) => [x, i]).filter(([x]) => x.network_id === n.id)
                 .sort((a, b) => b[0].online - a[0].online);
  const cur = n.id === MAP.data.current;
  return panelHead(esc(n.label) + (cur ? '<span class="cur-badge">şu an bağlı</span>' : ''),
                   esc([n.ssid && n.ssid !== n.label ? 'Wi-Fi: ' + n.ssid : '', n.subnet].filter(Boolean).join(' · ')),
                   'MAP.sel=null;drawNets();renderMapPanel()')
    + `<div class="mp-body">
      <div class="mp-addr">${n.lat == null ? '<span class="muted">❔ Konum kayıtlı değil</span>' : esc(n.address || 'Adres bulunamadı')}</div>
      ${n.lat != null ? `<div class="muted" style="font-size:12px">🧭 ${n.lat.toFixed(5)}, ${n.lng.toFixed(5)}${n.acc ? ' · ±' + Math.round(n.acc) + ' m' : ''}
         <span class="gps-src">${esc(SRC_TR[n.loc_src] || n.loc_src || '')}</span> · ${esc(ago(n.loc_ts))}${d != null ? ' · sana ' + fmtDist(d) : ''}</div>` : ''}
      <div class="kv">
        <div><span>Cihazlar</span><b>🟢 ${n.devices_online || 0} / ${n.devices_total || 0}</b></div>
        <div><span>Tarama</span><b>${n.scan_count} kez</b></div>
        <div><span>Son tarama</span><b>${esc(ago(n.last_seen))}</b></div>
        <div><span>İlk görülme</span><b>${esc(ago(n.first_seen))}</b></div>
        <div><span>Ağ geçidi</span><b>${esc(n.gw_ip || '—')}</b></div>
        <div><span>Geçit MAC</span><b style="font-family:monospace;font-size:11.5px">${esc(n.gw_mac || '—')}</b></div>
      </div>
      <div class="mp-actions">
        ${n.lat != null ? `<a class="btn" href="${dirUrl(n)}" target="_blank" rel="noopener">🧭 Yol tarifi</a>` : ''}
        ${GEO_OK ? `<button class="btn${n.lat != null ? '-ghost' : ''}" onclick="locHere(${n.id})">📍 ${n.lat != null ? 'Buradan güncelle' : 'Buradayım'}</button>` : ''}
        <button class="btn-ghost" onclick="startPick(${n.id})">🎯 ${n.lat != null ? 'Haritada düzelt' : 'Haritada seç'}</button>
        <button class="btn-ghost" onclick="renameNet(${n.id})">✏️ Ad</button>
        ${n.lat != null ? `<button class="btn-ghost" onclick="netAction(${n.id},'telegram')">📨 Telegram</button>` : ''}
        ${n.lat != null ? `<button class="btn-ghost" onclick="if(confirm('Bu ağın konumu silinsin mi?'))netAction(${n.id},'clear_location')">🗑️ Konumu sil</button>` : ''}
        ${!cur ? `<button class="btn-ghost" onclick="if(confirm('Ağ kaydı silinsin mi? (cihazlar silinmez)'))netAction(${n.id},'delete')">❌ Kaydı sil</button>` : ''}
      </div>
      <div class="sec-title" style="margin:6px 0 0">📋 Bu ağdaki cihazlar (${devs.length})</div>
      ${devs.length ? devs.slice(0, 30).map(([x, i]) => `<button class="mini" onclick="openDeviceDetail(${i})">
          <span>${icons[x.type] || '❓'}</span>
          <span class="grow"><b>${esc(x.alias || x.hostname || x.ip)}</b><span class="sub">${esc(x.ip)}${x.vendor ? ' · ' + esc(x.vendor) : ''}</span></span>
          <span>${x.online ? '🟢' : '⚫'}</span></button>`).join('') : '<div class="muted">Kayıtlı cihaz yok.</div>'}
    </div>`;
}

function panelPick() {
  const n = netById(MAP.sel), p = MAP.pick;
  return panelHead('🎯 Konum: ' + esc(n ? n.label : ''), p ? `${p.lat.toFixed(5)}, ${p.lng.toFixed(5)}` : 'Haritada ağın bulunduğu yere dokunun', 'cancelPick()')
    + `<div class="mp-body"><div class="mp-actions">
        ${p ? '<button class="btn" onclick="savePick()">Konumu kaydet</button>' : ''}
        ${GEO_OK ? '<button class="btn-ghost" onclick="pickHere()">◎ Bulunduğum yer</button>' : ''}
        <button class="btn-ghost" onclick="cancelPick()">Vazgeç</button></div>
        <div class="muted" style="font-size:12px">İğneyi sürükleyerek de düzeltebilirsiniz. Elle verilen konum otomatik ölçümlerle değişmez.</div></div>`;
}
function removeTemp() { if (MAP.temp) { MAP.temp.remove(); MAP.temp = null; } }
function startPick(id) { MAP.sel = id; MAP.mode = 'pick'; MAP.pick = null; removeTemp();
  const n = netById(id); if (n && n.lat != null) setPick({lat: n.lat, lng: n.lng}); else renderMapPanel(); }
function cancelPick() { MAP.mode = null; MAP.pick = null; removeTemp(); if (MAP.map) renderMapPanel(); }
function setPick(ll) {
  MAP.pick = {lat: +(+ll.lat).toFixed(6), lng: +(+ll.lng).toFixed(6)};
  removeTemp();
  MAP.temp = L.marker([MAP.pick.lat, MAP.pick.lng], {draggable: true,
    icon: L.divIcon({className: 'cpin-wrap', iconSize: [0, 0], html: '<div class="cpin new"><b>+</b></div>'})}).addTo(MAP.map);
  MAP.temp.on('dragend', e => setPick(e.target.getLatLng()));
  renderMapPanel();
}
async function pickHere() {
  const p = await getPos(10000);
  if (!p) { alert('Konum alınamadı. Konum izni verin ve konumu açın.'); return; }
  showMe(p, true); setPick(p);
}
async function savePick() {
  if (!MAP.pick) return;
  const r = await postJSON('/api/location', {...MAP.pick, network_id: MAP.sel, manual: true});
  const d = await r.json();
  if (!d.ok) { alert(d.error || 'Kaydedilemedi'); return; }
  MAP.mode = null; MAP.pick = null; removeTemp();
  log('📍 Ağ konumu kaydedildi.');
  await refreshNetworks();
}
function onMapClick(ll) {
  if (MAP.mode === 'pick') { setPick(ll); return; }
  if (MAP.sel != null || MAP.selAp) { MAP.sel = null; MAP.selAp = null; drawNets(); renderMapPanel(); }
}
async function locHere(id) {
  const p = await getPos(12000);
  if (!p) { alert('Konum alınamadı. Tarayıcıya/uygulamaya konum izni verin ve telefonun konumunu açın.'); return; }
  showMe(p, false);
  const r = await postJSON('/api/location', {...p, network_id: id, force: true, src: 'browser'});
  const d = await r.json();
  if (!d.ok) { alert(d.error || 'Kaydedilemedi'); return; }
  log(`📍 Konum güncellendi (±${p.acc} m).`);
  await refreshNetworks();
}
async function renameNet(id) {
  const n = netById(id);
  const v = prompt('Ağ adı (ör. Ev, Ofis, Yazlık). Boş bırakılırsa Wi-Fi adı kullanılır:', n ? (n.name || n.ssid || '') : '');
  if (v === null) return;
  await netAction(id, 'rename', {name: v.trim()});
}
async function netAction(id, action, extra) {
  const r = await postJSON('/api/network', {id, action, ...(extra || {})});
  const d = await r.json();
  if (!d.ok) { alert(d.error || 'İşlem başarısız'); return; }
  if (action === 'telegram') log('📨 Ağ konumu Telegram\'a gönderildi.');
  if (action === 'delete') MAP.sel = null;
  await refreshNetworks();
  await loadDevices();
}
function showMe(p, fly) {
  MAP.here = p;
  const ll = [p.lat, p.lng];
  if (!MAP.me) {
    MAP.meAcc = L.circle(ll, {radius: p.acc || 30, color: '#1a73e8', weight: 1, fillColor: '#1a73e8', fillOpacity: .12, interactive: false}).addTo(MAP.map);
    MAP.me = L.circleMarker(ll, {radius: 8, color: '#fff', weight: 3, fillColor: '#1a73e8', fillOpacity: 1}).addTo(MAP.map);
    MAP.me.bindTooltip('Buradasın', {direction: 'top', offset: [0, -8]});
  } else { MAP.me.setLatLng(ll); MAP.meAcc.setLatLng(ll).setRadius(p.acc || 30); }
  if (fly) MAP.map.flyTo(ll, Math.max(MAP.map.getZoom(), 16), {duration: .6});
}
document.getElementById('fabMe').onclick = () => {
  if (!GEO_OK) { alert('Konum için güvenli bağlantı gerekir: Android uygulaması, http://localhost veya tünel (https) adresi.'); return; }
  const b = document.getElementById('fabMe');
  if (MAP.watch != null) { if (MAP.here) showMe(MAP.here, true); return; }
  b.classList.add('on');
  let first = true;
  MAP.watch = navigator.geolocation.watchPosition(p => {
    showMe({lat: +p.coords.latitude.toFixed(6), lng: +p.coords.longitude.toFixed(6), acc: Math.round(p.coords.accuracy)}, first);
    if (first) { first = false; renderMapPanel(); }
  }, e => { b.classList.remove('on'); MAP.watch = null; alert('Konum alınamadı: ' + e.message); },
  {enableHighAccuracy: true, maximumAge: 10000});
};
document.getElementById('fabFit').onclick = () => fitAll();
document.getElementById('mapBtn').onclick = () => openMap();
document.getElementById('mapClose').onclick = closeMap;
document.getElementById('mapQ').oninput = () => { drawNets(); renderMapPanel(); };
document.getElementById('chipAps').onclick = e => {
  MAP.showAps = !MAP.showAps; e.currentTarget.setAttribute('aria-pressed', MAP.showAps);
  if (!MAP.showAps) MAP.selAp = null;
  drawAps(); renderMapPanel();
};
document.getElementById('chipPts').onclick = e => {
  MAP.showPts = !MAP.showPts; e.currentTarget.setAttribute('aria-pressed', MAP.showPts); drawNets();
};
document.getElementById('chipNoLoc').onclick = e => {
  MAP.showNoLoc = !MAP.showNoLoc; e.currentTarget.setAttribute('aria-pressed', MAP.showNoLoc);
  MAP.sel = null; renderMapPanel();
};

function connectSSE() {
  if (authWarned) return;
  const es = new EventSource('/api/events');
  es.addEventListener('hello', () => log('🔌 Canlı veri akışı (SSE) bağlandı'));
  es.addEventListener('notice', e => log(JSON.parse(e.data).msg));
  es.addEventListener('tunnel', () => { refreshTunnel().catch(() => {}); });
  es.addEventListener('scan_start', e => {
    document.getElementById('scanBtn').disabled = true;
    document.getElementById('scanBtn').textContent = 'Taranıyor...';
    log(`🛰️ Tarama başladı (${JSON.parse(e.data).targets} hedef)`);
  });
  es.addEventListener('device', e => {
    const d = JSON.parse(e.data);
    log(`🟢 ${d.ip} — ${d.type_label || d.type}`);
    addBlip(d);
  });
  es.addEventListener('scan_done', e => {
    const d = JSON.parse(e.data);
    document.getElementById('scanBtn').disabled = false;
    document.getElementById('scanBtn').textContent = '▶ Tara';
    document.getElementById('stats').textContent =
      `${d.stats.hosts_up} canlı / ${d.stats.scanned} tarandı (${d.stats.duration}s)`;
    log(`✅ Tarama tamamlandı (${d.stats.duration}s)`);
    for (const dev of d.diff.new) log(`🆕 YENİ CİHAZ: ${dev.ip} (${dev.vendor || 'Bilinmiyor'})`);
    for (const dev of d.diff.gone) log(`🔴 AYRILDI: ${dev.ip}`);
    refreshNetworks().catch(() => {}).then(loadDevices);
  });
  es.addEventListener('scan_error', e => {
    document.getElementById('scanBtn').disabled = false;
    document.getElementById('scanBtn').textContent = '▶ Tara';
    log(`❌ Tarama hatası: ${JSON.parse(e.data).error}`);
  });
  es.addEventListener('networks', () => { refreshNetworks().catch(() => {}); });
  es.addEventListener('update', e => { showUpdate(JSON.parse(e.data)); });
  es.addEventListener('aps', () => {
    if (document.getElementById('mapView').classList.contains('show')) refreshAps().catch(() => {});
  });
  es.addEventListener('devices', () => { loadDevices().catch(() => {}); });
  es.onerror = () => { es.close(); setTimeout(connectSSE, 3000); };
}

loadStatus().then(async () => {
  await refreshNetworks().catch(() => {});
  await loadDevices();
  connectSSE();
  if (location.hash === '#harita') openMap();
}).catch(() => {});
</script>
</body>
</html>
"""

# ═══════════════════════════════════════════════════════════════════════
#  WEB TERMINAL (pty kabuk oturumları + WebSocket + ayrı şifre)
# ═══════════════════════════════════════════════════════════════════════
TERMINAL_HTML = r"""<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, interactive-widget=resizes-content">
<title>💻 LAN Radar Terminal</title>
<link rel="stylesheet" href="/static/xterm.css" onerror="this.onerror=null;this.href='https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/css/xterm.css'">
<style>
  :root { --bg:#090d12; --panel:#111720; --border:#1c2633; --accent:#00e5a0; --danger:#ff4d5e;
          --text:#d0dce8; --muted:#78899e; }
  * { box-sizing:border-box; }
  html, body { margin:0; height:100%; background:var(--bg); color:var(--text);
               font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif; overflow:hidden; }
  .app { display:flex; flex-direction:column; height:100dvh; height:100vh; }
  @supports (height:100dvh) { .app { height:100dvh; } }
  .bar { display:flex; align-items:center; gap:6px; padding:6px 8px; background:var(--panel);
         border-bottom:1px solid var(--border); overflow-x:auto; flex:none; }
  .bar a, .bar button, .keys button, .line button {
         background:transparent; border:1px solid var(--border); color:var(--text); border-radius:6px;
         padding:5px 9px; font-size:12px; cursor:pointer; white-space:nowrap; text-decoration:none; }
  .bar button.on { border-color:var(--accent); color:var(--accent); background:rgba(0,229,160,.08); }
  .tabs { display:flex; gap:4px; flex:1; min-width:0; overflow-x:auto; }
  .dot { width:9px; height:9px; border-radius:50%; background:var(--danger); flex:none; }
  .dot.ok { background:var(--accent); }
  #term { flex:1; min-height:0; padding:4px 2px 0 6px; }
  .keys { display:flex; gap:4px; padding:5px 6px; background:var(--panel); border-top:1px solid var(--border);
          overflow-x:auto; flex:none; }
  .keys button { padding:7px 10px; font-family:ui-monospace,monospace; min-width:38px; }
  .keys button.on { border-color:var(--accent); color:var(--accent); }
  .line { display:none; gap:6px; padding:6px; background:var(--panel); border-top:1px solid var(--border); flex:none; }
  .line.show { display:flex; }
  .line input, .login input { flex:1; background:var(--bg); border:1px solid var(--border); color:var(--text);
          padding:8px 10px; border-radius:6px; font-size:14px; font-family:ui-monospace,monospace; outline:none; }
  .overlay { position:fixed; inset:0; background:rgba(0,0,0,.82); display:none; align-items:center;
             justify-content:center; z-index:10; padding:16px; }
  .overlay.show { display:flex; }
  .login { background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:20px;
           width:min(380px, 100%); }
  .login h2 { margin:0 0 6px; font-size:17px; color:var(--accent); }
  .login p { margin:0 0 12px; font-size:12px; color:var(--muted); }
  .login .row { display:flex; gap:6px; }
  .login .go { background:var(--accent); color:#090d12; border:0; border-radius:6px; padding:8px 14px;
               font-weight:700; cursor:pointer; }
  .err { color:var(--danger); font-size:12px; margin-top:8px; min-height:16px; }
</style>
</head>
<body>
<div class="app">
  <div class="bar">
    <a href="/" title="Panoya dön">← Pano</a>
    <span class="dot" id="dot" title="Bağlantı durumu"></span>
    <div class="tabs" id="tabs"></div>
    <button id="newBtn" title="Yeni kabuk oturumu">＋</button>
    <button id="killBtn" title="Bu oturumu sonlandır">✕</button>
    <button id="lineBtn" title="Satır modu (klavye sorunlarında)">⌨</button>
    <button id="logoutBtn" title="Terminal oturumunu kapat">🔒</button>
  </div>
  <div id="term"></div>
  <div class="line" id="line">
    <input id="lineIn" type="text" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="Komut yazıp Enter'a basın">
    <button id="lineSend">Gönder</button>
  </div>
  <div class="keys" id="keys">
    <button data-k="esc">Esc</button><button data-k="tab">Tab</button>
    <button data-m="ctrl" id="ctrlKey">Ctrl</button><button data-m="alt" id="altKey">Alt</button>
    <button data-k="up">↑</button><button data-k="down">↓</button>
    <button data-k="left">←</button><button data-k="right">→</button>
    <button data-s="|">|</button><button data-s="~">~</button><button data-s="/">/</button>
    <button data-s="-">-</button><button data-k="home">Home</button><button data-k="end">End</button>
    <button data-k="pgup">PgUp</button><button data-k="pgdn">PgDn</button>
    <button data-c="c">^C</button><button data-c="d">^D</button><button data-c="z">^Z</button><button data-c="l">^L</button>
  </div>
</div>

<div class="overlay" id="loginBox">
  <div class="login">
    <h2>🔐 Terminal Girişi</h2>
    <p id="loginHint">Bu terminal cihazda tam kabuk erişimi verir. Terminal şifresini girin.</p>
    <div class="row">
      <input id="pw" type="password" autocomplete="current-password" placeholder="Terminal şifresi">
      <button class="go" id="loginBtn">Aç</button>
    </div>
    <div class="err" id="loginErr"></div>
  </div>
</div>

<script src="/static/xterm.js"></script>
<script>if (!window.Terminal) document.write('<script src="https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/lib/xterm.js"><\/script>')</script>
<script src="/static/addon-fit.js"></script>
<script>if (!window.FitAddon) document.write('<script src="https://cdn.jsdelivr.net/npm/@xterm/addon-fit@0.10.0/lib/addon-fit.js"><\/script>')</script>
<script>
if (location.search.includes('token=')) history.replaceState(null, '', location.pathname);
const $ = id => document.getElementById(id);
const esc = v => String(v ?? '').replace(/[&<>"'`]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;','`':'&#96;'})[c]);

async function api(url, opts = {}) {
  const headers = {'X-Requested-With': 'lanradar', ...(opts.headers || {})};
  const init = {credentials: 'same-origin', ...opts, headers};
  if ((init.method || 'GET') !== 'GET') {
    headers['Content-Type'] = 'application/json';
    if (init.body === undefined) init.body = '{}';
  }
  const r = await fetch(url, init);
  if (r.status === 401) { location.replace('/'); throw new Error('401'); }   // pano giriş ekranı açılır
  return r;
}
const post = (u, d) => api(u, {method: 'POST', body: JSON.stringify(d || {})});

let term = null, fit = null, ws = null, cur = null, sessions = [];
let ctrl = false, alt = false, retryTimer = null, intentional = false;

function fatal(msg) {
  $('loginBox').classList.add('show');
  $('loginHint').textContent = msg;
  $('pw').style.display = 'none'; $('loginBtn').style.display = 'none';
}
function setDot(ok) { $('dot').classList.toggle('ok', ok); }

function setupTerm() {
  if (term) return;
  term = new Terminal({
    cursorBlink: true, scrollback: 20000, allowProposedApi: false,
    fontSize: window.innerWidth < 600 ? 12 : 14,
    fontFamily: 'ui-monospace, "Cascadia Mono", Menlo, Consolas, "DejaVu Sans Mono", monospace',
    theme: {background: '#090d12', foreground: '#d0dce8', cursor: '#00e5a0'}
  });
  fit = new FitAddon.FitAddon();
  term.loadAddon(fit);
  term.open($('term'));
  doFit();
  term.onData(d => sendInput(applyMods(d)));
  term.onResize(({cols, rows}) => sendCtl({type: 'resize', cols, rows}));
  window.addEventListener('resize', doFit);
  if (window.visualViewport) visualViewport.addEventListener('resize', doFit);
}
function doFit() { try { fit && fit.fit(); } catch (e) {} }

function applyMods(d) {
  if (ctrl && d.length === 1) {
    const c = d.toUpperCase().charCodeAt(0);
    if (c >= 64 && c <= 95) d = String.fromCharCode(c - 64);
    else if (d === ' ') d = '\x00';
    setMod('ctrl', false);
  }
  if (alt) { d = '\x1b' + d; setMod('alt', false); }
  return d;
}
function setMod(m, v) {
  if (m === 'ctrl') { ctrl = v; $('ctrlKey').classList.toggle('on', v); }
  else { alt = v; $('altKey').classList.toggle('on', v); }
}
function sendCtl(o) { if (ws && ws.readyState === 1) ws.send(JSON.stringify(o)); }
function sendInput(d) { sendCtl({type: 'in', d}); }

const KEYS = {esc:'\x1b', tab:'\t', up:'\x1b[A', down:'\x1b[B', right:'\x1b[C', left:'\x1b[D',
              home:'\x1b[H', end:'\x1b[F', pgup:'\x1b[5~', pgdn:'\x1b[6~'};
document.querySelectorAll('#keys button').forEach(b => {
  b.addEventListener('mousedown', e => e.preventDefault());   // klavyeyi kapatma
  b.addEventListener('click', () => {
    if (b.dataset.m) { setMod(b.dataset.m, b.dataset.m === 'ctrl' ? !ctrl : !alt); }
    else if (b.dataset.k) sendInput(applyMods(KEYS[b.dataset.k]));
    else if (b.dataset.s) sendInput(applyMods(b.dataset.s));
    else if (b.dataset.c) sendInput(String.fromCharCode(b.dataset.c.toUpperCase().charCodeAt(0) - 64));
    term && term.focus();
  });
});

$('lineBtn').onclick = () => {
  const on = !$('line').classList.contains('show');
  $('line').classList.toggle('show', on); $('lineBtn').classList.toggle('on', on);
  doFit(); if (on) $('lineIn').focus(); else term.focus();
};
function sendLine() { sendInput($('lineIn').value + '\r'); $('lineIn').value = ''; }
$('lineSend').onclick = sendLine;
$('lineIn').addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); sendLine(); } });

function renderTabs() {
  $('tabs').innerHTML = sessions.map(s =>
    `<button class="${s.id === cur ? 'on' : ''}" data-id="${esc(s.id)}">${s.alive ? '🟢' : '⚫'} ${esc(s.title)}</button>`).join('');
  $('tabs').querySelectorAll('button').forEach(b => b.onclick = () => attach(b.dataset.id));
}
async function loadSessions() {
  sessions = await (await api('/api/term/sessions')).json();
  renderTabs();
}
async function newSession() {
  const r = await post('/api/term/new', {cols: term ? term.cols : 80, rows: term ? term.rows : 24});
  const d = await r.json();
  if (!d.ok) { term.write('\r\n\x1b[31m' + (d.error || 'Oturum açılamadı') + '\x1b[0m\r\n'); return; }
  await loadSessions();
  attach(d.id);
}
$('newBtn').onclick = newSession;
$('killBtn').onclick = async () => {
  if (!cur || !confirm('Bu kabuk oturumu sonlandırılsın mı?')) return;
  await post('/api/term/kill', {id: cur});
  cur = null; await loadSessions();
  if (sessions.length) attach(sessions[sessions.length - 1].id); else newSession();
};
$('logoutBtn').onclick = async () => {
  await post('/api/term/logout');
  intentional = true; if (ws) ws.close();
  location.reload();
};

function attach(id) {
  clearTimeout(retryTimer);
  if (ws) { intentional = true; ws.close(); }
  cur = id; renderTabs();
  term.reset();
  const url = (location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host +
              '/api/term/ws?id=' + encodeURIComponent(id);
  const sock = new WebSocket(url);
  sock.binaryType = 'arraybuffer';
  ws = sock; intentional = false;
  sock.onopen = () => { setDot(true); doFit(); sendCtl({type: 'resize', cols: term.cols, rows: term.rows}); term.focus(); };
  sock.onmessage = e => {
    if (typeof e.data === 'string') {
      const m = JSON.parse(e.data);
      if (m.type === 'exit') { term.write(`\r\n\x1b[33m[Kabuk kapandı, çıkış kodu ${m.code}] ＋ ile yeni oturum açın.\x1b[0m\r\n`); loadSessions(); }
      return;
    }
    term.write(new Uint8Array(e.data));
  };
  sock.onclose = () => {
    if (ws !== sock) return;
    setDot(false);
    if (intentional) return;
    retryTimer = setTimeout(async () => {          // tünel/ağ kesintisinde otomatik yeniden bağlan
      try {
        const st = await (await api('/api/term/status')).json();
        if (!st.logged_in) { showLogin(); return; }
        await loadSessions();
        if (sessions.find(s => s.id === cur && s.alive)) attach(cur);
      } catch (e) { sock.onclose(); }
    }, 2000);
  };
}

function showLogin(msg) {
  $('loginBox').classList.add('show');
  $('loginErr').textContent = msg || '';
  setTimeout(() => $('pw').focus(), 50);
}
async function doLogin() {
  const r = await post('/api/term/login', {password: $('pw').value});
  const d = await r.json();
  if (!d.ok) { $('loginErr').textContent = d.error || 'Hatalı şifre'; $('pw').select(); return; }
  $('pw').value = '';
  $('loginBox').classList.remove('show');
  start();
}
$('loginBtn').onclick = doLogin;
$('pw').addEventListener('keydown', e => { if (e.key === 'Enter') doLogin(); });

async function start() {
  setupTerm();
  await loadSessions();
  const alive = sessions.filter(s => s.alive);
  if (alive.length) attach(alive[alive.length - 1].id); else newSession();
}

(async () => {
  try {
    const st = await (await api('/api/term/status')).json();
    if (!st.available) { fatal('Terminal bu cihazda kullanılamıyor: ' + st.reason); return; }
    if (!window.Terminal || !window.FitAddon) { fatal('Terminal kitaplığı (xterm.js) yüklenemedi.'); return; }
    if (!st.logged_in) showLogin(); else start();
  } catch (e) {}
})();
</script>
</body>
</html>
"""

try:
    import fcntl
    import termios
except ImportError:          # Windows
    fcntl = termios = None

_STATIC_FILES = {"xterm.js": "application/javascript; charset=utf-8",
                 "addon-fit.js": "application/javascript; charset=utf-8",
                 "xterm.css": "text/css; charset=utf-8",
                 "leaflet.js": "application/javascript; charset=utf-8",
                 "leaflet.css": "text/css; charset=utf-8"}

def load_static(name: str) -> bytes | None:
    """xterm.js dosyalarını paketten (APK) veya betiğin yanındaki lanradar_static/ klasöründen okur."""
    if name not in _STATIC_FILES:
        return None
    try:
        import pkgutil
        data = pkgutil.get_data("lanradar_static", name)
        if data:
            return data
    except Exception:
        pass
    for base in (Path(__file__).resolve().parent / "lanradar_static", APP_HOME / "static"):
        p = base / name
        if p.is_file():
            return p.read_bytes()
    return None


class WSConn:
    """Minimal RFC 6455 WebSocket (sunucu tarafı). Okuma: rfile, yazma: soket."""
    MAX_PAYLOAD = 1 << 20

    def __init__(self, rfile, sock):
        self.rfile = rfile
        self.sock = sock
        self.lock = threading.Lock()
        self.closed = False

    def send(self, data: bytes, opcode: int = 2) -> bool:
        n = len(data)
        hdr = bytearray([0x80 | opcode])
        if n < 126:
            hdr.append(n)
        elif n < 65536:
            hdr.append(126); hdr += struct.pack(">H", n)
        else:
            hdr.append(127); hdr += struct.pack(">Q", n)
        with self.lock:
            if self.closed:
                return False
            try:
                self.sock.sendall(bytes(hdr) + data)
                return True
            except OSError:
                self.closed = True
                return False

    def send_json(self, obj) -> bool:
        return self.send(json.dumps(obj).encode(), 1)

    def _read(self, n: int) -> bytes:
        b = self.rfile.read(n)
        if b is None or len(b) < n:
            raise ConnectionError("ws eof")
        return b

    def recv(self):
        """Tam bir mesaj döndürür (opcode, payload). Kontrol çerçevelerini kendisi işler."""
        parts, first_op = [], None
        while True:
            b0, b1 = self._read(2)
            fin, op = b0 & 0x80, b0 & 0x0F
            masked, n = b1 & 0x80, b1 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._read(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._read(8))[0]
            if n > self.MAX_PAYLOAD or not masked:
                raise ConnectionError("ws protokol hatası")
            mask = self._read(4)
            raw = self._read(n)
            payload = bytes(c ^ mask[i & 3] for i, c in enumerate(raw)) if n < 64 else \
                (int.from_bytes(raw, "big") ^ int.from_bytes((mask * (n // 4 + 1))[:n], "big")).to_bytes(n, "big")
            if op == 0x8:
                self.close()
                raise ConnectionError("ws kapandı")
            if op == 0x9:
                self.send(payload, 0xA); continue
            if op == 0xA:
                continue
            if op != 0:
                first_op = op
            parts.append(payload)
            if sum(len(p) for p in parts) > self.MAX_PAYLOAD:
                raise ConnectionError("ws mesajı çok büyük")
            if fin:
                return first_op, b"".join(parts)

    def close(self):
        with self.lock:
            if self.closed:
                return
            try:
                self.sock.sendall(b"\x88\x00")
            except OSError:
                pass
            self.closed = True


class TermSession:
    BUF_MAX = 512 * 1024           # yeniden bağlanınca gösterilecek geçmiş

    def __init__(self, sid: str, argv: list[str], env: dict, cwd: str, cols: int, rows: int):
        self.id = sid
        self.title = f"Kabuk {sid}"
        self.created = time.time()
        self.alive = True
        self.exit_code = None
        self.buf = bytearray()
        self.clients: set = set()
        self.lock = threading.Lock()
        master, slave = os.openpty()
        self._winsize(slave, cols, rows)

        def ctty():
            os.setsid()
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)

        try:      # tam iş kontrolü (Ctrl+C, Ctrl+Z) için kontrol terminali
            self.proc = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave,
                                         cwd=cwd, env=env, preexec_fn=ctty, close_fds=True)
        except (subprocess.SubprocessError, OSError):
            self.proc = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave,
                                         cwd=cwd, env=env, start_new_session=True, close_fds=True)
        os.close(slave)
        self.fd = master
        threading.Thread(target=self._reader, daemon=True).start()

    @staticmethod
    def _winsize(fd: int, cols: int, rows: int):
        cols = min(max(int(cols or 80), 10), 500)
        rows = min(max(int(rows or 24), 4), 300)
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    def _reader(self):
        while True:
            try:
                data = os.read(self.fd, 65536)
            except OSError:
                break
            if not data:
                break
            with self.lock:
                self.buf += data
                if len(self.buf) > self.BUF_MAX:
                    del self.buf[:len(self.buf) - self.BUF_MAX]
                for c in list(self.clients):
                    if not c.send(data):
                        self.clients.discard(c)
        try:
            self.exit_code = self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.exit_code = self.proc.wait()
        self.alive = False
        with self.lock:
            for c in list(self.clients):
                c.send_json({"type": "exit", "code": self.exit_code})
        try:
            os.close(self.fd)
        except OSError:
            pass

    def attach(self, ws: WSConn):
        with self.lock:              # geçmişi gönder + abone et (atomik: kayıp/çift çıktı yok)
            if self.buf:
                ws.send(bytes(self.buf))
            self.clients.add(ws)
        if not self.alive:
            ws.send_json({"type": "exit", "code": self.exit_code})

    def detach(self, ws: WSConn):
        with self.lock:
            self.clients.discard(ws)

    def write(self, data: bytes):
        if not self.alive:
            return
        view = memoryview(data)
        while view:
            try:
                n = os.write(self.fd, view)
            except OSError:
                return
            view = view[n:]

    def resize(self, cols: int, rows: int):
        if self.alive:
            try:
                self._winsize(self.fd, cols, rows)
            except (OSError, ValueError):
                pass

    def kill(self):
        if self.alive:
            try:
                os.killpg(self.proc.pid, signal.SIGHUP)
            except OSError:
                try:
                    self.proc.send_signal(signal.SIGHUP)
                except OSError:
                    pass
            def finish():
                time.sleep(2)
                if self.proc.poll() is None:
                    try:
                        os.killpg(self.proc.pid, signal.SIGKILL)
                    except OSError:
                        self.proc.kill()
            threading.Thread(target=finish, daemon=True).start()

    def info(self) -> dict:
        return {"id": self.id, "title": self.title, "alive": self.alive, "created": self.created}


class TermManager:
    MAX_SESSIONS = 8

    def __init__(self, enabled: bool = True):
        self.sessions: dict[str, TermSession] = {}
        self.lock = threading.Lock()
        self._n = 0
        self.reason = ""
        if not enabled:
            self.reason = "--no-terminal ile kapatıldı"
        elif fcntl is None or not hasattr(os, "openpty"):
            self.reason = "bu işletim sistemi pty desteklemiyor (Linux/Android/Termux gerekir)"
        elif not self.shell():
            self.reason = "kabuk programı bulunamadı"
        self.available = not self.reason

    @staticmethod
    def shell() -> str | None:
        prefix = os.environ.get("PREFIX", "")
        cands = [os.environ.get("LANRADAR_SHELL"), os.environ.get("SHELL"),
                 prefix + "/bin/bash" if prefix else None, prefix + "/bin/sh" if prefix else None,
                 "/system/bin/sh", "/bin/bash", "/bin/sh"]
        for c in cands:
            if c and os.path.isfile(c) and os.access(c, os.X_OK):
                return c
        return None

    @staticmethod
    def env() -> dict:
        e = {k: v for k, v in os.environ.items()
             if not k.startswith("LANRADAR_TERM_") and k not in ("LANRADAR_TOKEN",)}
        e["TERM"] = "xterm-256color"
        e["COLORTERM"] = "truecolor"
        e.setdefault("LANG", "C.UTF-8")
        if IN_ANDROID_APP:
            home = APP_HOME / "home"
            home.mkdir(parents=True, exist_ok=True)
            rc = home / ".mkshrc"
            if not rc.exists():
                rc.write_text(
                    "PS1='\\e[1;32mlanradar\\e[0m:\\e[1;34m$PWD\\e[0m \\$ '\n"
                    "alias ll='ls -la'\nalias la='ls -A'\nalias cls='clear'\n", encoding="utf-8")
            e["HOME"] = str(home)
            e["ENV"] = str(rc)
            e["TMPDIR"] = str(APP_HOME / "tmp")
            (APP_HOME / "tmp").mkdir(exist_ok=True)
            e["PATH"] = str(APP_HOME / "bin") + ":" + (e.get("PATH") or "/system/bin:/system/xbin")
        return e

    def create(self, cols: int = 80, rows: int = 24) -> TermSession:
        if not self.available:
            raise RuntimeError("Terminal kullanılamıyor: " + self.reason)
        with self.lock:
            for sid in [s for s, t in self.sessions.items() if not t.alive]:
                if len(self.sessions) >= self.MAX_SESSIONS:
                    del self.sessions[sid]
            if len(self.sessions) >= self.MAX_SESSIONS:
                raise RuntimeError(f"En fazla {self.MAX_SESSIONS} oturum açılabilir; birini kapatın.")
            self._n += 1
            sid = str(self._n)
            env = self.env()
            shell = self.shell()
            t = TermSession(sid, [shell, "-i"] if shell.endswith("sh") else [shell],
                            env, env.get("HOME") or str(Path.home()), cols, rows)
            self.sessions[sid] = t
            return t

    def get(self, sid: str) -> TermSession | None:
        return self.sessions.get(sid)

    def list(self) -> list[dict]:
        with self.lock:
            return [t.info() for t in self.sessions.values()]

    def kill(self, sid: str) -> bool:
        with self.lock:
            t = self.sessions.pop(sid, None)
        if t:
            t.kill()
        return bool(t)

    def kill_all(self):
        with self.lock:
            items = list(self.sessions.values())
            self.sessions.clear()
        for t in items:
            t.kill()


_PW_ALPHABET = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789"

def random_password(n: int = 12) -> str:
    return "".join(secrets.choice(_PW_ALPHABET) for _ in range(n))

class TermAuth:
    """Terminal için pano token'ından AYRI ikinci şifre. PBKDF2 ile saklanır, deneme sınırlıdır."""
    ITER = 200_000
    SESSION_TTL = 30 * 86400
    MAX_FAILS = 8
    WINDOW = 15 * 60

    def __init__(self, store: Store, env_password: str | None = None):
        self.store = store
        self.sessions: dict[str, float] = {}
        self.fails: list[float] = []
        self.lock = threading.Lock()
        self.managed = bool(env_password)      # Android uygulaması şifreyi kendisi yönetir
        self.generated: str | None = None
        if env_password:
            if not self.verify(env_password):
                self.set_password(env_password)
        elif not store.get_setting("term_pw"):
            self.generated = random_password()
            self.set_password(self.generated)

    def set_password(self, pw: str):
        salt = os.urandom(16)
        h = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, self.ITER)
        self.store.set_setting("term_pw", f"pbkdf2${self.ITER}${salt.hex()}${h.hex()}")
        with self.lock:
            self.sessions.clear()               # şifre değişince tüm terminal oturumları düşer

    def verify(self, pw: str) -> bool:
        try:
            _, it, salt, h = self.store.get_setting("term_pw").split("$")
            cand = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), int(it))
            return secrets.compare_digest(cand, bytes.fromhex(h))
        except (ValueError, TypeError):
            return False

    def login(self, pw: str) -> tuple[str | None, str]:
        now = time.time()
        with self.lock:
            self.fails = [t for t in self.fails if now - t < self.WINDOW]
            if len(self.fails) >= self.MAX_FAILS:
                wait = int(self.WINDOW - (now - self.fails[0]))
                return None, f"Çok fazla hatalı deneme. {wait // 60 + 1} dk sonra tekrar deneyin."
        if pw and self.verify(pw):
            tok = secrets.token_urlsafe(32)
            with self.lock:
                self.sessions[tok] = now + self.SESSION_TTL
            return tok, ""
        time.sleep(1.0)                          # kaba kuvveti yavaşlat
        with self.lock:
            self.fails.append(time.time())
            left = self.MAX_FAILS - len(self.fails)
        return None, "Hatalı şifre." + (f" ({left} deneme hakkı kaldı)" if left <= 3 else "")

    def check(self, tok: str) -> bool:
        if not tok:
            return False
        with self.lock:
            exp = self.sessions.get(tok)
            if exp and exp > time.time():
                return True
            self.sessions.pop(tok, None)
        return False

    def logout(self, tok: str):
        with self.lock:
            self.sessions.pop(tok, None)


# ═══════════════════════════════════════════════════════════════════════
#  WEB SERVER & WATCHDOG DAEMON
# ═══════════════════════════════════════════════════════════════════════
class EventBus:
    def __init__(self):
        self.subs: list[queue.Queue] = []
        self.lock = threading.Lock()
    MAX_SUBS = 16

    def subscribe(self) -> queue.Queue | None:
        q: queue.Queue = queue.Queue(maxsize=500)
        with self.lock:
            if len(self.subs) >= self.MAX_SUBS:   # SSE bağlantı seli (DoS) koruması
                return None
            self.subs.append(q)
        return q
    def unsubscribe(self, q: queue.Queue):
        with self.lock:
            try:
                self.subs.remove(q)
            except ValueError:
                pass
    def publish(self, event: str, data: dict):
        with self.lock:
            subs = list(self.subs)
        for q in subs:
            try:
                q.put_nowait((event, data))
            except queue.Full:
                pass

class RadarEngine:
    """Tüm tarama, nöbetçi modu ve bildirim mantığını yöneten merkezi motor."""
    def __init__(self, store: Store, bus: EventBus):
        self.store = store
        self.bus = bus
        self.is_scanning = False
        self.last_scan: dict = {}
        self._last_attempt = 0.0
        self._scan_lock = threading.Lock()
        self.watchdog_enabled = store.get_setting("wd_enabled", "0") == "1"
        self.watchdog_interval = int(store.get_setting("wd_interval", "300") or 300)
        self._stop_wd = threading.Event()
        self.geocoder = Geocoder(store, on_done=lambda nid: bus.publish("networks", {"id": nid}))
        self.current_network_id: int | None = None
        try:
            self.current_network_id = int(store.get_setting("current_net", "") or 0) or None
        except ValueError:
            pass
        self.scan_listeners: list = []          # Telegram botu tarama sonucunu buradan alır
        self.started = time.time()
        threading.Thread(target=self._watchdog_loop, daemon=True).start()

    # ── Ağ / konum ─────────────────────────────────────────────────────
    def network_ctx(self, devices: list[dict], spec: str) -> dict:
        """Taranan ağın kimlik bilgileri: alt ağ, ağ geçidi IP/MAC, Wi-Fi adı."""
        local = default_range()
        gw = gateway_ip()
        subnet = local
        try:
            first = parse_targets(spec, max_hosts=4096)[0] if spec else ""
            if first and ipaddress.IPv4Address(first) not in ipaddress.ip_network(local, strict=False):
                subnet, gw = str(ipaddress.ip_network(first + "/24", strict=False)), ""
        except (ValueError, IndexError):
            pass
        gw_mac = next((d.get("mac") or "" for d in devices if gw and d["ip"] == gw), "")
        ssid, bssid = wifi_info() if subnet == local else ("", "")
        return {"subnet": subnet, "gw_ip": gw, "gw_mac": gw_mac, "ssid": ssid, "bssid": bssid}

    def apply_location(self, nid: int | None, loc: dict | None, force: bool = False,
                       src: str | None = None) -> bool:
        if not nid or not loc:
            return False
        ok = self.store.set_network_location(nid, loc["lat"], loc["lng"], loc.get("acc"),
                                             src or loc.get("src") or "device", force=force)
        if ok:
            self.geocoder.enqueue(nid)
            self.bus.publish("networks", {"id": nid})
        return ok

    def record_wifi(self, aps: list[dict], src: str) -> dict:
        """Çevredeki Wi-Fi ağlarını o anki konumla kaydeder ve haritaya bildirir."""
        res = self.store.record_aps(aps, fresh_location(), src)
        res["located"] = fresh_location() is not None
        self.bus.publish("aps", {"count": res["count"], "new": res["new"]})
        if res["new"]:
            self.notice(f"📶 Wi-Fi taraması: {res['count']} ağ görüldü, {res['new']} tanesi yeni.")
        return res

    def on_new_location(self):
        """Taramadan sonra gelen konum (ör. Termux GPS geç yanıt verdi) mevcut ağa yazılır."""
        self.apply_location(self.current_network_id, fresh_location())

    def set_current_network(self, nid: int | None):
        self.current_network_id = nid
        self.store.set_setting("current_net", str(nid or ""))

    def notice(self, msg: str):
        print(msg, file=sys.stderr)
        self.bus.publish("notice", {"msg": msg})

    def set_watchdog(self, enabled: bool, interval: int):
        self.watchdog_enabled = enabled
        self.watchdog_interval = min(max(30, interval), 86400)
        self.store.set_setting("wd_enabled", "1" if enabled else "0")
        self.store.set_setting("wd_interval", str(self.watchdog_interval))

    def _watchdog_loop(self):
        while not self._stop_wd.is_set():
            time.sleep(5)
            if not self.watchdog_enabled or self.is_scanning:
                continue
            if time.time() - self._last_attempt >= self.watchdog_interval:
                try:
                    self.trigger_scan(notify_telegram_on_diff=True)
                except Exception as e:
                    self._last_attempt = time.time()   # hata durumunda 5 sn'de bir tekrar etme
                    self.notice(f"⚠️ Nöbetçi taraması başlatılamadı: {e}")

    def trigger_scan(self, spec: str | None = None, port_mode: str = "fast",
                     notify_telegram_on_diff: bool = False, loc: dict | None = None,
                     source: str = "web") -> bool:
        # Kontrol + işaretleme tek kilit altında: aynı anda iki tarama başlayamaz.
        with self._scan_lock:
            if self.is_scanning:
                return False
            if spec is None and NET_LAN_OK is False:
                raise ValueError("Wi-Fi/Ethernet bağlı değil; mobil veride otomatik tarama yapılmaz.")
            target_spec = spec or default_range()
            targets = ensure_lan_targets(parse_targets(target_spec))
            ports = parse_ports(port_mode)
            self.is_scanning = True
            self._last_attempt = time.time()

        if loc and not set_device_context(lat=loc.get("lat"), lng=loc.get("lng"),
                                          acc=loc.get("acc"), src=loc.get("src") or "browser"):
            loc = None
        termux_probe(on_location=self.on_new_location, on_aps=self.record_wifi)

        def run():
            self.bus.publish("scan_start", {"targets": len(targets), "source": source})
            result = {"source": source}
            try:
                def on_dev(d):
                    self.bus.publish("device", d)
                devices, stats = scan_network(targets, ports, on_device=on_dev)
                stats["ts"] = time.time()
                nid = self.store.match_network(self.network_ctx(devices, target_spec))
                if nid and target_spec == default_range():
                    self.set_current_network(nid)
                here = fresh_location()
                diff = self.store.upsert_scan(devices, scanned=stats["scanned"],
                                              duration=stats["duration"], scope=set(targets),
                                              network_id=nid, loc=here, targets=target_spec)
                self.apply_location(nid, here)
                net = self.store.network(nid) if nid else None
                stats["network"] = {"id": nid, "label": net["label"] if net else ""}
                self.last_scan = stats
                self.bus.publish("scan_done", {"stats": stats, "diff": diff})
                result.update(ok=True, stats=stats, diff=diff, network=net)

                if notify_telegram_on_diff and (diff["new"] or diff["gone"]):
                    self._notify_diff(diff, len(devices), net)
            except Exception as e:
                self.bus.publish("scan_error", {"error": str(e)})
                result.update(ok=False, error=str(e))
            finally:
                self._last_attempt = time.time()
                self.is_scanning = False
            for cb in list(self.scan_listeners):
                try:
                    cb(result)
                except Exception as ex:
                    print(f"⚠️ Tarama dinleyicisi hatası: {ex}", file=sys.stderr)

        threading.Thread(target=run, daemon=True).start()
        return True

    def _notify_diff(self, diff: dict, total_online: int, net: dict | None = None):
        token = self.store.get_setting("tg_token")
        chat_id = self.store.get_setting("tg_chat_id")
        if not token or not chat_id:
            return
        e = tg_esc
        lines = ["🚨 <b>LAN Radar Nöbetçi Uyarısı</b>"]
        if net:
            lines.append(f"📶 Ağ: <b>{e(net['label'])}</b>" + (f" · 📍 {e(net['address'])}" if net.get("address") else ""))
        lines.append("")
        for d in diff["new"]:
            lines.append(f"🟢 <b>YENİ CİHAZ:</b> <code>{e(d['ip'])}</code> "
                         f"({e(d.get('mac') or 'MAC yok')}) — {e(d.get('vendor') or 'Bilinmiyor')}")
        for d in diff["gone"]:
            name = d.get("alias") or d["ip"]
            lines.append(f"🔴 <b>AYRILDI:</b> <b>{e(name)}</b> (<code>{e(d['ip'])}</code>)")
        lines.append(f"\n📊 Şu an toplam <b>{total_online}</b> cihaz çevrimiçi.")
        text = "\n".join(lines)
        if len(text) > 4000:                       # Telegram sınırı 4096
            text = text[:3990] + "\n…"
        kb = {"inline_keyboard": [[{"text": "📋 Cihazlar", "callback_data": "dl:0:1"},
                                   {"text": "🏠 Menü", "callback_data": "m"}]]}
        try:
            tg_send_message(token, chat_id, text, reply_markup=kb)
        except Exception as ex:
            self.notice(f"❌ Telegram nöbetçi uyarısı gönderilemedi: {ex}")


class TunnelSupervisor:
    """Cloudflare tünelini açılışta başlatır, düşerse otomatik yeniden kurar
    ve her yeni adresi Telegram'a gönderir."""

    def __init__(self, port: int, store: Store, engine: RadarEngine, bus: EventBus, token: str):
        self.port = port
        self.store = store
        self.engine = engine
        self.bus = bus
        self.token = token
        self.tunnel: QuickTunnel | None = None
        self.url: str | None = None
        self.wanted = True
        self.last_error = ""
        self._lock = threading.Lock()
        self._wake = threading.Event()

    @property
    def running(self) -> bool:
        t = self.tunnel
        return bool(t and t.running)

    def full_url(self) -> str | None:
        return f"{self.url}/?token={self.token}" if self.url else None

    def start(self):
        threading.Thread(target=self._loop, daemon=True).start()

    def _publish(self):
        self.bus.publish("tunnel", {"running": self.running, "url": self.url})

    def _loop(self):
        backoff = 5
        while True:
            if self.wanted and not self.running:
                with self._lock:
                    if self.tunnel is not None:          # daha önce açıktı, düştü
                        self.tunnel.stop()
                        self.tunnel, self.url = None, None
                        self.engine.notice("⚠️ Cloudflare tüneli düştü, yeniden başlatılıyor…")
                        self._publish()
                try:
                    t = QuickTunnel(self.port)
                    url = t.start()
                    with self._lock:
                        if not self.wanted:              # bu arada kullanıcı durdurdu
                            t.stop()
                            continue
                        self.tunnel, self.url, self.last_error = t, url, ""
                    backoff = 5
                    self._on_up()
                except Exception as e:
                    self.last_error = str(e)
                    self.engine.notice(f"⚠️ Tünel başlatılamadı ({e}); {backoff} sn sonra tekrar denenecek.")
                    self._wake.wait(backoff)
                    self._wake.clear()
                    backoff = min(backoff * 2, 300)
                    continue
            self._wake.wait(10)
            self._wake.clear()

    def _on_up(self):
        full = self.full_url()
        print(f"☁️  Cloudflare Tüneli: {full}")
        self._publish()
        self.engine.notice(f"🌐 Cloudflare tüneli açık: {self.url}")
        tk = self.store.get_setting("tg_token")
        cid = self.store.get_setting("tg_chat_id")
        if tk and cid:
            try:
                tg_send_tunnel_link(tk, cid, full)
                print("📨 Tünel linki Telegram'a gönderildi.")
            except Exception as e:
                self.engine.notice(f"❌ Tünel linki Telegram'a gönderilemedi: {e}")
        else:
            self.engine.notice("ℹ️ Telegram ayarlı değil; tünel linki gönderilmedi.")

    def resume(self, timeout: float = 45.0) -> str:
        self.wanted = True
        self._wake.set()
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.running and self.url:
                return self.url
            time.sleep(0.5)
        raise TimeoutError(self.last_error or "Tünel zaman aşımına uğradı.")

    def pause(self):
        with self._lock:
            self.wanted = False
            if self.tunnel:
                self.tunnel.stop()
            self.tunnel, self.url = None, None
        self._publish()


# ═══════════════════════════════════════════════════════════════════════
#  GITHUB OTOMATİK GÜNCELLEME
# ═══════════════════════════════════════════════════════════════════════
GITHUB_REPO = os.environ.get("LANRADAR_REPO", "yuzay26-del/lanradar")
APP_DIR = Path(__file__).resolve().parent

def http_get(url: str, timeout: float = 30, headers: dict | None = None) -> bytes:
    """HTTPS GET. Python'un sertifika doğrulaması başarısız olursa (Windows kök sertifikaları gerektikçe
    indirir, Python bunu yapamaz) sistemin curl'üne geçer; curl de sertifikayı doğrular."""
    h = {"User-Agent": f"LANRadar/{__version__}", **(headers or {})}
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=timeout) as r:
            return r.read()
    except urllib.error.URLError as e:
        if not isinstance(e.reason, ssl.SSLError) or not shutil.which("curl"):
            raise
        cmd = ["curl", "-fsSL", "--max-time", str(int(timeout))]
        for k, v in h.items():
            cmd += ["-H", f"{k}: {v}"]
        p = subprocess.run(cmd + [url], capture_output=True, timeout=timeout + 10)
        if p.returncode != 0:
            code = re.search(rb"error: (\d{3})", p.stderr)
            if code:
                raise urllib.error.HTTPError(url, int(code.group(1)), p.stderr.decode("utf-8", "replace"), None, None)
            raise OSError(f"curl: {p.stderr.decode('utf-8', 'replace').strip()[:200]}")
        return p.stdout

def vtuple(v: str) -> tuple:
    nums = re.findall(r"\d+", str(v or "").split("-")[0].split("+")[0])
    return tuple(int(n) for n in nums[:3]) + (0,) * (3 - len(nums[:3]))


class Updater:
    """GitHub Releases'tan yeni sürümü denetler.
    - Termux / bilgisayar: kodu indirir (git deposuysa 'git pull', değilse sürüm arşivi), önce
      sistem testinden geçirir, başarısızsa geri alır, sonra kendini yeniden başlatır.
    - Android uygulaması: yalnızca bildirir; APK'yı uygulama indirip Android kurulumunu açar."""
    CHECK_EVERY = 6 * 3600
    API = "https://api.github.com/repos/{repo}/releases/latest"

    def __init__(self, store: Store, engine: RadarEngine):
        self.store, self.engine = store, engine
        self.latest: dict | None = None
        self.last_check = 0.0
        self.error = ""
        self.busy = False
        self.notify = None                  # Telegram'a mesaj (TelegramBot bağlar)
        self.term_mgr: TermManager | None = None
        self._lock = threading.Lock()

    @property
    def mode(self) -> str:
        if IN_ANDROID_APP:
            return "apk"
        if (APP_DIR / ".git").exists() and shutil.which("git"):
            return "git"
        return "files"

    @property
    def auto(self) -> bool:
        return self.store.get_setting("upd_auto", "1") == "1"

    def start(self):
        threading.Thread(target=self._loop, daemon=True, name="updater").start()

    def _loop(self):
        time.sleep(90)                       # açılışta önce tünel/tarama otursun
        while True:
            try:
                self.check(auto_apply=True)
            except Exception as e:
                self.error = str(e)[:200]
            time.sleep(self.CHECK_EVERY)

    def status(self) -> dict:
        lt = self.latest or {}
        return {"current": __version__, "latest": lt.get("version"), "newer": self.newer(),
                "mode": self.mode, "auto": self.auto, "busy": self.busy, "error": self.error,
                "last_check": self.last_check, "notes": lt.get("notes", ""), "url": lt.get("html_url", ""),
                "published": lt.get("published", ""), "assets": lt.get("assets", {}), "repo": GITHUB_REPO}

    def newer(self) -> bool:
        return bool(self.latest) and vtuple(self.latest["version"]) > vtuple(__version__)

    def check(self, auto_apply: bool = False) -> dict:
        try:
            d = json.loads(http_get(self.API.format(repo=GITHUB_REPO), timeout=20,
                                    headers={"Accept": "application/vnd.github+json"}))
        except urllib.error.HTTPError as e:
            self.last_check = time.time()
            self.error = "GitHub'da henüz yayınlanmış sürüm yok" if e.code == 404 else f"GitHub {e.code}"
            return self.status()
        except (OSError, ValueError) as e:
            self.error = f"GitHub'a ulaşılamadı: {e}"
            return self.status()
        self.last_check, self.error = time.time(), ""
        tag = d.get("tag_name") or ""
        self.latest = {"tag": tag, "version": tag.lstrip("vV"), "notes": (d.get("body") or "")[:2000],
                       "html_url": d.get("html_url", ""), "published": d.get("published_at", ""),
                       "tarball": d.get("tarball_url", ""),
                       "assets": {a["name"]: a["browser_download_url"] for a in d.get("assets", [])
                                  if a.get("name", "").endswith(".apk")}}
        if self.newer():
            self._announce()
            if auto_apply and self.auto and self.mode != "apk":
                ok, why = self.safe_to_restart()
                if ok:
                    threading.Thread(target=self.apply, daemon=True).start()
                else:
                    self.engine.notice(f"🔄 v{self.latest['version']} hazır; güncelleme ertelendi ({why}).")
        return self.status()

    def _announce(self):
        v = self.latest["version"]
        if self.store.get_setting("upd_announced") == v:
            return
        self.store.set_setting("upd_announced", v)
        how = ("Uygulamayı açınca kurulum penceresi çıkar." if self.mode == "apk"
               else ("Otomatik kurulacak." if self.auto else "Panodan ya da buradan güncelleyebilirsiniz."))
        self.engine.notice(f"🔄 Yeni sürüm: v{v} (şu an v{__version__}). {how}")
        self.engine.bus.publish("update", self.status())
        if self.notify:
            self.notify("announce", self.status())

    def safe_to_restart(self) -> tuple[bool, str]:
        if self.engine.is_scanning:
            return False, "tarama sürüyor"
        if self.term_mgr and self.term_mgr.list():
            return False, "açık terminal oturumu var"
        return True, ""

    def _git(self, *args, timeout=120) -> subprocess.CompletedProcess:
        return subprocess.run(["git", "-C", str(APP_DIR), *args], capture_output=True, text=True, timeout=timeout)

    def _selftest(self) -> tuple[bool, str]:
        try:
            p = subprocess.run([sys.executable, str(APP_DIR / "lanradar.py"), "--selftest"],
                               capture_output=True, text=True, timeout=120,
                               env={**os.environ, "PYTHONIOENCODING": "utf-8"})
        except (OSError, subprocess.SubprocessError) as e:
            return False, str(e)
        return p.returncode == 0, (p.stdout + p.stderr)[-400:]

    def apply(self, force: bool = False) -> tuple[bool, str]:
        """Yeni sürümü kurar ve yeniden başlatır. Başarısızlıkta eski sürüm korunur."""
        with self._lock:
            if self.busy:
                return False, "güncelleme zaten sürüyor"
            if self.mode == "apk":
                return False, "Android uygulaması APK ile güncellenir"
            if not self.newer() and not force:
                return False, "zaten güncel"
            ok, why = self.safe_to_restart()
            if not ok and not force:
                return False, why
            self.busy = True
        target = self.latest["version"] if self.latest else "?"
        try:
            ok, msg = self._apply_git() if self.mode == "git" else self._apply_files()
        except Exception as e:
            ok, msg = False, str(e)
        if not ok:
            self.busy = False
            self.error = msg[:300]
            self.engine.notice(f"❌ Güncelleme başarısız, eski sürüm korunuyor: {msg[:200]}")
            if self.notify:
                self.notify("failed", {"error": msg[:300], "latest": target})
            return False, msg
        self.engine.notice(f"✅ v{target} kuruldu; LAN Radar yeniden başlatılıyor…")
        if self.notify:
            self.notify("done", {"from": __version__, "to": target})
        threading.Thread(target=restart_self, daemon=True).start()
        return True, f"v{target} kuruldu, yeniden başlatılıyor"

    def _apply_git(self) -> tuple[bool, str]:
        old = self._git("rev-parse", "HEAD").stdout.strip()
        p = self._git("pull", "--ff-only", "origin", "main", timeout=180)
        if p.returncode != 0:
            return False, "git pull: " + (p.stderr or p.stdout).strip()[-300:]
        ok, out = self._selftest()
        if not ok:
            self._git("reset", "--hard", old)
            return False, "yeni sürüm sistem testinden geçemedi, geri alındı: " + out
        return True, "git"

    def _apply_files(self) -> tuple[bool, str]:
        import tarfile
        import tempfile
        url = (self.latest or {}).get("tarball")
        if not url:
            return False, "sürüm arşivi yok"
        data = http_get(url, timeout=120)
        want = ("lanradar.py", "lanradar_static/", "scripts/")
        backup = APP_DIR / ".guncelleme-yedek"
        with tempfile.TemporaryDirectory() as td:
            tf = tarfile.open(fileobj=io.BytesIO(data))
            files = {}
            for m in tf.getmembers():
                rel = m.name.split("/", 1)[1] if "/" in m.name else ""
                if m.isfile() and rel.startswith(want) and ".." not in rel.split("/"):
                    files[rel] = tf.extractfile(m).read()
            if "lanradar.py" not in files:
                return False, "arşivde lanradar.py yok"
            compile(files["lanradar.py"], "lanradar.py", "exec")      # sözdizimi denetimi
            shutil.rmtree(backup, ignore_errors=True)
            for rel, blob in files.items():
                dst = APP_DIR / rel
                if dst.exists():
                    (backup / rel).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(dst, backup / rel)
                dst.parent.mkdir(parents=True, exist_ok=True)
                tmp = dst.with_name(dst.name + ".yeni")
                tmp.write_bytes(blob)
                os.replace(tmp, dst)
                if rel.endswith(".sh"):
                    os.chmod(dst, 0o755)
        ok, out = self._selftest()
        if not ok:
            for p in backup.rglob("*"):
                if p.is_file():
                    os.replace(p, APP_DIR / p.relative_to(backup))
            return False, "yeni sürüm sistem testinden geçemedi, geri alındı: " + out
        return True, "dosyalar"


def restart_self():
    """Tüneli, terminalleri ve sunucuyu kapatıp aynı komutla yeniden başlar (Termux/bilgisayar)."""
    time.sleep(1.5)                         # bildirimlerin gitmesine fırsat
    sup = _RUNTIME.get("supervisor")
    if sup:
        sup.pause()
    mgr = _RUNTIME.get("term_mgr")
    if mgr:
        mgr.kill_all()
    srv = _RUNTIME.get("server")
    if srv:
        try:
            srv.server_close()
        except OSError:
            pass
    argv = [sys.executable, str(APP_DIR / "lanradar.py"), *sys.argv[1:]]
    sys.stdout.flush()
    sys.stderr.flush()
    if os.name == "nt":
        # Windows'ta execv yoldaki boşlukları ("Program Files") tırnaklamaz: yeni süreci başlatıp çık
        subprocess.Popen(argv, close_fds=True)
        os._exit(0)
    os.execv(sys.executable, argv)              # Termux/Linux: aynı PID, Termux:Boot/servis bozulmaz


# ═══════════════════════════════════════════════════════════════════════
#  TELEGRAM KONTROL BOTU (web arayüzünün aynası)
# ═══════════════════════════════════════════════════════════════════════
DEV_ICONS = {"router": "🌐", "printer": "🖨️", "tv": "📺", "android": "🤖", "windows": "🖥️",
             "apple": "🍎", "iot": "💡", "sbc": "🍓", "camera": "📷", "nas": "🗄️",
             "server": "🐧", "vm": "📦", "phone": "📱", "unknown": "❓"}
LOC_SRC_TR = {"android": "telefon GPS/ağ", "browser": "tarayıcı", "termux": "Termux:API",
              "telegram": "Telegram", "manual": "elle (harita)", "device": "cihaz"}
SERVICE_TR = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 139: "netbios",
              443: "https", 445: "smb", 554: "rtsp", 631: "ipp", 1883: "mqtt", 3306: "mysql",
              3389: "rdp", 5000: "upnp", 5555: "adb", 5900: "vnc", 8008: "chromecast",
              8080: "http-proxy", 8443: "https-alt", 9100: "printer", 32400: "plex"}

def ago(ts) -> str:
    if not ts:
        return "—"
    s = max(0, int(time.time() - float(ts)))
    if s < 60:
        return f"{s} sn önce"
    if s < 3600:
        return f"{s // 60} dk önce"
    if s < 86400:
        return f"{s // 3600} sa önce"
    return time.strftime("%d.%m.%Y %H:%M", time.localtime(float(ts)))

def btn(text: str, data: str) -> dict:
    return {"text": text, "callback_data": data[:64]}

def ubtn(text: str, url: str) -> dict:
    return {"text": text, "url": url}


class TelegramBot:
    """Telegram'dan tam kontrol. Yalnızca panelde kayıtlı chat ID'ye yanıt verir;
    kabuk komutu çalıştırmaz (terminal yalnızca şifreli web terminalinden)."""
    PAGE = 8
    COMMANDS = [("menu", "🏠 Ana menü"), ("tara", "📡 Ağı tara (ör. /tara 192.168.1.0/24)"),
                ("cihazlar", "📋 Cihazlar"), ("aglar", "🗺️ Ağlar ve konumlar"),
                ("wifi", "📶 Çevredeki Wi-Fi ağları"),
                ("harita", "📍 Tüm konumlar"), ("nobetci", "🛡️ Nöbetçi modu"),
                ("tunel", "🌐 Uzak erişim / tünel"), ("durum", "📊 Sistem durumu"),
                ("ayarlar", "⚙️ Ayarlar ve dışa aktarma"), ("guncelle", "⬆️ LAN Radar güncellemesi"),
                ("iptal", "✖️ Bekleyen işlemi iptal et"),
                ("yardim", "❔ Yardım")]

    def __init__(self, store: Store, engine: RadarEngine, panel_token: str):
        self.store, self.engine, self.panel_token = store, engine, panel_token
        self.supervisor: TunnelSupervisor | None = None
        self.updater: Updater | None = None
        self.term_available = False
        self.token = ""
        self.offset = 0
        self.status = "ayarlı değil"
        self.bot_name = ""
        self.pending: dict = {}            # chat → {"kind", "arg"} (cevap bekleyen sorular)
        self.pending_loc: dict = {}        # chat → gönderilen ama ağa atanmamış konum
        self.scan_msgs: list = []          # sonucu yazılacak "taranıyor" mesajları
        self._warned: set = set()
        self._lock = threading.Lock()
        engine.scan_listeners.append(self._on_scan)

    def start(self):
        threading.Thread(target=self._loop, daemon=True, name="telegram-bot").start()

    # ── Telegram API ───────────────────────────────────────────────────
    def call(self, method: str, **payload) -> dict:
        return _tg_call(self.token, method, payload)

    def send(self, chat, text: str, kb: list | None = None, **extra) -> dict | None:
        p = {"chat_id": chat, "text": text[:4090], "parse_mode": "HTML",
             "disable_web_page_preview": True, **extra}
        if kb is not None:
            p["reply_markup"] = {"inline_keyboard": kb}
        try:
            return self.call("sendMessage", **p).get("result")
        except Exception as e:
            print(f"⚠️ Telegram gönderilemedi: {e}", file=sys.stderr)
            return None

    def edit(self, chat, msg_id, text: str, kb: list | None = None):
        p = {"chat_id": chat, "message_id": msg_id, "text": text[:4090], "parse_mode": "HTML",
             "disable_web_page_preview": True, "reply_markup": {"inline_keyboard": kb or []}}
        try:
            self.call("editMessageText", **p)
        except RuntimeError as e:
            if "not modified" in str(e):
                return
            self.send(chat, text, kb)          # eski/silinmiş mesaj: yenisini gönder

    def answer(self, cq_id: str, text: str = "", alert: bool = False):
        try:
            self.call("answerCallbackQuery", callback_query_id=cq_id, text=text[:190], show_alert=alert)
        except Exception:
            pass

    # ── Döngü ──────────────────────────────────────────────────────────
    def _setup(self):
        try:
            self.call("deleteWebhook", drop_pending_updates=False)
        except Exception:
            pass
        try:
            self.bot_name = (self.call("getMe").get("result") or {}).get("username", "")
            self.call("setMyCommands", commands=[{"command": c, "description": d} for c, d in self.COMMANDS])
        except Exception as e:
            print(f"⚠️ Telegram komutları ayarlanamadı: {e}", file=sys.stderr)

    def _loop(self):
        backoff = 5
        while True:
            tok = self.store.get_setting("tg_token")
            if not tok:
                self.token, self.status = "", "ayarlı değil"
                time.sleep(5)
                continue
            if tok != self.token:
                self.token, self.offset = tok, 0
                self._setup()
            try:
                r = _tg_call(tok, "getUpdates", {"offset": self.offset, "timeout": 25,
                                                 "allowed_updates": ["message", "callback_query"]}, timeout=40)
                self.status = "dinliyor" + (f" (@{self.bot_name})" if self.bot_name else "")
                backoff = 5
            except Exception as e:
                msg = str(e)
                if "409" in msg:
                    self.status = "başka bir LAN Radar aynı botu dinliyor (Termux ve APK birlikte açık olabilir)"
                elif "401" in msg or "404" in msg:
                    self.status = "bot token yanlış"
                else:
                    self.status = f"bağlantı hatası: {msg[:120]}"
                time.sleep(backoff)
                backoff = min(backoff * 2, 120)
                continue
            for u in r.get("result", []):
                self.offset = u["update_id"] + 1
                try:
                    self._handle(u)
                except Exception as e:
                    print(f"⚠️ Telegram komutu işlenemedi: {e}", file=sys.stderr)

    def _allowed(self, chat_id) -> bool:
        cid = self.store.get_setting("tg_chat_id")
        return bool(cid) and str(chat_id) == cid

    def _handle(self, u: dict):
        cq = u.get("callback_query")
        msg = u.get("message") or (cq or {}).get("message") or {}
        chat = (msg.get("chat") or {}).get("id")
        if chat is None:
            return
        if not self._allowed(chat):
            if cq:
                self.answer(cq["id"], "⛔ Yetkisiz", alert=True)
                return
            if not self.store.get_setting("tg_chat_id"):
                self.send(chat, f"👋 LAN Radar botu.\nChat ID'niz: <code>{chat}</code>\n"
                                "Panoda ⚙️ Ayarlar → Telegram bölümüne yazıp kaydedin; sonra /menu yazın.")
            elif chat not in self._warned:
                self._warned.add(chat)
                self.engine.notice(f"⛔ Yetkisiz Telegram sohbetinden komut geldi (chat {chat}); yanıt verilmedi.")
            return
        if cq:
            self._callback(chat, msg.get("message_id"), cq)
            return
        if time.time() - msg.get("date", time.time()) > 180:
            return                             # cihaz kapalıyken birikmiş eski komutları çalıştırma
        if "location" in msg:
            self._location(chat, msg["location"])
            return
        text = (msg.get("text") or "").strip()
        if not text:
            return
        if text.startswith("/"):
            cmd, _, arg = text[1:].partition(" ")
            self._command(chat, cmd.split("@")[0].lower(), arg.strip())
            return
        p = self.pending.pop(chat, None)
        if p:
            self._reply(chat, p, text)
        else:
            self.send(chat, "Menü için /menu yazın.", [[btn("🏠 Menü", "m")]])

    # ── Komutlar ───────────────────────────────────────────────────────
    def _command(self, chat, cmd: str, arg: str):
        self.pending.pop(chat, None)
        views = {"start": self.v_main, "menu": self.v_main, "cihazlar": lambda: self.v_devices(0, True),
                 "aglar": lambda: self.v_networks(0), "wifi": self.v_wifi,
                 "nobetci": self.v_watchdog, "tunel": self.v_tunnel,
                 "durum": self.v_status, "ayarlar": self.v_settings, "yardim": self.v_help,
                 "guncelle": self.v_update}
        if cmd in views:
            text, kb = views[cmd]()
            self.send(chat, text, kb)
        elif cmd == "tara":
            if arg:
                self._start_scan(chat, None, "fast", arg)
            else:
                text, kb = self.v_scan()
                self.send(chat, text, kb)
        elif cmd == "harita":
            self._send_map(chat)
        elif cmd == "iptal":
            self.send(chat, "✖️ İptal edildi.", [[btn("🏠 Menü", "m")]])
        else:
            self.send(chat, "Bilinmeyen komut. /yardim", [[btn("🏠 Menü", "m")]])

    def _callback(self, chat, mid, cq: dict):
        data = cq.get("data") or ""
        head, _, rest = data.partition(":")
        toast = ""
        view = None
        if head == "m":
            view = self.v_main()
        elif head == "sc":
            if rest in ("f", "c", "u"):
                self.answer(cq["id"], "📡 Tarama başlatılıyor…")
                self._start_scan(chat, mid, {"f": "fast", "c": "common", "u": "full"}[rest], None)
                return
            if rest == "t":
                self._ask(chat, "target", None, "Taranacak hedefi yazın (ör. <code>192.168.1.0/24</code> "
                                                "veya <code>192.168.1.10-50</code>):", "192.168.1.0/24")
                self.answer(cq["id"])
                return
            view = self.v_scan()
        elif head == "dl":
            page, _, on = rest.partition(":")
            view = self.v_devices(int(page or 0), on != "0")
        elif head in ("dv", "dp", "dw", "da", "dn"):
            dev = self._device(rest)
            if not dev:
                self.answer(cq["id"], "Cihaz bulunamadı", alert=True)
                return
            extra = ""
            if head == "dp":
                ms = measure_latency(dev["ip"])
                toast = f"📡 {ms} ms" if ms is not None else "📡 Yanıt yok"
                extra = f"\n\n📡 <b>Gecikme:</b> {tg_esc(toast[2:])}  <i>({time.strftime('%H:%M:%S')})</i>"
            elif head == "dw":
                try:
                    send_wol(norm_mac(dev["mac"]))
                    toast = "⚡ Wake-on-LAN gönderildi"
                except (ValueError, OSError) as e:
                    toast = f"WoL hatası: {e}"
            elif head in ("da", "dn"):
                kind = "alias" if head == "da" else "note"
                self._ask(chat, kind, dev["key"],
                          f"{'✏️ Yeni takma adı' if kind == 'alias' else '📝 Cihaz notunu'} yazın "
                          f"(<code>{tg_esc(dev['ip'])}</code>). Silmek için <code>-</code> yazın.",
                          "Salon TV" if kind == "alias" else "Not")
                self.answer(cq["id"])
                return
            text, kb = self.v_device(dev)
            view = (text + extra, kb)
        elif head == "nl":
            view = self.v_networks(int(rest or 0))
        elif head in ("nv", "ns", "nr", "nh", "nx", "nxy", "lc", "nd", "ndy"):
            try:
                nid = int(rest)
            except ValueError:
                return
            net = self.store.network(nid)
            if not net:
                self.answer(cq["id"], "Ağ bulunamadı", alert=True)
                return
            if head == "ns":
                if net["lat"] is None:
                    self.answer(cq["id"], "Bu ağın konumu yok", alert=True)
                    return
                self._venue(chat, net)
                self.answer(cq["id"])
                return
            if head == "nr":
                self._ask(chat, "netname", nid, f"✏️ <b>{tg_esc(net['label'])}</b> için yeni ad yazın "
                                                "(ör. Ev, Ofis, Yazlık). Sıfırlamak için <code>-</code>.", "Ev")
                self.answer(cq["id"])
                return
            if head == "nh":
                self.pending[chat] = {"kind": "loc", "arg": nid}
                self.answer(cq["id"])
                self.send(chat, f"📍 <b>{tg_esc(net['label'])}</b> konumunu ayarlamak için aşağıdaki düğmeye "
                                "basın veya 📎 → Konum ile istediğiniz noktayı gönderin.",
                          reply_markup={"keyboard": [[{"text": "📍 Şu anki konumumu gönder", "request_location": True}]],
                                        "resize_keyboard": True, "one_time_keyboard": True,
                                        "input_field_placeholder": "Konum gönderin"})
                return
            if head == "nx":
                view = (f"🗑️ <b>{tg_esc(net['label'])}</b> ağının konumu silinsin mi?",
                        [[btn("Evet, sil", f"nxy:{nid}"), btn("Vazgeç", f"nv:{nid}")]])
            elif head == "nxy":
                self.store.set_network_location(nid, None, None, None, "", force=True)
                self.engine.bus.publish("networks", {"id": nid})
                toast = "Konum silindi"
                view = self.v_network(self.store.network(nid))
            elif head == "nd":
                view = (f"⚠️ <b>{tg_esc(net['label'])}</b> kaydı (konum, ad, tarama geçmişi bağlantısı) "
                        "tamamen silinsin mi? Cihazlar silinmez.",
                        [[btn("Evet, kaydı sil", f"ndy:{nid}"), btn("Vazgeç", f"nv:{nid}")]])
            elif head == "ndy":
                self.store.delete_network(nid)
                if self.engine.current_network_id == nid:
                    self.engine.set_current_network(None)
                self.engine.bus.publish("networks", {"id": nid})
                toast = "Ağ kaydı silindi"
                view = self.v_networks(0)
            elif head == "lc":
                loc = self.pending_loc.pop(chat, None)
                if not loc:
                    self.answer(cq["id"], "Konum bulunamadı; yeniden gönderin.", alert=True)
                    return
                self.engine.apply_location(nid, loc, force=True, src="manual")
                toast = "📍 Konum kaydedildi"
                view = self.v_network(self.store.network(nid))
            else:
                view = self.v_network(net)
        elif head == "w":
            if rest in ("0", "1"):
                self.engine.set_watchdog(rest == "1", self.engine.watchdog_interval)
                toast = "🛡️ Nöbetçi " + ("açıldı" if rest == "1" else "kapatıldı")
            elif rest.isdigit():
                self.engine.set_watchdog(self.engine.watchdog_enabled, int(rest))
                toast = f"Aralık: {int(rest) // 60} dk"
            view = self.v_watchdog()
        elif head == "t":
            sup = self.supervisor
            if rest == "k":
                self.answer(cq["id"])
                self.send(chat, "🔑 <b>Panel anahtarı</b> (giriş ekranına yazılır, kimseyle paylaşmayın):\n"
                                f"<tg-spoiler>{tg_esc(self.panel_token)}</tg-spoiler>")
                return
            if rest == "l":
                full = sup.full_url() if sup else None
                if not full:
                    self.answer(cq["id"], "Tünel henüz hazır değil", alert=True)
                    return
                tg_send_tunnel_link(self.token, chat, full)
                self.answer(cq["id"], "📨 Gönderildi")
                return
            if rest in ("s", "r") and sup:
                self.answer(cq["id"], "⏳ Tünel " + ("yeniden " if rest == "r" else "") + "başlatılıyor…")
                self.edit(chat, mid, "⏳ Tünel başlatılıyor, yeni link birazdan gelecek…", [[btn("🏠 Menü", "m")]])

                def go():
                    if rest == "r":
                        sup.pause()
                    try:
                        sup.resume()
                    except Exception as e:
                        self.send(chat, f"❌ Tünel açılamadı: {tg_esc(e)}", [[btn("🌐 Uzak erişim", "t")]])
                        return
                    text, kb = self.v_tunnel()
                    self.edit(chat, mid, text, kb)
                threading.Thread(target=go, daemon=True).start()
                return
            if rest == "p" and sup:
                sup.pause()
                toast = "⏹ Tünel durduruldu"
            view = self.v_tunnel()
        elif head == "st":
            view = self.v_status()
        elif head == "se":
            if rest == "geo":
                on = self.store.get_setting("geocode", "1") != "1"
                self.store.set_setting("geocode", "1" if on else "0")
                toast = "Adres bulma " + ("açıldı" if on else "kapatıldı")
            elif rest == "oui":
                self.answer(cq["id"], "⏳ İndiriliyor (30 sn sürebilir)…")
                try:
                    n = oui_update()
                    self.send(chat, f"✅ IEEE üretici veritabanı güncellendi ({n} kayıt).")
                except Exception as e:
                    self.send(chat, f"❌ OUI güncellenemedi: {tg_esc(e)}")
                return
            elif rest in ("csv", "json"):
                self.answer(cq["id"], "📤 Hazırlanıyor…")
                self._export(chat, rest)
                return
            view = self.v_settings()
        elif head == "up" and self.updater:
            up = self.updater
            if rest == "t":
                self.store.set_setting("upd_auto", "0" if up.auto else "1")
                toast = "Otomatik güncelleme " + ("açıldı" if up.auto else "kapatıldı")
            elif rest == "c":
                self.answer(cq["id"], "🔄 GitHub denetleniyor…")
                up.check(auto_apply=False)
                self.edit(chat, mid, *self.v_update())
                return
            elif rest == "a":
                ok, msg = up.apply()
                self.answer(cq["id"], ("✅ " if ok else "❌ ") + msg, alert=not ok)
                if ok:
                    self.edit(chat, mid, f"⏳ {tg_esc(msg)}. Yeniden başlayınca yeni tünel linki gelecek.", [])
                    return
            view = self.v_update()
        elif head == "h":
            view = self.v_help()
        elif head == "wf":
            view = self.v_wifi()
        elif head == "mp":
            self.answer(cq["id"])
            self._send_map(chat)
            return
        self.answer(cq["id"], toast)
        if view:
            self.edit(chat, mid, *view)

    def _ask(self, chat, kind: str, arg, prompt: str, placeholder: str):
        self.pending[chat] = {"kind": kind, "arg": arg}
        self.send(chat, prompt + "\n<i>İptal: /iptal</i>",
                  reply_markup={"force_reply": True, "input_field_placeholder": placeholder[:64]})

    def _reply(self, chat, p: dict, text: str):
        kind, arg = p["kind"], p["arg"]
        val = "" if text.strip() == "-" else text.strip()
        if kind == "target":
            self._start_scan(chat, None, "fast", text.strip())
        elif kind in ("alias", "note"):
            ok = (self.store.set_alias(arg, val[:64]) if kind == "alias"
                  else self.store.set_notes(arg, val[:500]))
            dev = self._device(arg)
            if ok and dev:
                self.engine.bus.publish("devices", {})
                t, kb = self.v_device(dev)
                self.send(chat, ("✅ Kaydedildi.\n\n" + t), kb)
            else:
                self.send(chat, "❌ Cihaz bulunamadı.", [[btn("📋 Cihazlar", "dl:0:1")]])
        elif kind == "netname":
            self.store.set_network_field(arg, "name", val[:48])
            self.engine.bus.publish("networks", {"id": arg})
            t, kb = self.v_network(self.store.network(arg))
            self.send(chat, "✅ Ad kaydedildi.\n\n" + t, kb)
        elif kind == "loc":
            self.pending[chat] = p
            self.send(chat, "📍 Lütfen metin değil konum gönderin (📎 → Konum). İptal: /iptal")

    def _location(self, chat, loc: dict):
        lat, lng = loc.get("latitude"), loc.get("longitude")
        if not _valid_coord(lat, lng):
            return
        acc = loc.get("horizontal_accuracy")
        p = self.pending.pop(chat, None)
        rm = {"reply_markup": {"remove_keyboard": True}}
        if p and p["kind"] == "loc":
            self.engine.apply_location(p["arg"], {"lat": lat, "lng": lng, "acc": acc}, force=True, src="manual")
            self.send(chat, "✅ Konum kaydedildi.", **rm)
            t, kb = self.v_network(self.store.network(p["arg"]))
            self.send(chat, t, kb)
            return
        set_device_context(lat=lat, lng=lng, acc=acc, src="telegram")
        self.pending_loc[chat] = {"lat": lat, "lng": lng, "acc": acc}
        nets = self.store.networks()[:6]
        cur = self.engine.current_network_id
        nets.sort(key=lambda n: n["id"] != cur)
        kb = [[btn(("📶 " if n["id"] == cur else "") + n["label"][:40], f"lc:{n['id']}")] for n in nets]
        kb.append([btn("✖️ Hiçbiri", "m")])
        self.send(chat, f"📍 Konum alındı (<code>{lat:.5f}, {lng:.5f}</code>). Hangi ağa ait?", kb)

    # ── Tarama ─────────────────────────────────────────────────────────
    def _start_scan(self, chat, mid, mode: str, spec: str | None):
        try:
            started = self.engine.trigger_scan(spec=spec or None, port_mode=mode,
                                               notify_telegram_on_diff=False, source="telegram")
        except ValueError as e:
            text = f"❌ {tg_esc(e)}"
            kb = [[btn("📡 Tarama", "sc"), btn("🏠 Menü", "m")]]
            self.edit(chat, mid, text, kb) if mid else self.send(chat, text, kb)
            return
        text = ("⏳ <b>Taranıyor…</b> " + tg_esc(spec or default_range()) +
                f"\nMod: {tg_esc({'fast': 'Hızlı', 'common': 'Geniş', 'full': 'Tam'}.get(mode, mode))}"
                "\nBitince sonuç bu mesaja yazılacak." if started else
                "⏳ Zaten bir tarama sürüyor; bitince sonucu buraya yazacağım.")
        if mid:
            self.edit(chat, mid, text, [])
        else:
            m = self.send(chat, text)
            mid = m and m.get("message_id")
        with self._lock:
            self.scan_msgs.append((chat, mid))

    def _on_scan(self, res: dict):
        with self._lock:
            msgs, self.scan_msgs = self.scan_msgs, []
        if not msgs or not self.token:
            return
        e = tg_esc
        if not res.get("ok"):
            text = f"❌ Tarama hatası: {e(res.get('error'))}"
        else:
            st, diff, net = res["stats"], res["diff"], res.get("network")
            lines = ["✅ <b>Tarama tamamlandı</b>"]
            if net:
                lines.append(f"📶 Ağ: <b>{e(net['label'])}</b>" +
                             (f"\n📍 {e(net['address'])}" if net.get("address") else
                              ("\n📍 konum kayıtlı" if net.get("lat") is not None else "\n📍 konum yok")))
            lines.append(f"🟢 {st['hosts_up']} canlı / {st['scanned']} tarandı · {st['duration']} sn")
            for d in diff["new"][:15]:
                lines.append(f"🆕 <code>{e(d['ip'])}</code> {e(d.get('vendor') or '')}")
            for d in diff["gone"][:15]:
                lines.append(f"🔴 ayrıldı: {e(d.get('alias') or d['ip'])}")
            text = "\n".join(lines)
        kb = [[btn("📋 Cihazlar", "dl:0:1"), btn("📡 Tekrar tara", "sc")],
              [btn("🗺️ Ağlar", "nl:0"), btn("🏠 Menü", "m")]]
        for chat, mid in msgs:
            if mid:
                self.edit(chat, mid, text, kb)
            else:
                self.send(chat, text, kb)

    # ── Yardımcılar ────────────────────────────────────────────────────
    def _device(self, key: str) -> dict | None:
        return next((d for d in self.store.devices() if d["key"] == key), None)

    def _net_name(self, nid) -> str:
        n = self.store.network(nid) if nid else None
        return n["label"] if n else "—"

    def _venue(self, chat, net: dict):
        if "devices_online" not in net:
            net = next((n for n in self.store.networks() if n["id"] == net["id"]), net)
        net.setdefault("devices_online", 0)
        try:
            self.call("sendVenue", chat_id=chat, latitude=net["lat"], longitude=net["lng"],
                      title=f"📶 {net['label']}"[:64],
                      address=(net.get("address") or f"{net['subnet']} · {net['devices_online']} cihaz çevrimiçi")[:120],
                      reply_markup={"inline_keyboard": [[ubtn("🧭 Yol tarifi", dir_url(net["lat"], net["lng"])),
                                                         btn("ℹ️ Bilgi kartı", f"nv:{net['id']}")]]})
        except Exception as e:
            self.send(chat, f"❌ Konum gönderilemedi: {tg_esc(e)}")

    def _send_map(self, chat):
        nets = [n for n in self.store.networks() if n["lat"] is not None]
        full = self.supervisor.full_url() if self.supervisor else None
        kb = [[ubtn("🗺️ Haritayı panoda aç", full + "#harita")]] if full else []
        kb.append([btn("🗺️ Ağ listesi", "nl:0"), btn("🏠 Menü", "m")])
        if not nets:
            self.send(chat, "📍 Henüz konumu kayıtlı ağ yok. Tarama yaparken konum izni verin "
                            "veya ağ kartından 📌 <b>Buradayım</b> ile konum gönderin.", kb)
            return
        for n in nets[:10]:
            n["devices_online"] = n.get("devices_online", 0)
            self._venue(chat, n)
        more = f"\n(+{len(nets) - 10} ağ daha, tamamı panodaki haritada)" if len(nets) > 10 else ""
        self.send(chat, f"📍 Konumu kayıtlı {len(nets)} ağ.{more}", kb)

    def _export(self, chat, fmt: str):
        devs = self.store.devices()
        if fmt == "json":
            data = json.dumps({"devices": devs, "networks": self.store.networks(),
                               "history": self.store.history()}, indent=2, default=str).encode()
            files = {"document": ("lanradar.json", data, "application/json")}
        else:
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["ip", "mac", "vendor", "hostname", "type", "ports", "alias", "notes", "online", "network"])
            for d in devs:
                row = [d["ip"], d["mac"], d["vendor"], d["hostname"], d["type"],
                       ",".join(map(str, d["ports"])), d["alias"] or "", d["notes"], d["online"],
                       self._net_name(d.get("network_id"))]
                w.writerow(["'" + c if isinstance(c, str) and c[:1] in ("=", "+", "-", "@") else c for c in row])
            files = {"document": ("lanradar.csv", buf.getvalue().encode("utf-8-sig"), "text/csv")}
        try:
            _tg_call(self.token, "sendDocument", {"chat_id": str(chat), "caption": f"📦 {len(devs)} cihaz"},
                     timeout=60, files=files)
        except Exception as e:
            self.send(chat, f"❌ Dosya gönderilemedi: {tg_esc(e)}")

    # ── Görünümler (metin + düğmeler) ──────────────────────────────────
    def v_main(self):
        e, eng = tg_esc, self.engine
        net = self.store.network(eng.current_network_id) if eng.current_network_id else None
        online = sum(1 for d in self.store.devices() if d["online"])
        ls = eng.last_scan or {}
        sup = self.supervisor
        lines = [f"🛰️ <b>LAN Radar v{e(__version__)}</b> — Kontrol Merkezi", ""]
        if net:
            lines.append(f"📶 Ağ: <b>{e(net['label'])}</b>" + (f"\n📍 {e(net['address'])}" if net.get("address") else ""))
        lines.append(f"🟢 <b>{online}</b> cihaz çevrimiçi · son tarama {e(ago(ls.get('ts')))}"
                     + (" · ⏳ <b>taranıyor</b>" if eng.is_scanning else ""))
        lines.append(f"🛡️ Nöbetçi: {'<b>açık</b> (' + str(eng.watchdog_interval // 60) + ' dk)' if eng.watchdog_enabled else 'kapalı'}"
                     f" · 🌐 Tünel: {'<b>açık</b>' if sup and sup.running else 'kapalı'}")
        kb = [[btn("📡 Tara", "sc"), btn("📋 Cihazlar", "dl:0:1")],
              [btn("🗺️ Ağlar ve konumlar", "nl:0"), btn("🛡️ Nöbetçi", "w")],
              [btn("🌐 Uzak erişim", "t"), btn("📊 Durum", "st")],
              [btn("⚙️ Ayarlar", "se"), btn("🔄 Yenile", "m")]]
        full = sup.full_url() if sup else None
        if full:
            kb.append([ubtn("🖥️ Panoyu aç", full)])
        return "\n".join(lines), kb

    def v_help(self):
        return ("❔ <b>Yardım</b>\n\n"
                "Tüm işlemler düğmelerle yapılır; komutlar kısayoldur:\n"
                + "\n".join(f"/{c} — {tg_esc(d)}" for c, d in self.COMMANDS) +
                "\n\n📍 Bota istediğiniz an <b>konum</b> gönderebilirsiniz; hangi ağa ait olduğunu sorar."
                "\n🔒 Bot yalnızca panelde kayıtlı chat ID'ye yanıt verir. Güvenlik gereği Telegram'dan "
                "kabuk komutu çalıştırılamaz; terminal için panodaki 💻 Terminal'i kullanın.",
                [[btn("🏠 Menü", "m")]])

    def v_scan(self):
        rng = default_range()
        return (f"📡 <b>Tarama</b>\nHedef: <code>{tg_esc(rng)}</code> (bu ağ)\n\n"
                "• Hızlı: 24 yaygın port (~10 sn)\n• Geniş: 75 port\n• Tam: 1–1024 (uzun sürer)",
                [[btn("⚡ Hızlı", "sc:f"), btn("🔎 Geniş", "sc:c"), btn("🧱 Tam", "sc:u")],
                 [btn("🎯 Başka hedef yaz", "sc:t")], [btn("🏠 Menü", "m")]])

    def v_devices(self, page: int, online_only: bool):
        cur = self.engine.current_network_id
        devs = self.store.devices()
        if online_only:
            devs = [d for d in devs if d["online"] and d.get("network_id") in (None, cur)]
        devs.sort(key=lambda d: (not d["online"], ip_key(d["ip"])))
        pages = max(1, (len(devs) + self.PAGE - 1) // self.PAGE)
        page = min(max(0, page), pages - 1)
        chunk = devs[page * self.PAGE:(page + 1) * self.PAGE]
        title = "📋 <b>Çevrimiçi cihazlar</b> (bu ağ)" if online_only else "📋 <b>Tüm cihazlar</b> (tüm ağlar)"
        text = f"{title} — {len(devs)} cihaz" + (f" · sayfa {page + 1}/{pages}" if pages > 1 else "")
        if not devs:
            text += "\n\nHenüz cihaz yok. 📡 Tara ile başlayın."
        kb = []
        for d in chunk:
            name = d["alias"] or d["hostname"] or d["ip"]
            label = f"{'🟢' if d['online'] else '⚫'} {DEV_ICONS.get(d['type'], '❓')} {name}"
            if name != d["ip"]:
                label += f" · {d['ip'].rsplit('.', 1)[-1]}"
            kb.append([btn(label[:60], f"dv:{d['key']}")])
        on = "1" if online_only else "0"
        nav = []
        if page > 0:
            nav.append(btn("◀️", f"dl:{page - 1}:{on}"))
        nav.append(btn("Tümü" if online_only else "Çevrimiçi", f"dl:0:{'0' if online_only else '1'}"))
        if page < pages - 1:
            nav.append(btn("▶️", f"dl:{page + 1}:{on}"))
        kb.append(nav)
        kb.append([btn("📡 Tara", "sc"), btn("🏠 Menü", "m")])
        return text, kb

    def v_device(self, d: dict):
        e = tg_esc
        ports = ", ".join(f"{p}" + (f" ({SERVICE_TR[p]})" if p in SERVICE_TR else "") for p in d["ports"]) or "yok"
        lines = [f"{DEV_ICONS.get(d['type'], '❓')} <b>{e(d['alias'] or d['ip'])}</b>  "
                 f"{'🟢 çevrimiçi' if d['online'] else '⚫ çevrimdışı'}", "",
                 f"IP: <code>{e(d['ip'])}</code>",
                 f"MAC: <code>{e(d['mac'] or '—')}</code>",
                 f"Üretici: {e(d['vendor'] or '—')}",
                 f"Ad: {e(d['hostname'] or '—')}",
                 f"Tür: {e(d['type'] or '—')}",
                 f"Açık portlar: {e(ports)}",
                 f"Ağ: {e(self._net_name(d.get('network_id')))}",
                 f"İlk görülme: {e(ago(d['first_seen']))} · son: {e(ago(d['last_seen']))}"]
        if d["notes"]:
            lines.append(f"📝 {e(d['notes'])}")
        for p, b in list(d["banners"].items())[:2]:
            lines.append(f"🔍 {e(p)}: <code>{e(str(b)[:160])}</code>")
        k = d["key"]
        row1 = [btn("📡 Gecikme ölç", f"dp:{k}")]
        if d["mac"]:
            row1.append(btn("⚡ Wake-on-LAN", f"dw:{k}"))
        return "\n".join(lines), [row1, [btn("✏️ Takma ad", f"da:{k}"), btn("📝 Not", f"dn:{k}")],
                                  [btn("⬅️ Cihazlar", "dl:0:1"), btn("🏠 Menü", "m")]]

    def v_networks(self, page: int):
        nets = self.store.networks()
        cur = self.engine.current_network_id
        pages = max(1, (len(nets) + self.PAGE - 1) // self.PAGE)
        page = min(max(0, page), pages - 1)
        located = sum(1 for n in nets if n["lat"] is not None)
        text = (f"🗺️ <b>Ağlar ve konumlar</b> — {len(nets)} ağ, {located} tanesinin konumu var"
                "\n📶 = şu an bağlı olunan ağ · 📍 konum var · ❔ konum yok")
        if not nets:
            text += "\n\nHenüz ağ kaydı yok; ilk taramadan sonra burada görünür."
        kb = [[btn(f"{'📶' if n['id'] == cur else ('📍' if n['lat'] is not None else '❔')} {n['label'][:36]}"
                   f" · {n['devices_online']}/{n['devices_total']}", f"nv:{n['id']}")]
              for n in nets[page * self.PAGE:(page + 1) * self.PAGE]]
        nav = []
        if page > 0:
            nav.append(btn("◀️", f"nl:{page - 1}"))
        if page < pages - 1:
            nav.append(btn("▶️", f"nl:{page + 1}"))
        if nav:
            kb.append(nav)
        full = self.supervisor.full_url() if self.supervisor else None
        kb.append([btn("📶 Çevredeki Wi-Fi ağları", "wf")])
        row = [btn("📍 Konumları gönder", "mp")]
        if full:
            row.append(ubtn("🗺️ Panoda harita", full + "#harita"))
        kb.append(row)
        kb.append([btn("🏠 Menü", "m")])
        return text, kb

    def v_network(self, n: dict | None):
        if not n:
            return "Ağ bulunamadı.", [[btn("🗺️ Ağlar", "nl:0")]]
        nets = {x["id"]: x for x in self.store.networks()}
        n = nets.get(n["id"], n)
        e = tg_esc
        cur = n["id"] == self.engine.current_network_id
        lines = [f"📶 <b>{e(n['label'])}</b>" + ("  <i>(şu anki ağ)</i>" if cur else ""), ""]
        if n["ssid"] and n["ssid"] != n["label"]:
            lines.append(f"Wi-Fi adı: <b>{e(n['ssid'])}</b>")
        lines.append(f"Alt ağ: <code>{e(n['subnet'] or '—')}</code>")
        lines.append(f"Ağ geçidi: <code>{e(n['gw_ip'] or '—')}</code>" + (f" · <code>{e(n['gw_mac'])}</code>" if n["gw_mac"] else ""))
        lines.append(f"Cihazlar: 🟢 {n.get('devices_online', 0)} / {n.get('devices_total', 0)}")
        lines.append(f"Tarama: {n['scan_count']} kez · son {e(ago(n['last_seen']))} · ilk {e(ago(n['first_seen']))}")
        if n["lat"] is not None:
            lines.append("")
            if n["address"]:
                lines.append(f"📍 {e(n['address'])}")
            lines.append(f"🧭 <code>{n['lat']:.5f}, {n['lng']:.5f}</code>"
                         + (f" · ±{int(n['acc'])} m" if n["acc"] else "")
                         + f" · {e(LOC_SRC_TR.get(n['loc_src'], n['loc_src']))}, {e(ago(n['loc_ts']))}")
        else:
            lines.append("\n❔ Konum kayıtlı değil.")
        nid = n["id"]
        kb = []
        if n["lat"] is not None:
            kb.append([btn("📍 Konumu gönder", f"ns:{nid}"), ubtn("🧭 Yol tarifi", dir_url(n["lat"], n["lng"]))])
            kb.append([ubtn("🗺️ Haritada aç", osm_url(n["lat"], n["lng"]))])
        kb.append([btn("📌 Buradayım / konum ata", f"nh:{nid}"), btn("✏️ Adı değiştir", f"nr:{nid}")])
        row = []
        if n["lat"] is not None:
            row.append(btn("🗑️ Konumu sil", f"nx:{nid}"))
        if not cur:
            row.append(btn("❌ Kaydı sil", f"nd:{nid}"))
        if row:
            kb.append(row)
        kb.append([btn("⬅️ Ağlar", "nl:0"), btn("🏠 Menü", "m")])
        return "\n".join(lines), kb

    def v_wifi(self):
        e = tg_esc
        last = self.store.last_wifi_scan()
        aps = self.store.aps()
        conn_ssid, conn_bssid = wifi_info()
        if not last:
            return ("📶 <b>Çevredeki Wi-Fi ağları</b>\n\nHenüz Wi-Fi taraması yok. Android uygulaması her "
                    "açıldığında (Termux'ta termux-api ile her taramada) çevredeki ağlar kaydedilir.",
                    [[btn("🏠 Menü", "m")]])
        recent = [a for a in aps if a["last_seen"] >= last["ts"] - 5]
        recent.sort(key=lambda a: -(a["last_level"] if a["last_level"] is not None else -999))
        where = (f" · 📍 <code>{last['lat']:.4f}, {last['lng']:.4f}</code>"
                 if last["lat"] is not None else " · konum yok")
        lines = ["📶 <b>Çevredeki Wi-Fi ağları</b>",
                 f"Son tarama: {e(ago(last['ts']))} · {last['count']} ağ{where}",
                 f"Toplam kayıtlı: {len(aps)} erişim noktası", ""]
        for a in recent[:20]:
            lv = a["last_level"]
            bars = "▂▄▆█"[:max(1, min(4, (lv + 100) // 12))] if lv is not None else "?"
            mine = (conn_bssid and a["bssid"] == conn_bssid) or (not conn_bssid and conn_ssid and a["ssid"] == conn_ssid)
            lock = "🔓" if a["security"].startswith("Açık") else "🔒"
            band = "5G" if (a["freq"] or 0) >= 5000 else "2.4G"
            lines.append(f"{bars} <code>{lv if lv is not None else '?'}</code> {lock} "
                         f"<b>{e(a['ssid'] or '(gizli ağ)')}</b>{' ✅' if mine else ''} · "
                         f"{e(a['security'])} · {band} k{a['channel'] or '?'}")
        if len(recent) > 20:
            lines.append(f"… +{len(recent) - 20} ağ daha (tamamı panodaki haritada)")
        full = self.supervisor.full_url() if self.supervisor else None
        kb = [[ubtn("🗺️ Haritada gör", full + "#harita")]] if full else []
        kb.append([btn("🔄 Yenile", "wf"), btn("🗺️ Ağlar", "nl:0"), btn("🏠 Menü", "m")])
        return "\n".join(lines), kb

    def v_watchdog(self):
        eng = self.engine
        iv = eng.watchdog_interval
        text = ("🛡️ <b>Nöbetçi modu</b>\nAçıkken ağı arka planda düzenli tarar; yeni cihaz katıldığında "
                "veya biri ayrıldığında buraya uyarı gönderir.\n\n"
                f"Durum: {'✅ <b>açık</b>' if eng.watchdog_enabled else '⛔ kapalı'} · aralık {iv // 60} dk")
        ivs = [(60, "1 dk"), (300, "5 dk"), (900, "15 dk"), (1800, "30 dk"), (3600, "60 dk")]
        return text, [[btn("⛔ Kapat", "w:0") if eng.watchdog_enabled else btn("✅ Aç", "w:1")],
                      [btn(("✔ " if iv == s else "") + l, f"w:{s}") for s, l in ivs],
                      [btn("🏠 Menü", "m")]]

    def v_tunnel(self):
        sup = self.supervisor
        e = tg_esc
        running = bool(sup and sup.running)
        full = sup.full_url() if sup else None
        lines = ["🌐 <b>Uzak erişim (Cloudflare tüneli)</b>", "",
                 f"Durum: {'✅ <b>açık</b>' if running else '⛔ kapalı'}"]
        if sup and sup.url:
            lines.append(f"Adres: <code>{e(sup.url)}</code>")
        if sup and sup.last_error and not running:
            lines.append(f"Son hata: {e(sup.last_error)}")
        lines.append("\nLink her değiştiğinde buraya otomatik gönderilir. Linksiz girişte panel anahtarı istenir.")
        kb = []
        if full:
            kb.append([ubtn("🖥️ Panoyu aç", full)])
        kb.append([btn("📨 Linki gönder", "t:l"), btn("🔑 Panel anahtarı", "t:k")])
        kb.append([btn("🔄 Yeniden başlat", "t:r"),
                   btn("⏹ Durdur", "t:p") if running or (sup and sup.wanted) else btn("▶ Başlat", "t:s")])
        kb.append([btn("🏠 Menü", "m")])
        return "\n".join(lines), kb

    def v_status(self):
        e, eng = tg_esc, self.engine
        devs = self.store.devices()
        ssid, _ = wifi_info()
        loc = fresh_location()
        up = int(time.time() - eng.started)
        plat = "Android uygulaması" if IN_ANDROID_APP else ("Termux" if IN_TERMUX else platform.system())
        ls = eng.last_scan or {}
        lines = ["📊 <b>Sistem durumu</b>", "",
                 f"Sürüm: {e(__version__)} · {e(plat)} · Python {e(platform.python_version())}",
                 f"Çalışma süresi: {up // 3600} sa {up % 3600 // 60} dk",
                 f"Yerel IP: <code>{e(local_ip())}</code> · ağ <code>{e(default_range())}</code>",
                 f"Ağ geçidi: <code>{e(gateway_ip() or '—')}</code>"
                 + (f" · Wi-Fi: <b>{e(ssid)}</b>" if ssid else ""),
                 f"Bağlantı: {'mobil veri (otomatik tarama kapalı)' if NET_LAN_OK is False else 'yerel ağ'}",
                 f"Konum: {'✅ ' + e(LOC_SRC_TR.get(loc['src'], loc['src'])) + (' ±' + str(int(loc['acc'])) + ' m' if loc.get('acc') else '') if loc else 'yok/eski'}",
                 f"Cihazlar: {sum(1 for d in devs if d['online'])} çevrimiçi / {len(devs)} kayıtlı",
                 f"Son tarama: {e(ago(ls.get('ts')))}" + (f" · {ls.get('hosts_up')} canlı · {ls.get('duration')} sn" if ls else ""),
                 f"Nöbetçi: {'açık' if eng.watchdog_enabled else 'kapalı'} · Tünel: {'açık' if self.supervisor and self.supervisor.running else 'kapalı'}",
                 f"Web terminali: {'var (yalnızca panodan, şifreli)' if self.term_available else 'kapalı'}",
                 f"Adres bulma: {'açık' if self.store.get_setting('geocode', '1') == '1' else 'kapalı'}"]
        return "\n".join(lines), [[btn("🔄 Yenile", "st"), btn("🏠 Menü", "m")]]

    def v_settings(self):
        geo = self.store.get_setting("geocode", "1") == "1"
        return ("⚙️ <b>Ayarlar ve veri</b>\n\n"
                "• Adres bulma: konumlardan sokak/mahalle adı (OpenStreetMap Nominatim'e koordinat gönderilir).\n"
                "• Dışa aktarma dosyası bu sohbete gönderilir.\n"
                "• Telegram token/chat ID yalnızca panodan değiştirilir.",
                [[btn(f"🏠 Adres bulma: {'Açık ✅' if geo else 'Kapalı ⛔'}", "se:geo")],
                 [btn("📄 CSV gönder", "se:csv"), btn("📋 JSON gönder", "se:json")],
                 [btn("🔄 IEEE üretici listesini güncelle", "se:oui")],
                 [btn("⬆️ LAN Radar güncellemesi", "up")],
                 [btn("❔ Yardım", "h"), btn("🏠 Menü", "m")]])

    def v_update(self):
        e = tg_esc
        up = self.updater
        if not up:
            return "Güncelleme denetimi kapalı (--no-update).", [[btn("🏠 Menü", "m")]]
        s = up.status()
        how = {"apk": "Android uygulaması: yeni APK uygulama açılınca kurulum için sunulur.",
               "git": "Termux/bilgisayar (git): yeni kod çekilir, test edilir, yeniden başlatılır.",
               "files": "Termux/bilgisayar: sürüm arşivi indirilir, test edilir, yeniden başlatılır."}[s["mode"]]
        lines = ["⬆️ <b>LAN Radar güncellemesi</b>", "",
                 f"Kurulu: <b>v{e(s['current'])}</b> · GitHub'daki son sürüm: <b>{e('v' + s['latest'] if s['latest'] else '—')}</b>",
                 ("🆕 <b>Yeni sürüm var!</b>" if s["newer"] else ("✅ Güncel." if s["latest"] else "")),
                 f"Son denetim: {e(ago(s['last_check']))} · otomatik: {'açık' if s['auto'] else 'kapalı'}",
                 e(how)]
        if s["error"]:
            lines.append(f"⚠️ {e(s['error'])}")
        if s["newer"] and s["notes"]:
            lines.append("\n<b>Yenilikler:</b>\n" + e(s["notes"][:1200]))
        kb = [[btn("🔄 Şimdi denetle", "up:c"),
               btn(f"Otomatik: {'Açık ✅' if s['auto'] else 'Kapalı ⛔'}", "up:t")]]
        if s["newer"]:
            if s["mode"] == "apk":
                for name, url in s["assets"].items():
                    kb.append([ubtn(f"📦 {name}", url)])
            else:
                kb.append([btn(f"⬆️ v{s['latest']} sürümüne güncelle", "up:a")])
        if s["url"]:
            kb.append([ubtn("📄 GitHub sürüm sayfası", s["url"])])
        kb.append([btn("⚙️ Ayarlar", "se"), btn("🏠 Menü", "m")])
        return "\n".join(x for x in lines if x is not None), kb

    def on_update(self, kind: str, data: dict):
        """Güncelleyiciden gelen olaylar → kayıtlı sohbete bildirim."""
        cid = self.store.get_setting("tg_chat_id")
        if not (self.token and cid):
            return
        e = tg_esc
        if kind == "announce":
            text, kb = self.v_update()
            self.send(cid, "🔔 " + text, kb)
        elif kind == "done":
            self.send(cid, f"✅ LAN Radar v{e(data['from'])} → <b>v{e(data['to'])}</b> güncellendi; yeniden "
                           "başlatılıyor. Yeni tünel linki birazdan gelecek.")
        elif kind == "failed":
            self.send(cid, f"❌ v{e(data['latest'])} güncellemesi başarısız; eski sürüm çalışmaya devam ediyor.\n"
                           f"<code>{e(data['error'])}</code>", [[btn("⬆️ Güncelleme", "up")]])


COOKIE_NAME = "radar_token"
TERM_COOKIE = "radar_term"
MAX_BODY = 256 * 1024          # Wi-Fi taraması 500 ağa kadar taşıyabilir
TG_TOKEN_RE = re.compile(r"^\d{5,12}:[A-Za-z0-9_-]{30,64}$")
TG_CHAT_RE = re.compile(r"^(-?\d{1,20}|@[A-Za-z0-9_]{5,32})$")

class RadarHandler(BaseHTTPRequestHandler):
    engine: RadarEngine = None
    bus: EventBus = None
    store: Store = None
    token: str = ""
    supervisor: TunnelSupervisor | None = None
    allowed_hosts: set = set()
    term_auth: TermAuth | None = None
    term_mgr: TermManager | None = None
    bot: TelegramBot | None = None
    updater: Updater | None = None

    def log_message(self, fmt, *args): pass

    # ── Güvenlik yardımcıları ──────────────────────────────────────────
    def _host_ok(self) -> bool:
        """DNS rebinding koruması: yalnızca IP, localhost, bilinen adlar ve tünel alan adı."""
        host = (self.headers.get("Host") or "").strip().lower()
        if host.startswith("["):
            name = host[1:].split("]", 1)[0]
        elif host.count(":") == 1:
            name = host.rsplit(":", 1)[0]
        else:
            name = host
        if not name:
            return False
        if name == "localhost" or name in self.allowed_hosts or name.endswith(".trycloudflare.com"):
            return True
        try:
            ipaddress.ip_address(name)
            return True
        except ValueError:
            return False

    def _token_eq(self, candidate: str) -> bool:
        if not candidate or not self.token:
            return False
        return secrets.compare_digest(candidate.encode("utf-8", "replace"), self.token.encode())

    def _cookie_token(self) -> str:
        c = SimpleCookie()
        try:
            c.load(self.headers.get("Cookie", ""))
        except CookieError:
            return ""
        m = c.get(COOKIE_NAME)
        return m.value if m else ""

    def _check_auth(self) -> bool:
        # Token yalnızca çerez veya başlıkla kabul edilir; sorgu parametresi sadece "/" için.
        return self._token_eq(self._cookie_token()) or self._token_eq(self.headers.get("X-Radar-Token", ""))

    def _sec_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")

    def _json(self, code: int, data):
        body = json.dumps(data, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._sec_headers()
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, body: bytes, ctype: str, filename: str):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self._sec_headers()
        self.end_headers()
        self.wfile.write(body)

    def _term_cookie(self) -> str:
        c = SimpleCookie()
        try:
            c.load(self.headers.get("Cookie", ""))
        except CookieError:
            return ""
        m = c.get(TERM_COOKIE)
        return m.value if m else ""

    def _term_ok(self) -> bool:
        return bool(self.term_auth and self.term_mgr and self.term_mgr.available
                    and self.term_auth.check(self._term_cookie()))

    def _origin_ok(self) -> bool:
        """WebSocket'ler CORS'a tabi değildir: Origin, Host ile birebir eşleşmeli."""
        origin = self.headers.get("Origin")
        if not origin:
            return True                      # tarayıcı dışı istemci (çerez yine zorunlu)
        return urlparse(origin).netloc.lower() == (self.headers.get("Host") or "").lower()

    def _serve_static(self, name: str):
        data = load_static(name)
        if data is None:
            self._json(404, {"error": "not found"}); return
        self.send_response(200)
        self.send_header("Content-Type", _STATIC_FILES[name])
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "public, max-age=86400")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _term_ws(self, query: str):
        if not self._term_ok():
            self._json(401, {"error": "terminal girişi gerekli"}); return
        if not self._origin_ok():
            self._json(403, {"error": "origin"}); return
        key = self.headers.get("Sec-WebSocket-Key", "")
        if "websocket" not in self.headers.get("Upgrade", "").lower() or not key:
            self._json(400, {"error": "websocket bekleniyor"}); return
        sess = self.term_mgr.get(parse_qs(query).get("id", [""])[0])
        if not sess:
            self._json(404, {"error": "oturum yok"}); return
        accept = base64.b64encode(hashlib.sha1(
            (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        self.wfile.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                          f"Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").encode())
        self.wfile.flush()
        self.close_connection = True
        sock = self.connection
        sock.settimeout(75)                  # tarayıcı 25 sn'lik ping'lere pong ile yanıt verir
        ws = WSConn(self.rfile, sock)

        def pinger():
            while not ws.closed:
                time.sleep(25)
                if not ws.send(b"", 0x9):
                    break
        threading.Thread(target=pinger, daemon=True).start()
        sess.attach(ws)
        try:
            while not ws.closed:
                op, payload = ws.recv()
                if op == 2:
                    sess.write(payload)
                    continue
                try:
                    msg = json.loads(payload)
                except ValueError:
                    continue
                if msg.get("type") == "in" and isinstance(msg.get("d"), str):
                    sess.write(msg["d"].encode("utf-8", "replace"))
                elif msg.get("type") == "resize":
                    sess.resize(msg.get("cols", 80), msg.get("rows", 24))
        except (ConnectionError, OSError, ValueError, struct.error):
            pass
        finally:
            sess.detach(ws)
            ws.close()

    def _serve_index(self, query: str, page: str | None = None):
        body = (page or INDEX_HTML).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        qtok = parse_qs(query).get("token", [""])[0]
        if self._token_eq(qtok):
            self.send_header("Set-Cookie", self._panel_cookie())
        self._sec_headers()
        self.end_headers()
        self.wfile.write(body)

    # ── GET ────────────────────────────────────────────────────────────
    def do_GET(self):
        if not self._host_ok():
            self._json(421, {"error": "invalid host"}); return
        parsed = urlparse(self.path)
        path = parsed.path
        if path in ("/", "/index.html"):
            self._serve_index(parsed.query); return
        if path == "/terminal":
            self._serve_index(parsed.query, TERMINAL_HTML); return
        if path.startswith("/static/"):
            self._serve_static(path[len("/static/"):]); return
        if not self._check_auth():
            self._json(401, {"error": "unauthorized"}); return
        if path == "/api/term/status":
            m = self.term_mgr
            self._json(200, {"available": bool(m and m.available),
                             "reason": m.reason if m else "kapalı",
                             "logged_in": self._term_ok(),
                             "managed": bool(self.term_auth and self.term_auth.managed)}); return
        if path == "/api/term/sessions":
            if not self._term_ok():
                self._json(403, {"error": "terminal girişi gerekli"}); return
            self._json(200, self.term_mgr.list()); return
        if path == "/api/term/ws":
            self._term_ws(parsed.query); return
        if path == "/api/devices":
            self._json(200, self.store.devices()); return
        if path == "/api/status":
            self._json(200, {
                "scanning": self.engine.is_scanning,
                "last_scan": self.engine.last_scan,
                "default_range": default_range(),
                "watchdog_enabled": self.engine.watchdog_enabled,
                "watchdog_interval": self.engine.watchdog_interval,
                "telegram_configured": bool(self.store.get_setting("tg_token")
                                            and self.store.get_setting("tg_chat_id")),
                "version": __version__,
                "termux": IN_TERMUX,
                "current_network": self.store.network(self.engine.current_network_id)
                                   if self.engine.current_network_id else None,
            }); return
        if path == "/api/ping":
            ip = parse_qs(parsed.query).get("ip", [""])[0]
            if not is_lan_ip(ip):
                self._json(400, {"error": "Yalnızca yerel ağ adresleri ölçülebilir", "ms": None}); return
            self._json(200, {"ip": ip, "ms": measure_latency(ip)}); return
        if path == "/api/events":
            self._sse(); return
        if path == "/api/tunnel/status":
            s = self.supervisor
            self._json(200, {"running": bool(s and s.running), "url": s.url if s else None,
                             "full_url": s.full_url() if s else None,
                             "token": self.token,          # yalnızca zaten giriş yapmış kullanıcıya
                             "error": s.last_error if s else ""}); return
        if path == "/api/telegram/config":
            tok = self.store.get_setting("tg_token")
            hint = (tok.split(":", 1)[0] + ":•••" + tok[-4:]) if tok else ""
            self._json(200, {"token_set": bool(tok), "token_hint": hint,
                             "chat_id": self.store.get_setting("tg_chat_id"),
                             "bot_status": self.bot.status if self.bot else "kapalı"}); return
        if path == "/api/update":
            self._json(200, self.updater.status() if self.updater else {"current": __version__, "disabled": True}); return
        if path == "/api/aps":
            aps = self.store.aps()
            for a in aps:
                a["vendor"] = oui_lookup(a["bssid"])
            ssid, bssid = wifi_info()
            self._json(200, {"aps": aps, "last": self.store.last_wifi_scan(),
                             "connected": {"ssid": ssid, "bssid": bssid}}); return
        if path == "/api/networks":
            ssid, _ = wifi_info()
            self._json(200, {"networks": self.store.networks(),
                             "current": self.engine.current_network_id,
                             "points": self.store.scan_points(),
                             "here": fresh_location(), "ssid": ssid,
                             "geocode": self.store.get_setting("geocode", "1") == "1"}); return
        if path == "/api/export.json":
            data = {"devices": self.store.devices(), "networks": self.store.networks(),
                    "history": self.store.history()}
            self._send_file(json.dumps(data, indent=2, default=str).encode(), "application/json", "lanradar.json"); return
        if path == "/api/export.csv":
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["key","ip","mac","vendor","hostname","type","ports","alias","notes","online"])
            for d in self.store.devices():
                row = [d["key"], d["ip"], d["mac"], d["vendor"], d["hostname"],
                       d["type"], ",".join(map(str, d.get("ports", []))),
                       d.get("alias", ""), d.get("notes", ""), d["online"]]
                # CSV/Excel formül enjeksiyonuna karşı
                w.writerow(["'" + c if isinstance(c, str) and c[:1] in ("=", "+", "-", "@") else c
                            for c in row])
            self._send_file(buf.getvalue().encode(), "text/csv; charset=utf-8", "lanradar.csv"); return
        self._json(404, {"error": "not found"})

    # ── POST ───────────────────────────────────────────────────────────
    def do_POST(self):
        if not self._host_ok():
            self._json(421, {"error": "invalid host"}); return
        # CSRF: başka sitelerin "basit" istekleri bu başlıkları gönderemez.
        ctype = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
        if ctype != "application/json" or self.headers.get("X-Requested-With") != "lanradar":
            self._json(403, {"error": "forbidden"}); return
        if urlparse(self.path).path == "/api/login":
            self._panel_login(); return
        if not self._check_auth():
            self._json(401, {"error": "unauthorized"}); return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._json(400, {"error": "bad length"}); return
        if length < 0 or length > MAX_BODY:
            self._json(413, {"error": "body too large"}); return
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            self._json(400, {"error": "invalid json"}); return
        if not isinstance(body, dict):
            self._json(400, {"error": "invalid json"}); return
        path = urlparse(self.path).path

        def s(key: str, limit: int) -> str:
            v = body.get(key, "")
            return (v if isinstance(v, str) else str(v)).strip()[:limit]

        if path == "/api/scan":
            try:
                pm = s("ports", 16) or "fast"
                if pm not in PORT_SETS:
                    raise ValueError("Geçersiz port modu")
                started = self.engine.trigger_scan(
                    spec=s("targets", 512) or None,
                    port_mode=pm,
                    notify_telegram_on_diff=self.engine.watchdog_enabled,
                    loc=self._loc(body, "android" if s("source", 16) == "auto" else "browser"),
                    source=s("source", 16) or "web",
                )
                self._json(202 if started else 409, {"started": started})
            except ValueError as e:
                self._json(400, {"error": str(e)})
            return
        if path == "/api/watchdog":
            try:
                interval = int(body.get("interval", 300))
            except (TypeError, ValueError):
                self._json(400, {"error": "Geçersiz aralık"}); return
            self.engine.set_watchdog(bool(body.get("enabled")), interval)
            self._json(200, {"ok": True}); return
        if path == "/api/wol":
            try:
                send_wol(norm_mac(s("mac", 17)))
                self._json(200, {"ok": True})
            except (ValueError, OSError) as e:
                self._json(400, {"error": str(e)})
            return
        if path == "/api/alias":
            ok = self.store.set_alias(s("key", 64), s("alias", 64))
            self._json(200 if ok else 404, {"ok": ok}); return
        if path == "/api/notes":
            ok = self.store.set_notes(s("key", 64), s("notes", 500))
            self._json(200 if ok else 404, {"ok": ok}); return
        if path == "/api/oui/update":
            try:
                n = oui_update()
                self._json(200, {"ok": True, "count": n})
            except Exception as e:
                self._json(500, {"error": str(e)})
            return
        if path == "/api/tunnel/start":
            self._start_tunnel(); return
        if path == "/api/tunnel/stop":
            if self.supervisor:
                self.supervisor.pause()
            self._json(200, {"ok": True}); return
        if path == "/api/telegram/config":
            tok, cid = s("token", 128), s("chat_id", 64)
            if tok and not TG_TOKEN_RE.match(tok):
                self._json(400, {"error": "Geçersiz bot token biçimi"}); return
            if cid and not TG_CHAT_RE.match(cid):
                self._json(400, {"error": "Geçersiz chat_id biçimi"}); return
            if tok: self.store.set_setting("tg_token", tok)
            if cid: self.store.set_setting("tg_chat_id", cid)
            # Kaydedildi; hemen Telegram ile dene ki sorun varsa kullanıcı şimdi görsün
            res = {"ok": True}
            res.update(self._tg_check(send_test=True))
            self._json(200, res); return
        if path == "/api/telegram/send":
            self._send_telegram(body); return
        if path == "/api/context":
            # Android uygulaması: Wi-Fi adı + telefonun konumu (uygulama açıkken düzenli gönderilir)
            ssid = body.get("ssid")
            set_device_context(ssid=ssid if isinstance(ssid, str) else None, bssid=s("bssid", 17))
            loc = self._loc(body, "android")
            if loc:
                set_device_context(lat=loc["lat"], lng=loc["lng"], acc=loc.get("acc"), src="android")
                self.engine.on_new_location()
            self._json(200, {"ok": True}); return
        if path == "/api/update":
            up = self.updater
            if not up:
                self._json(400, {"error": "Güncelleme denetimi kapalı (--no-update)"}); return
            act = s("action", 16)
            if act == "auto":
                self.store.set_setting("upd_auto", "1" if body.get("auto") else "0")
            elif act == "check":
                up.check(auto_apply=False)
            elif act == "apply":
                ok, msg = up.apply()
                self._json(200 if ok else 409, {"ok": ok, "message": msg, **up.status()}); return
            else:
                self._json(400, {"error": "Bilinmeyen işlem"}); return
            self._json(200, {"ok": True, **up.status()}); return
        if path == "/api/wifiscan":
            # Android uygulaması: çevredeki Wi-Fi ağları (açılış taraması)
            loc = self._loc(body, "android")
            if loc:
                set_device_context(lat=loc["lat"], lng=loc["lng"], acc=loc.get("acc"), src="android")
            aps = normalize_aps(body.get("aps"))
            res = self.engine.record_wifi(aps, s("src", 16) or "android")
            self._json(200, {"ok": True, **res}); return
        if path == "/api/location":
            loc = self._loc(body, s("src", 16) or "browser")
            if not loc:
                self._json(400, {"error": "Geçersiz koordinat"}); return
            nid = body.get("network_id")
            if nid is None:
                set_device_context(lat=loc["lat"], lng=loc["lng"], acc=loc.get("acc"), src=loc["src"])
                nid = self.engine.current_network_id
                if not nid:
                    self._json(400, {"error": "Önce bir tarama yapın: bağlı olunan ağ henüz bilinmiyor."}); return
            try:
                nid = int(nid)
            except (TypeError, ValueError):
                self._json(400, {"error": "Geçersiz ağ"}); return
            manual = bool(body.get("manual"))
            ok = self.engine.apply_location(nid, loc, force=manual or bool(body.get("force")),
                                            src="manual" if manual else loc["src"])
            self._json(200, {"ok": True, "updated": ok, "network": self.store.network(nid)}); return
        if path == "/api/network":
            try:
                nid = int(body.get("id"))
            except (TypeError, ValueError):
                self._json(400, {"error": "Geçersiz ağ"}); return
            if not self.store.network(nid):
                self._json(404, {"error": "Ağ bulunamadı"}); return
            act = s("action", 16)
            if act == "rename":
                self.store.set_network_field(nid, "name", s("name", 48))
            elif act == "clear_location":
                self.store.set_network_location(nid, None, None, None, "", force=True)
            elif act == "delete":
                self.store.delete_network(nid)
                if self.engine.current_network_id == nid:
                    self.engine.set_current_network(None)
            elif act == "telegram":
                net = self.store.network(nid)
                cid = self.store.get_setting("tg_chat_id")
                if not (self.bot and self.bot.token and cid):
                    self._json(400, {"error": "Telegram ayarlı değil"}); return
                if net["lat"] is None:
                    self._json(400, {"error": "Bu ağın konumu yok"}); return
                net.update({k: v for k, v in next((x for x in self.store.networks() if x["id"] == nid), {}).items()
                            if k.startswith("devices_")})
                self.bot._venue(cid, net)
            else:
                self._json(400, {"error": "Bilinmeyen işlem"}); return
            self.bus.publish("networks", {"id": nid})
            self._json(200, {"ok": True, "network": self.store.network(nid)}); return
        if path == "/api/settings":
            if "geocode" in body:
                self.store.set_setting("geocode", "1" if body.get("geocode") else "0")
                if body.get("geocode"):
                    for n in self.store.networks():
                        if n["lat"] is not None and not n["address"]:
                            self.engine.geocoder.enqueue(n["id"])
            self._json(200, {"ok": True}); return
        if path.startswith("/api/term/"):
            self._term_post(path, body, s); return
        self._json(404, {"error": "not found"})

    def _term_post(self, path: str, body: dict, s):
        auth, mgr = self.term_auth, self.term_mgr
        if not (auth and mgr and mgr.available):
            self._json(400, {"ok": False, "error": "Terminal kullanılamıyor: " +
                             (mgr.reason if mgr else "kapalı")}); return
        if path == "/api/term/login":
            tok, err = auth.login(s("password", 256))
            if not tok:
                self._json(200, {"ok": False, "error": err}); return
            body_b = json.dumps({"ok": True}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body_b)))
            secure = "; Secure" if self.headers.get("X-Forwarded-Proto", "").lower() == "https" else ""
            self.send_header("Set-Cookie", f"{TERM_COOKIE}={tok}; Path=/; HttpOnly; SameSite=Strict; "
                                           f"Max-Age={TermAuth.SESSION_TTL}{secure}")
            self._sec_headers()
            self.end_headers()
            self.wfile.write(body_b)
            return
        if not self._term_ok():
            self._json(403, {"ok": False, "error": "terminal girişi gerekli"}); return
        if path == "/api/term/logout":
            auth.logout(self._term_cookie())
            self._json(200, {"ok": True}); return
        if path == "/api/term/new":
            try:
                t = mgr.create(body.get("cols", 80), body.get("rows", 24))
                self._json(200, {"ok": True, "id": t.id})
            except Exception as e:
                self._json(200, {"ok": False, "error": str(e)})
            return
        if path == "/api/term/kill":
            self._json(200, {"ok": mgr.kill(s("id", 16))}); return
        if path == "/api/term/password":
            if auth.managed:
                self._json(400, {"ok": False, "error": "Şifre Android uygulamasından değiştirilir"}); return
            old, new = s("old", 256), s("new", 256)
            if not auth.verify(old):
                self._json(400, {"ok": False, "error": "Mevcut şifre hatalı"}); return
            if len(new) < 8:
                self._json(400, {"ok": False, "error": "Yeni şifre en az 8 karakter olmalı"}); return
            auth.set_password(new)
            self._json(200, {"ok": True}); return
        self._json(404, {"error": "not found"})

    def _start_tunnel(self):
        if not self.supervisor:
            self._json(500, {"error": "Tünel denetleyicisi yok"}); return
        try:
            url = self.supervisor.resume()
            self._json(200, {"ok": True, "url": url})
        except Exception as e:
            self._json(500, {"error": str(e)})

    def _tg_check(self, send_test: bool) -> dict:
        """getMe + (isteğe bağlı) test mesajı. Tünel açıksa linki de gönderir."""
        token = self.store.get_setting("tg_token")
        chat_id = self.store.get_setting("tg_chat_id")
        if not token:
            return {"warn": "Bot token girilmedi."}
        try:
            bot = tg_test(token).get("result", {}).get("username")
        except Exception as e:
            return {"warn": f"Bot token doğrulanamadı: {e}"}
        out = {"bot": bot}
        if not chat_id:
            out["warn"] = "Chat ID girilmedi; mesaj gönderilemez."
            return out
        try:
            full = self.supervisor.full_url() if self.supervisor else None
            if full:
                tg_send_tunnel_link(token, chat_id, full)
            elif send_test:
                tg_send_message(token, chat_id, "✅ <b>LAN Radar</b> Telegram bağlantısı çalışıyor.")
            out["sent"] = True
        except Exception as e:
            out["warn"] = f"Mesaj gönderilemedi: {e}"
        return out

    @staticmethod
    def _loc(body: dict, src: str) -> dict | None:
        lat, lng = body.get("lat"), body.get("lng")
        if lat is None or not _valid_coord(lat, lng):
            return None
        acc = body.get("acc")
        try:
            acc = round(float(acc), 1) if acc not in (None, "") else None
        except (TypeError, ValueError):
            acc = None
        return {"lat": round(float(lat), 6), "lng": round(float(lng), 6), "acc": acc, "src": src}

    def _client_ip(self) -> str:
        ip = self.client_address[0]
        if ip in ("127.0.0.1", "::1"):        # cloudflared yerelden bağlanır; gerçek IP başlıkta
            ip = (self.headers.get("CF-Connecting-IP") or ip).strip()[:64]
        return ip

    _login_fail: dict = {}
    _login_lock = threading.Lock()

    def _panel_login(self):
        """Token'lı link yerine anahtarı elle yazarak giriş (IP başına deneme sınırı)."""
        ip, now = self._client_ip(), time.time()
        with self._login_lock:
            fails = [t for t in self._login_fail.get(ip, []) if now - t < 900]
            self._login_fail[ip] = fails
            if len(fails) >= 10:
                self._json(429, {"ok": False, "error": "Çok fazla hatalı deneme. 15 dakika sonra tekrar deneyin."})
                return
        try:
            length = min(int(self.headers.get("Content-Length", "0")), 4096)
            body = json.loads(self.rfile.read(length) or b"{}")
            cand = str(body.get("token", "")).strip()[:256] if isinstance(body, dict) else ""
        except ValueError:
            cand = ""
        if not self._token_eq(cand):
            with self._login_lock:
                self._login_fail.setdefault(ip, []).append(now)
            time.sleep(0.5)
            self._json(200, {"ok": False, "error": "Anahtar hatalı."}); return
        with self._login_lock:
            self._login_fail.pop(ip, None)
        body_b = b'{"ok": true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body_b)))
        self.send_header("Set-Cookie", self._panel_cookie())
        self._sec_headers()
        self.end_headers()
        self.wfile.write(body_b)

    def _panel_cookie(self) -> str:
        secure = "; Secure" if self.headers.get("X-Forwarded-Proto", "").lower() == "https" else ""
        # Lax: Telegram'dan açılan linkte de çerez sorunsuz yerleşir; POST'lar CSRF başlığıyla korunur
        return f"{COOKIE_NAME}={self.token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000{secure}"

    def _send_telegram(self, body: dict):
        token = self.store.get_setting("tg_token")
        chat_id = self.store.get_setting("tg_chat_id")
        if not token or not chat_id:
            self._json(400, {"error": "Telegram token/chat_id ayarlanmamış"}); return
        try:
            if body.get("test"):
                r = self._tg_check(send_test=True)
                if r.get("warn"):
                    self._json(200, {"ok": False, "error": r["warn"]}); return
                self._json(200, {"ok": True, "bot": r.get("bot"), "sent": r.get("sent")})
            else:
                full_url = self.supervisor.full_url() if self.supervisor else None
                if not full_url:
                    self._json(400, {"error": "Tünel henüz hazır değil"}); return
                tg_send_tunnel_link(token, chat_id, full_url)
                self._json(200, {"ok": True})
        except Exception as e:
            self._json(500, {"error": str(e)})

    def _send_event(self, event: str, data):
        payload = f"event: {event}\ndata: {json.dumps(data, default=str)}\n\n"
        self.wfile.write(payload.encode())
        self.wfile.flush()

    def _sse(self):
        q = self.bus.subscribe()
        if q is None:
            self._json(503, {"error": "too many listeners"}); return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        try:
            self._send_event("hello", {"ok": True})
            while True:
                try:
                    event, data = q.get(timeout=20)
                    self._send_event(event, data)
                except queue.Empty:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.bus.unsubscribe(q)

# ═══════════════════════════════════════════════════════════════════════
#  MAIN ENTRYPOINT (Web-First Daemon)
# ═══════════════════════════════════════════════════════════════════════
def run_selftest() -> int:
    print(f"🧪 LAN Radar v{__version__} Sistem Testi")
    print(f"   Python   : {platform.python_version()}")
    print(f"   Platform : {platform.system()} {platform.machine()} (Termux: {IN_TERMUX})")
    print(f"   Motor    : Zero-Subprocess Pure Asyncio (Signal 9 Korumalı)")
    print(f"   Yerel Ağ : {default_range()} (Gateway: {gateway_ip() or '—'})")
    assert parse_targets("192.168.1.0/30") == ["192.168.1.1", "192.168.1.2"]
    assert parse_ports("80,443,8000-8001") == [80, 443, 8000, 8001]
    assert "Raspberry" in oui_lookup("B8:27:EB:00:00:00")
    assert is_lan_ip("192.168.1.5") and is_lan_ip("10.0.0.1") and not is_lan_ip("8.8.8.8")
    try:
        ensure_lan_targets(["8.8.8.8"])
        raise AssertionError("internet hedefi kabul edildi")
    except ValueError:
        pass
    assert tg_esc("a_b*<c>") == "a_b*&lt;c&gt;"
    print("✅ Tüm çekirdek kontroller başarılı!\n")
    return 0

_RUNTIME: dict = {}            # çalışan sunucu bileşenleri (Android'den durdurmak için)

def shutdown():
    """Tüneli, terminal oturumlarını ve web sunucusunu kapatır (Android servisi durdururken çağırır)."""
    sup = _RUNTIME.get("supervisor")
    if sup:
        sup.pause()
    mgr = _RUNTIME.get("term_mgr")
    if mgr:
        mgr.kill_all()
    srv = _RUNTIME.get("server")
    if srv:
        threading.Thread(target=srv.shutdown, daemon=True).start()

def set_network_lan(ok: bool):
    """Android: Wi-Fi/Ethernet bağlıysa True. Mobil veride otomatik tarama yapılmaz
    (operatör ağındaki yabancı cihazları taramamak için)."""
    global NET_LAN_OK
    NET_LAN_OK = bool(ok)

def set_network_info(ssid: str, bssid: str = ""):
    """Android servisi: bağlı Wi-Fi adı (konum izni yoksa boş gelir)."""
    if clean_ssid(ssid):
        set_device_context(ssid=ssid, bssid=bssid)

def set_device_location(lat: float, lng: float, acc: float | None = None, src: str = "android"):
    """Android servisi: telefonun konumu. Bağlı olunan ağa (daha isabetliyse) yazılır."""
    if set_device_context(lat=lat, lng=lng, acc=acc, src=src):
        eng = _RUNTIME.get("engine")
        if eng:
            eng.on_new_location()

def android_start(home: str, cloudflared: str, token: str, term_password: str, port: int = 8770):
    """Android uygulamasının (Chaquopy) giriş noktası. main() döndüğünde sunucu kapanmıştır."""
    os.environ["LANRADAR_ANDROID"] = "1"
    os.environ["HOME"] = os.path.join(home, "home")
    os.makedirs(os.environ["HOME"], exist_ok=True)
    global APP_HOME, CACHE, DB_PATH, CLOUDFLARED_DIR, IN_ANDROID_APP
    IN_ANDROID_APP = True
    APP_HOME = Path(home)
    CACHE = APP_HOME / "oui_cache.json"
    DB_PATH = APP_HOME / "inventory.db"
    CLOUDFLARED_DIR = APP_HOME / "bin"
    Store.__init__.__defaults__ = (DB_PATH,)
    try:
        _DB.update(json.loads(CACHE.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        pass
    os.environ["CLOUDFLARED_PATH"] = cloudflared
    # Terminalde "cloudflared" komutu da çalışsın
    CLOUDFLARED_DIR.mkdir(parents=True, exist_ok=True)
    link = CLOUDFLARED_DIR / "cloudflared"
    try:
        if os.path.islink(link) or link.exists():
            if os.readlink(link) != cloudflared:
                link.unlink()
        if not link.exists():
            os.symlink(cloudflared, link)
    except OSError:
        pass
    _android_ca_bundle()
    return main(["--host", "0.0.0.0", "--port", str(port), "--token", token,
                 "--term-password", term_password])

def _android_ca_bundle():
    """Gömülü Python Android'in kök sertifikalarını kendiliğinden bulamaz; HTTPS (Telegram,
    GitHub, IEEE) 'CERTIFICATE_VERIFY_FAILED' verir. Sistem sertifikalarından tek bir PEM
    dosyası oluşturup SSL_CERT_FILE ile tüm ssl bağlamlarına tanıtır."""
    if ssl.create_default_context().cert_store_stats().get("x509_ca", 0) > 0:
        return                                   # zaten sertifika bulunuyor
    dirs = ["/apex/com.android.conscrypt/cacerts",   # Android 14+
            "/system/etc/security/cacerts"]
    pems, seen = [], set()
    for d in dirs:
        try:
            names = sorted(os.listdir(d))
        except OSError:
            continue
        for n in names:
            if n in seen:
                continue
            try:
                txt = Path(d, n).read_text(encoding="ascii", errors="ignore")
            except OSError:
                continue
            a, b = txt.find("-----BEGIN CERTIFICATE-----"), txt.find("-----END CERTIFICATE-----")
            if a >= 0 and b > a:
                seen.add(n)
                pems.append(txt[a:b + 25])
    if not pems:
        print("⚠️ Android sertifika deposu okunamadı; HTTPS istekleri başarısız olabilir.", file=sys.stderr)
        return
    bundle = APP_HOME / "cacert.pem"
    tmp = bundle.with_suffix(".tmp")
    tmp.write_text("\n".join(pems) + "\n", encoding="ascii")
    os.replace(tmp, bundle)
    os.environ["SSL_CERT_FILE"] = str(bundle)
    n = ssl.create_default_context().cert_store_stats().get("x509_ca", 0)
    print(f"🔐 HTTPS: {len(pems)} sistem sertifikası yüklendi (aktif: {n}).", file=sys.stderr)

def main(argv=None):
    # Windows konsolunda emoji yüzünden UnicodeEncodeError ile çökmesin
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    p = argparse.ArgumentParser(
        prog="lanradar",
        description=f"🛰️ LAN Radar v{__version__} — Web-First Ağ Keşif ve İzleme Sunucusu"
    )
    p.add_argument("--host", default="127.0.0.1", help="Dinlenecek IP (varsayılan: 127.0.0.1, tüm ağ için 0.0.0.0)")
    p.add_argument("--port", type=int, default=8770, help="Web arayüzü portu (varsayılan: 8770)")
    p.add_argument("--token", default=None, help="Erişim güvenlik anahtarı (verilmezse rastgele üretilir)")
    p.add_argument("--term-password", default=None,
                   help="Web terminali şifresi (verilmezse ilk açılışta rastgele üretilip gösterilir)")
    p.add_argument("--no-terminal", action="store_true", help="Web terminalini tamamen kapat")
    p.add_argument("--no-auto-scan", action="store_true", help="Açılışta otomatik ilk taramayı başlatma")
    p.add_argument("--no-update", action="store_true", help="GitHub'dan güncelleme denetimini kapat")
    p.add_argument("--tunnel", action="store_true", help="(Eski seçenek) Tünel artık her zaman otomatik başlar")
    p.add_argument("--selftest", action="store_true", help="Sistem doğrulama testini çalıştır ve çık")
    args = p.parse_args(argv)

    if args.selftest:
        return run_selftest()

    # Tünel her zaman açık olduğu için token her zaman zorunlu.
    token = args.token or secrets.token_urlsafe(24)
    if len(token) < 16:
        print("⚠️  --token en az 16 karakter olmalı; rastgele güçlü bir token üretildi.")
        token = secrets.token_urlsafe(24)
    if args.term_password is not None and len(args.term_password) < 8:
        print("⚠️  --term-password en az 8 karakter olmalı.")
        return 2

    store = Store()
    try:
        os.chmod(DB_PATH, 0o600)             # Telegram bot token'ı burada saklanıyor
    except OSError:
        pass
    bus = EventBus()
    engine = RadarEngine(store, bus)

    term_mgr = TermManager(enabled=not args.no_terminal)
    term_auth = TermAuth(store, args.term_password) if term_mgr.available else None

    allowed = {args.host.lower(), socket.gethostname().lower(), socket.gethostname().lower() + ".local"}
    handler = type("H", (RadarHandler,), {
        "engine": engine, "bus": bus, "store": store,
        "token": token, "supervisor": None, "allowed_hosts": allowed,
        "term_auth": term_auth, "term_mgr": term_mgr,
    })

    try:
        server = ThreadingHTTPServer((args.host, args.port), handler)
    except OSError:
        server = ThreadingHTTPServer((args.host, 0), handler)
    server.daemon_threads = True

    actual_port = server.server_address[1]
    try:                                     # Android arayüzü gerçek portu buradan okur
        APP_HOME.mkdir(parents=True, exist_ok=True)
        (APP_HOME / "server.json").write_text(json.dumps({"port": actual_port}), encoding="utf-8")
    except OSError:
        pass
    shown_host = "127.0.0.1" if args.host == "0.0.0.0" else args.host
    base_url = f"http://{shown_host}:{actual_port}/?token={token}"

    print("=" * 60)
    print(f"🛰️  LAN Radar v{__version__} Başlatıldı (Web-First Mod)")
    print(f"🌐 Web Panosu : {base_url}")
    if args.host == "0.0.0.0" and local_ip() != "127.0.0.1":
        print(f"📱 Ağ Erişimi : http://{local_ip()}:{actual_port}/?token={token}")
    print(f"📡 Hedef Ağ   : {default_range()} (Gateway: {gateway_ip() or '—'})")
    print(f"☁️  Tünel      : Cloudflare tüneli otomatik başlatılıyor…")
    if term_mgr.available:
        print(f"💻 Terminal   : {base_url.split('?')[0]}terminal  (kabuk: {term_mgr.shell()})")
        if term_auth and term_auth.generated:
            print(f"🔑 Terminal şifresi (YALNIZCA BU SEFER gösterilir): {term_auth.generated}")
            print("   Değiştirmek için: lanradar --term-password YENI_SIFRE")
    else:
        print(f"💻 Terminal   : kapalı ({term_mgr.reason})")
    print("=" * 60)
    print("Linki tarayıcıda bir kez açmanız yeterli (token çereze kaydedilir). Çıkış: Ctrl+C\n")

    supervisor = TunnelSupervisor(actual_port, store, engine, bus, token)
    handler.supervisor = supervisor
    bot = TelegramBot(store, engine, token)
    bot.supervisor = supervisor
    bot.term_available = term_mgr.available
    handler.bot = bot
    updater = None
    if not args.no_update:
        updater = Updater(store, engine)
        updater.term_mgr = term_mgr
        updater.notify = bot.on_update
        bot.updater = updater
        handler.updater = updater
    _RUNTIME.update(server=server, supervisor=supervisor, term_mgr=term_mgr, engine=engine, bot=bot,
                    updater=updater)
    supervisor.start()
    bot.start()
    if updater:
        updater.start()

    if not args.no_auto_scan:
        try:
            engine.trigger_scan(notify_telegram_on_diff=engine.watchdog_enabled)
        except ValueError as e:
            print(f"⚠️  İlk tarama başlatılamadı: {e}")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n🛑 LAN Radar kapatılıyor...")
    finally:
        supervisor.pause()
        term_mgr.kill_all()
        server.server_close()
        _RUNTIME.clear()
    return 0

if __name__ == "__main__":
    sys.exit(main())
