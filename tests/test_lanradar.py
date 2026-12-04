"""LAN Radar testleri — ağ bağlantısı ve gerçek Telegram gerektirmez.

Çalıştırma:  python -m unittest discover -s tests -v
"""
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("LANRADAR_HOME", tempfile.mkdtemp(prefix="lanradar-test-"))
import lanradar as L  # noqa: E402


def dev(ip, mac="", **kw):
    d = {"ip": ip, "mac": mac, "hostname": "", "vendor": "", "type": "unknown", "ports": [], "banner": {}}
    d.update(kw)
    return d


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.s = L.Store(Path(self.tmp.name) / "t.db")

    def tearDown(self):
        self.s.db.close()
        self.tmp.cleanup()

    def test_match_network_upgrades_fields(self):
        a = self.s.match_network({"subnet": "192.168.1.0/24", "gw_ip": "192.168.1.1"})
        b = self.s.match_network({"subnet": "192.168.1.0/24", "gw_ip": "192.168.1.1",
                                  "gw_mac": "aa:bb:cc:00:00:01", "ssid": "Ev"})
        self.assertEqual(a, b, "aynı ağ, sonradan gelen MAC/SSID ile güncellenmeli")
        n = self.s.network(a)
        self.assertEqual((n["ssid"], n["gw_mac"], n["label"]), ("Ev", "AA:BB:CC:00:00:01", "Ev"))
        # Aynı alt ağ, farklı ağ geçidi MAC'i → başka bir yer (ör. iş yeri)
        c = self.s.match_network({"subnet": "192.168.1.0/24", "gw_mac": "11:22:33:44:55:66", "ssid": "Ofis"})
        self.assertNotEqual(a, c)
        # Ofis tekrar görüldüğünde MAC ile bulunur
        self.assertEqual(c, self.s.match_network({"subnet": "192.168.1.0/24", "gw_mac": "11:22:33:44:55:66"}))

    def test_location_rules(self):
        nid = self.s.match_network({"subnet": "10.0.0.0/24"})
        self.assertTrue(self.s.set_network_location(nid, 41.0, 29.0, 50, "android"))
        self.assertFalse(self.s.set_network_location(nid, 41.1, 29.1, 80, "android"), "daha kötü isabet yazılmamalı")
        self.assertTrue(self.s.set_network_location(nid, 41.01, 29.01, 10, "android"))
        self.assertTrue(self.s.set_network_location(nid, 41.02, 29.02, None, "manual", force=True))
        self.assertFalse(self.s.set_network_location(nid, 41.03, 29.03, 1, "android"), "elle konum korunmalı")
        n = self.s.network(nid)
        self.assertEqual((n["lat"], n["loc_src"]), (41.02, "manual"))
        self.s.set_network_location(nid, None, None, None, "", force=True)
        self.assertIsNone(self.s.network(nid)["lat"])

    def test_gone_only_for_same_network(self):
        home = self.s.match_network({"subnet": "192.168.1.0/24", "gw_mac": "AA:00:00:00:00:01"})
        work = self.s.match_network({"subnet": "192.168.1.0/24", "gw_mac": "BB:00:00:00:00:02"})
        scope = {f"192.168.1.{i}" for i in range(1, 255)}
        self.s.upsert_scan([dev("192.168.1.10", "AA:00:00:00:00:10")], scope=scope, network_id=home,
                           loc={"lat": 41.0, "lng": 29.0, "acc": 20})
        diff = self.s.upsert_scan([dev("192.168.1.20", "BB:00:00:00:00:20")], scope=scope, network_id=work)
        self.assertEqual(diff["gone"], [], "evdeki cihaz iş yerinde 'ayrıldı' sayılmamalı")
        devs = {d["ip"]: d for d in self.s.devices()}
        self.assertEqual(devs["192.168.1.10"]["online"], 0)
        self.assertEqual(devs["192.168.1.20"]["network_id"], work)
        diff = self.s.upsert_scan([], scope=scope, network_id=work)
        self.assertEqual([d["ip"] for d in diff["gone"]], ["192.168.1.20"])
        nets = {n["id"]: n for n in self.s.networks()}
        self.assertEqual(nets[work]["scan_count"], 2)
        self.assertEqual(len(self.s.scan_points()), 1)


class FakeTelegram:
    """_tg_call yerine geçer: gönderilenleri kaydeder, getUpdates kuyruğunu döndürür."""
    def __init__(self):
        self.calls = []
        self.updates = []
        self.lock = threading.Lock()

    def __call__(self, token, method, payload, timeout=15, files=None):
        with self.lock:
            self.calls.append((method, payload))
        if method == "getUpdates":
            with self.lock:
                ups, self.updates = self.updates, []
            if not ups:
                time.sleep(0.05)
            return {"ok": True, "result": ups}
        if method == "getMe":
            return {"ok": True, "result": {"username": "test_bot"}}
        if method == "sendMessage":
            return {"ok": True, "result": {"message_id": len(self.calls)}}
        return {"ok": True, "result": True}

    def sent(self, method=None):
        with self.lock:
            return [p for m, p in self.calls if method is None or m == method]


class BotTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = L.Store(Path(self.tmp.name) / "b.db")
        self.store.set_setting("tg_token", "123456:" + "A" * 35)
        self.store.set_setting("tg_chat_id", "42")
        self.store.set_setting("geocode", "0")          # testte Nominatim'e istek atılmasın
        self.bus = L.EventBus()
        self.engine = L.RadarEngine(self.store, self.bus)
        self.fake = FakeTelegram()
        self._orig = L._tg_call
        L._tg_call = self.fake
        self.bot = L.TelegramBot(self.store, self.engine, "panel-token-xyz")
        self.bot.token = "123456:" + "A" * 35
        nid = self.store.match_network({"subnet": "192.168.5.0/24", "ssid": "Ev Wi-Fi"})
        self.engine.set_current_network(nid)
        self.store.upsert_scan([dev("192.168.5.10", "AA:BB:CC:DD:EE:01", vendor="TestCo")], network_id=nid)
        self.nid = nid
        self.uid = 0

    def tearDown(self):
        L._tg_call = self._orig
        self.store.db.close()
        self.tmp.cleanup()

    def msg(self, text=None, chat=42, **extra):
        self.uid += 1
        m = {"message_id": self.uid, "date": int(time.time()), "chat": {"id": chat}}
        if text is not None:
            m["text"] = text
        m.update(extra)
        self.bot._handle({"update_id": self.uid, "message": m})

    def cb(self, data, chat=42):
        self.uid += 1
        self.bot._handle({"update_id": self.uid, "callback_query": {
            "id": str(self.uid), "data": data, "message": {"message_id": 7, "chat": {"id": chat}}}})

    def last_text(self):
        msgs = [p for m, p in self.fake.calls if m in ("sendMessage", "editMessageText")]
        return msgs[-1]

    def test_unauthorized_chat_is_ignored(self):
        self.msg("/menu", chat=999)
        self.assertEqual(self.fake.sent("sendMessage"), [], "yabancı sohbete yanıt verilmemeli")
        self.cb("w:1", chat=999)
        self.assertFalse(self.engine.watchdog_enabled, "yabancı sohbet ayar değiştirememeli")

    def test_chat_id_hint_when_not_configured(self):
        self.store.set_setting("tg_chat_id", "")
        self.msg("/start", chat=555)
        self.assertIn("555", self.fake.sent("sendMessage")[-1]["text"])

    def test_main_menu_and_views(self):
        self.msg("/menu")
        p = self.last_text()
        self.assertIn("Kontrol Merkezi", p["text"])
        self.assertIn("Ev Wi-Fi", p["text"])
        datas = [b.get("callback_data") for row in p["reply_markup"]["inline_keyboard"] for b in row]
        for d in ("sc", "dl:0:1", "nl:0", "w", "t", "st", "se"):
            self.assertIn(d, datas)
        for d in ("sc", "dl:0:1", "dl:0:0", "nl:0", f"nv:{self.nid}", "w", "t", "st", "se", "h"):
            self.cb(d)
            p = self.last_text()
            self.assertTrue(p["text"])
            for row in p["reply_markup"]["inline_keyboard"]:
                for b in row:
                    self.assertLessEqual(len(b.get("callback_data", "").encode()), 64)

    def test_device_card_alias_and_note(self):
        self.cb("dv:AA:BB:CC:DD:EE:01")
        self.assertIn("192.168.5.10", self.last_text()["text"])
        self.cb("da:AA:BB:CC:DD:EE:01")
        self.msg("Salon <TV>")
        self.assertEqual(self.store.devices()[0]["alias"], "Salon <TV>")
        self.assertIn("Salon &lt;TV&gt;", self.last_text()["text"], "HTML kaçışlanmalı")
        self.cb("dn:AA:BB:CC:DD:EE:01")
        self.msg("Çocuk odası")
        self.assertEqual(self.store.devices()[0]["notes"], "Çocuk odası")

    def test_watchdog_toggle(self):
        self.cb("w:1")
        self.assertTrue(self.engine.watchdog_enabled)
        self.cb("w:900")
        self.assertEqual(self.engine.watchdog_interval, 900)
        self.cb("w:0")
        self.assertFalse(self.engine.watchdog_enabled)

    def test_location_message_assigns_network(self):
        self.msg(location={"latitude": 41.0082, "longitude": 28.9784, "horizontal_accuracy": 15})
        kb = self.fake.sent("sendMessage")[-1]["reply_markup"]["inline_keyboard"]
        self.assertEqual(kb[0][0]["callback_data"], f"lc:{self.nid}")
        self.cb(f"lc:{self.nid}")
        n = self.store.network(self.nid)
        self.assertEqual((n["lat"], n["lng"], n["loc_src"]), (41.0082, 28.9784, "manual"))
        self.cb(f"ns:{self.nid}")
        venue = self.fake.sent("sendVenue")[-1]
        self.assertEqual((venue["latitude"], venue["longitude"]), (41.0082, 28.9784))

    def test_buradayim_flow(self):
        self.cb(f"nh:{self.nid}")
        self.assertTrue(self.fake.sent("sendMessage")[-1]["reply_markup"]["keyboard"][0][0]["request_location"])
        self.msg(location={"latitude": 40.0, "longitude": 30.0})
        self.assertEqual(self.store.network(self.nid)["lat"], 40.0)

    def test_rename_network(self):
        self.cb(f"nr:{self.nid}")
        self.msg("Yazlık")
        self.assertEqual(self.store.network(self.nid)["label"], "Yazlık")

    def test_scan_result_edits_message(self):
        self.bot.scan_msgs.append((42, 99))
        net = self.store.network(self.nid)
        self.bot._on_scan({"ok": True, "stats": {"hosts_up": 3, "scanned": 254, "duration": 4.2},
                           "diff": {"new": [dev("192.168.5.77")], "gone": []}, "network": net})
        p = self.fake.sent("editMessageText")[-1]
        self.assertEqual(p["message_id"], 99)
        self.assertIn("Tarama tamamlandı", p["text"])
        self.assertIn("192.168.5.77", p["text"])

    def test_old_updates_are_skipped(self):
        self.uid += 1
        self.bot._handle({"update_id": self.uid, "message": {"message_id": 1, "date": int(time.time()) - 3600,
                                                             "chat": {"id": 42}, "text": "/menu"}})
        self.assertEqual(self.fake.sent("sendMessage"), [])

    def test_no_shell_command(self):
        self.msg("/sh id")
        self.assertIn("Bilinmeyen komut", self.last_text()["text"])

    def test_wifi_view(self):
        self.msg("/wifi")
        self.assertIn("Henüz Wi-Fi taraması yok", self.last_text()["text"])
        self.engine.record_wifi(L.normalize_aps(SAMPLE_APS), "android")
        self.cb("wf")
        t = self.last_text()["text"]
        self.assertIn("Komsu_Acik", t)
        self.assertIn("(gizli ağ)", t)
        self.assertLess(t.index("Ev"), t.index("Komsu_Acik"), "güçlü sinyal önce gelmeli")

    def test_export_sends_document(self):
        self.cb("se:csv")
        files = [c for c in self.fake.calls if c[0] == "sendDocument"]
        self.assertTrue(files)


class HttpTests(unittest.TestCase):
    """Gerçek HTTP sunucusu (tünel ve Telegram olmadan) ile yeni uç noktalar."""
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        store = L.Store(Path(cls.tmp.name) / "h.db")
        store.set_setting("geocode", "0")
        bus = L.EventBus()
        engine = L.RadarEngine(store, bus)
        nid = store.match_network({"subnet": "192.168.9.0/24", "ssid": "Test"})
        engine.set_current_network(nid)
        cls.nid, cls.store = nid, store
        H = type("H", (L.RadarHandler,), {"engine": engine, "bus": bus, "store": store, "token": "T" * 24,
                                          "supervisor": None, "allowed_hosts": {"127.0.0.1"},
                                          "term_auth": None, "term_mgr": None, "bot": None})
        cls.srv = L.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.store.db.close()
        cls.tmp.cleanup()

    def req(self, path, body=None, auth=True):
        h = {"X-Radar-Token": "T" * 24} if auth else {}
        if body is not None:
            h.update({"Content-Type": "application/json", "X-Requested-With": "lanradar"})
        r = urllib.request.Request(self.base + path, data=None if body is None else json.dumps(body).encode(), headers=h)
        try:
            with urllib.request.urlopen(r) as x:
                return x.status, json.loads(x.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    def test_requires_auth(self):
        self.assertEqual(self.req("/api/networks", auth=False)[0], 401)
        self.assertEqual(self.req("/api/location", {"lat": 1, "lng": 1}, auth=False)[0], 401)

    def test_location_and_network_flow(self):
        code, d = self.req("/api/location", {"lat": 41.05, "lng": 29.01, "acc": 12})
        self.assertEqual(code, 200)
        self.assertEqual(d["network"]["lat"], 41.05)
        self.assertEqual(self.req("/api/location", {"lat": 999, "lng": 0})[0], 400)
        code, d = self.req("/api/network", {"id": self.nid, "action": "rename", "name": "Ofis"})
        self.assertEqual(d["network"]["label"], "Ofis")
        code, d = self.req("/api/networks")
        self.assertEqual(d["current"], self.nid)
        self.assertEqual(d["networks"][0]["label"], "Ofis")
        code, d = self.req("/api/context", {"ssid": "\"Ofis-5G\"", "bssid": "02:00:00:00:00:00",
                                            "lat": 41.06, "lng": 29.02, "acc": 5})
        self.assertEqual(code, 200)
        self.assertEqual(L.wifi_info()[0], "Ofis-5G")
        self.assertEqual(self.req("/api/network", {"id": 9999, "action": "rename"})[0], 404)

    def test_wifiscan_endpoint(self):
        code, d = self.req("/api/wifiscan", {"aps": SAMPLE_APS, "lat": 41.1, "lng": 29.1, "acc": 9})
        self.assertEqual((code, d["count"], d["located"]), (200, 3, True))
        code, d = self.req("/api/aps")
        self.assertEqual(code, 200)
        ev = next(a for a in d["aps"] if a["ssid"] == "Ev")
        self.assertEqual((ev["lat"], ev["security"]), (41.1, "WPA2"))
        self.assertIn("vendor", ev)
        self.assertEqual(d["last"]["count"], 3)
        self.assertEqual(self.req("/api/aps", auth=False)[0], 401)

    def test_static_leaflet(self):
        with urllib.request.urlopen(self.base + "/static/leaflet.js") as r:
            self.assertIn(b"Leaflet 1.9.4", r.read(200))


SAMPLE_APS = [
    {"ssid": "Ev", "bssid": "aa:bb:cc:00:00:01", "level": -48, "freq": 5180,
     "capabilities": "[WPA2-PSK-CCMP][RSN-PSK-CCMP][ESS]", "width": 80},
    {"ssid": "Komsu_Acik", "bssid": "aa:bb:cc:00:00:02", "level": -81, "freq": 2437, "capabilities": "[ESS]"},
    {"ssid": "", "bssid": "aa:bb:cc:00:00:03", "level": -70, "freq": 2412, "capabilities": "[RSN-SAE-CCMP][ESS]"},
    {"ssid": "gecersiz", "bssid": "02:00:00:00:00:00", "level": -50, "freq": 2412},
    {"ssid": "Ev", "bssid": "AA:BB:CC:00:00:01", "level": -60, "freq": 5180, "capabilities": "[RSN-PSK]"},
]


class WifiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.s = L.Store(Path(self.tmp.name) / "w.db")

    def tearDown(self):
        self.s.db.close()
        self.tmp.cleanup()

    def test_normalize(self):
        aps = {a["bssid"]: a for a in L.normalize_aps(SAMPLE_APS)}
        self.assertEqual(len(aps), 3, "geçersiz BSSID atılmalı, tekrar eden BSSID tekilleşmeli")
        ev = aps["AA:BB:CC:00:00:01"]
        self.assertEqual((ev["level"], ev["channel"], ev["security"], ev["width"]), (-48, 36, "WPA2", 80))
        self.assertEqual(aps["AA:BB:CC:00:00:02"]["security"], "Açık")
        self.assertEqual(aps["AA:BB:CC:00:00:02"]["channel"], 6)
        self.assertEqual(aps["AA:BB:CC:00:00:03"]["security"], "WPA3")
        # Termux biçimi
        t = L.normalize_aps([{"bssid": "11:22:33:44:55:66", "frequency_mhz": 2462, "rssi": -55, "ssid": "X",
                              "channel_bandwidth_mhz": "20"}])
        self.assertEqual((t[0]["channel"], t[0]["level"], t[0]["width"], t[0]["security"]), (11, -55, 20, "?"))
        self.assertEqual(L.normalize_aps("çöp"), [])

    def test_record_keeps_strongest_location(self):
        aps = L.normalize_aps(SAMPLE_APS[:2])
        r = self.s.record_aps(aps, {"lat": 41.0, "lng": 29.0, "acc": 10}, "android")
        self.assertEqual((r["count"], r["new"]), (2, 2))
        weaker = [dict(aps[0], level=-75)]
        self.s.record_aps(weaker, {"lat": 41.5, "lng": 29.5, "acc": 10}, "android")
        a = {x["bssid"]: x for x in self.s.aps()}["AA:BB:CC:00:00:01"]
        self.assertEqual((a["lat"], a["best_level"], a["last_level"], a["seen_count"]), (41.0, -48, -75, 2))
        stronger = [dict(aps[0], level=-40)]
        self.s.record_aps(stronger, {"lat": 41.2, "lng": 29.2}, "android")
        a = {x["bssid"]: x for x in self.s.aps()}["AA:BB:CC:00:00:01"]
        self.assertEqual((a["lat"], a["best_level"]), (41.2, -40))
        self.s.record_aps(L.normalize_aps(SAMPLE_APS[2:3]), None, "termux")
        self.assertEqual(self.s.last_wifi_scan()["count"], 1)


def fake_release(version, files=None, assets=()):
    """GitHub 'releases/latest' yanıtı + isteğe bağlı sürüm arşivi (tar.gz) döndüren sahte urlopen."""
    import io as _io
    import tarfile as _tar
    buf = _io.BytesIO()
    with _tar.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in (files or {}).items():
            ti = _tar.TarInfo("yuzay26-del-lanradar-abc123/" + name)
            ti.size = len(data)
            tf.addfile(ti, _io.BytesIO(data))
    rel = {"tag_name": "v" + version, "body": "Yenilikler", "html_url": "https://github.com/x/y/releases/v" + version,
           "tarball_url": "https://api.github.com/tarball", "published_at": "2026-12-04T00:00:00Z",
           "assets": [{"name": n, "browser_download_url": "https://github.com/x/y/releases/download/" + n} for n in assets]}

    class Resp(_io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def urlopen(req, timeout=None):
        url = req.full_url if hasattr(req, "full_url") else req
        return Resp(buf.getvalue() if "tarball" in url else json.dumps(rel).encode())
    return urlopen


class UpdaterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = L.Store(Path(self.tmp.name) / "u.db")
        self.engine = L.RadarEngine(self.store, L.EventBus())
        self.up = L.Updater(self.store, self.engine)
        self.events = []
        self.up.notify = lambda kind, data: self.events.append(kind)
        self._orig = (L.urllib.request.urlopen, L.APP_DIR, L.restart_self, L.IN_ANDROID_APP)
        self.restarted = []
        L.restart_self = lambda: self.restarted.append(1)

    def tearDown(self):
        L.urllib.request.urlopen, L.APP_DIR, L.restart_self, L.IN_ANDROID_APP = self._orig
        self.store.db.close()
        self.tmp.cleanup()

    def test_vtuple(self):
        self.assertGreater(L.vtuple("3.10.0"), L.vtuple("3.9.9"))
        self.assertEqual(L.vtuple("v3.4"), (3, 4, 0))
        self.assertEqual(L.vtuple("3.4.0-beta"), (3, 4, 0))

    def test_check_newer_announces_once(self):
        L.urllib.request.urlopen = fake_release("99.0.0", assets=["LanRadar-99.0.0-arm64.apk"])
        s = self.up.check(auto_apply=False)
        self.assertTrue(s["newer"])
        self.assertEqual(s["latest"], "99.0.0")
        self.assertIn("LanRadar-99.0.0-arm64.apk", s["assets"])
        self.up.check(auto_apply=False)
        self.assertEqual(self.events, ["announce"], "aynı sürüm bir kez duyurulmalı")

    def test_check_same_version(self):
        L.urllib.request.urlopen = fake_release(L.__version__)
        self.assertFalse(self.up.check()["newer"])
        self.assertEqual(self.events, [])

    def test_apk_mode_never_self_updates(self):
        L.IN_ANDROID_APP = True
        L.urllib.request.urlopen = fake_release("99.0.0")
        self.up.check(auto_apply=True)
        ok, msg = self.up.apply(force=True)
        self.assertFalse(ok)
        self.assertEqual(self.restarted, [])

    def _app_dir(self):
        d = Path(self.tmp.name) / "app"
        (d / "lanradar_static").mkdir(parents=True)
        (d / "lanradar.py").write_text("__version__ = 'eski'\n", encoding="utf-8")
        (d / "lanradar_static" / "a.js").write_text("eski", encoding="utf-8")
        L.APP_DIR = d
        return d

    def test_files_update_applies_and_restarts(self):
        d = self._app_dir()
        L.urllib.request.urlopen = fake_release("99.0.0", files={
            "lanradar.py": b"__version__ = 'yeni'\n", "lanradar_static/a.js": b"yeni",
            "scripts/install-termux.sh": b"#!/bin/sh\n", "android/zararsiz.txt": b"x"})
        self.up._selftest = lambda: (True, "")
        self.up.check()
        ok, msg = self.up.apply()
        self.assertTrue(ok, msg)
        self.assertIn("yeni", (d / "lanradar.py").read_text(encoding="utf-8"))
        self.assertEqual((d / "lanradar_static" / "a.js").read_text(encoding="utf-8"), "yeni")
        self.assertFalse((d / "android").exists(), "yalnızca betik, statik dosyalar ve scripts/ güncellenmeli")
        self.assertEqual(self.restarted, [1])
        self.assertIn("done", self.events)

    def test_files_update_rolls_back_on_failed_selftest(self):
        d = self._app_dir()
        L.urllib.request.urlopen = fake_release("99.0.0", files={"lanradar.py": b"__version__ = 'bozuk'\n",
                                                                 "lanradar_static/a.js": b"yeni"})
        self.up._selftest = lambda: (False, "AssertionError")
        self.up.check()
        ok, msg = self.up.apply()
        self.assertFalse(ok)
        self.assertIn("eski", (d / "lanradar.py").read_text(encoding="utf-8"))
        self.assertEqual((d / "lanradar_static" / "a.js").read_text(encoding="utf-8"), "eski")
        self.assertEqual(self.restarted, [])
        self.assertIn("failed", self.events)

    def test_syntax_error_rejected_before_writing(self):
        d = self._app_dir()
        L.urllib.request.urlopen = fake_release("99.0.0", files={"lanradar.py": b"def (:\n"})
        self.up.check()
        ok, _ = self.up.apply()
        self.assertFalse(ok)
        self.assertIn("eski", (d / "lanradar.py").read_text(encoding="utf-8"))

    def test_postponed_while_scanning(self):
        L.urllib.request.urlopen = fake_release("99.0.0")
        self.up.check(auto_apply=False)
        self.engine.is_scanning = True
        ok, why = self.up.apply()
        self.assertFalse(ok)
        self.assertIn("tarama", why)


class HelperTests(unittest.TestCase):
    def test_ssid_cleanup(self):
        self.assertEqual(L.clean_ssid('"Ev"'), "Ev")
        self.assertEqual(L.clean_ssid("<unknown ssid>"), "")

    def test_coords(self):
        self.assertTrue(L._valid_coord(41, 29))
        self.assertFalse(L._valid_coord(0, 0))
        self.assertFalse(L._valid_coord("x", 1))
        self.assertFalse(L._valid_coord(91, 0))

    def test_geocoder_format(self):
        s = L.Geocoder.format({"address": {"road": "Bağdat Caddesi", "house_number": "5",
                                           "suburb": "Caddebostan", "town": "Kadıköy", "province": "İstanbul"}})
        self.assertEqual(s, "Caddebostan, Bağdat Caddesi 5, Kadıköy, İstanbul")

    def test_selftest(self):
        self.assertEqual(L.run_selftest(), 0)


if __name__ == "__main__":
    unittest.main()
