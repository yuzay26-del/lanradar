package com.lanradar.app;

import android.Manifest;
import android.annotation.SuppressLint;
import android.content.Context;
import android.content.pm.PackageManager;
import android.location.Location;
import android.location.LocationManager;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.CancellationSignal;
import android.os.Looper;
import android.util.Log;

import org.json.JSONObject;

import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Telefonun o anki Wi-Fi adını (SSID) ve konumunu okuyup yerel LAN Radar sunucusuna gönderir.
 * Sunucu bu bilgiyi tarama yapılan ağa iliştirir (haritadaki iğneler).
 */
final class DeviceContext {
    private static final String TAG = "LanRadar";
    private DeviceContext() {}

    static boolean hasLocation(Context c) {
        return c.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
                || c.checkSelfPermission(Manifest.permission.ACCESS_COARSE_LOCATION) == PackageManager.PERMISSION_GRANTED;
    }

    /** Wi-Fi adı ve BSSID. Konum izni yoksa Android "<unknown ssid>" döndürür. */
    @SuppressWarnings("deprecation")
    static String[] wifi(Context c) {
        try {
            WifiManager wm = (WifiManager) c.getApplicationContext().getSystemService(Context.WIFI_SERVICE);
            if (wm == null) return new String[]{"", ""};
            WifiInfo wi = wm.getConnectionInfo();
            if (wi == null || wi.getNetworkId() == -1 && wi.getBSSID() == null) return new String[]{"", ""};
            return new String[]{clean(wi.getSSID()), wi.getBSSID() == null ? "" : wi.getBSSID()};
        } catch (Exception e) {
            return new String[]{"", ""};
        }
    }

    static String clean(String ssid) {
        if (ssid == null) return "";
        if (ssid.length() >= 2 && ssid.startsWith("\"") && ssid.endsWith("\"")) ssid = ssid.substring(1, ssid.length() - 1);
        return "<unknown ssid>".equalsIgnoreCase(ssid) ? "" : ssid;
    }

    /** En iyi son bilinen konum; yoksa (Android 11+) taze bir ölçüm ister. Ana iş parçacığında çağırmayın. */
    @SuppressLint("MissingPermission")
    static Location location(Context c, long freshWaitMs) {
        if (!hasLocation(c)) return null;
        LocationManager lm = (LocationManager) c.getSystemService(Context.LOCATION_SERVICE);
        if (lm == null) return null;
        Location best = null;
        String[] providers = Build.VERSION.SDK_INT >= 31
                ? new String[]{"fused", LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER}
                : new String[]{LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER, LocationManager.PASSIVE_PROVIDER};
        long now = System.currentTimeMillis();
        for (String p : providers) {
            try {
                Location l = lm.getLastKnownLocation(p);
                if (l == null || now - l.getTime() > 10 * 60_000L) continue;     // 10 dk'dan eski
                if (best == null || l.getAccuracy() < best.getAccuracy()) best = l;
            } catch (Exception ignored) {}
        }
        if (best != null && best.getAccuracy() <= 60 && now - best.getTime() < 2 * 60_000L) return best;
        if (Build.VERSION.SDK_INT >= 30 && freshWaitMs > 0) {
            String prov = lm.isProviderEnabled(LocationManager.NETWORK_PROVIDER) ? LocationManager.NETWORK_PROVIDER
                    : lm.isProviderEnabled(LocationManager.GPS_PROVIDER) ? LocationManager.GPS_PROVIDER : null;
            if (Build.VERSION.SDK_INT >= 31 && lm.hasProvider("fused")) prov = "fused";
            if (prov != null) {
                AtomicReference<Location> got = new AtomicReference<>();
                java.util.concurrent.CountDownLatch done = new java.util.concurrent.CountDownLatch(1);
                CancellationSignal cancel = new CancellationSignal();
                try {
                    lm.getCurrentLocation(prov, cancel, Executors.newSingleThreadExecutor(), l -> {
                        got.set(l);
                        done.countDown();
                    });
                    if (!done.await(freshWaitMs, TimeUnit.MILLISECONDS)) cancel.cancel();
                } catch (Exception e) {
                    Log.w(TAG, "Konum alınamadı", e);
                }
                Location l = got.get();
                if (l != null && (best == null || l.getAccuracy() <= best.getAccuracy() * 1.5f)) best = l;
            }
        }
        return best;
    }

    /** Wi-Fi + konumu sunucuya gönderir (arka plan iş parçacığında çalıştırın). Konumu döndürür. */
    static Location push(Context c, int port, String token, long freshWaitMs) {
        Location l = null;
        try {
            JSONObject j = new JSONObject();
            String[] w = wifi(c);
            j.put("ssid", w[0]);
            j.put("bssid", w[1]);
            l = location(c, freshWaitMs);
            putLoc(j, l);
            post(port, token, "/api/context", j);
        } catch (Exception e) {
            Log.d(TAG, "Konum bilgisi gönderilemedi: " + e.getMessage());
        }
        return l;
    }

    static void putLoc(JSONObject j, Location l) throws org.json.JSONException {
        if (l == null) return;
        j.put("lat", l.getLatitude());
        j.put("lng", l.getLongitude());
        if (l.hasAccuracy()) j.put("acc", l.getAccuracy());
    }

    /** Yerel sunucuya JSON POST; yanıt gövdesini döndürür (hata: null). */
    static JSONObject post(int port, String token, String path, JSONObject body) {
        try {
            HttpURLConnection con = (HttpURLConnection) new URL("http://127.0.0.1:" + port + path).openConnection();
            con.setRequestMethod("POST");
            con.setDoOutput(true);
            con.setConnectTimeout(1500);
            con.setReadTimeout(5000);
            con.setRequestProperty("Content-Type", "application/json");
            con.setRequestProperty("X-Requested-With", "lanradar");
            con.setRequestProperty("X-Radar-Token", token);
            try (OutputStream o = con.getOutputStream()) {
                o.write(body.toString().getBytes(StandardCharsets.UTF_8));
            }
            int code = con.getResponseCode();
            java.io.InputStream in = code < 400 ? con.getInputStream() : con.getErrorStream();
            java.io.ByteArrayOutputStream bo = new java.io.ByteArrayOutputStream();
            if (in != null) {
                byte[] buf = new byte[4096];
                int n;
                while ((n = in.read(buf)) > 0) bo.write(buf, 0, n);
                in.close();
            }
            con.disconnect();
            JSONObject r = bo.size() > 0 ? new JSONObject(bo.toString("UTF-8")) : new JSONObject();
            r.put("_status", code);
            return r;
        } catch (Exception e) {
            Log.d(TAG, path + " gönderilemedi: " + e.getMessage());
            return null;
        }
    }

    /**
     * Çevredeki Wi-Fi ağlarını tarar. Android tarama sayısını sınırlar (ön planda 2 dakikada 4);
     * yeni tarama başlatılamazsa sistemin son tarama sonuçları kullanılır.
     */
    @SuppressWarnings("deprecation")
    @SuppressLint("MissingPermission")
    static org.json.JSONArray scanWifi(Context c, long timeoutMs) {
        org.json.JSONArray out = new org.json.JSONArray();
        if (!hasLocation(c)) return out;
        WifiManager wm = (WifiManager) c.getApplicationContext().getSystemService(Context.WIFI_SERVICE);
        if (wm == null || !wm.isWifiEnabled() && !(Build.VERSION.SDK_INT >= 18 && wm.isScanAlwaysAvailable())) return out;
        java.util.concurrent.CountDownLatch done = new java.util.concurrent.CountDownLatch(1);
        android.content.BroadcastReceiver rx = new android.content.BroadcastReceiver() {
            @Override
            public void onReceive(Context ctx, android.content.Intent i) { done.countDown(); }
        };
        android.content.IntentFilter f = new android.content.IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION);
        Context app = c.getApplicationContext();
        try {
            if (Build.VERSION.SDK_INT >= 33) app.registerReceiver(rx, f, Context.RECEIVER_EXPORTED);
            else app.registerReceiver(rx, f);
            if (wm.startScan()) done.await(timeoutMs, TimeUnit.MILLISECONDS);
        } catch (Exception e) {
            Log.d(TAG, "Wi-Fi taraması başlatılamadı: " + e.getMessage());
        } finally {
            try { app.unregisterReceiver(rx); } catch (Exception ignored) {}
        }
        try {
            java.util.List<android.net.wifi.ScanResult> res = wm.getScanResults();
            long nowUs = android.os.SystemClock.elapsedRealtime() * 1000L;
            for (android.net.wifi.ScanResult r : res) {
                if (nowUs - r.timestamp > 5 * 60_000_000L) continue;          // 5 dk'dan eski sonuç
                JSONObject j = new JSONObject();
                String ssid = Build.VERSION.SDK_INT >= 33 && r.getWifiSsid() != null
                        ? clean(r.getWifiSsid().toString()) : r.SSID;
                j.put("ssid", ssid == null ? "" : ssid);
                j.put("bssid", r.BSSID);
                j.put("level", r.level);
                j.put("freq", r.frequency);
                j.put("capabilities", r.capabilities == null ? "" : r.capabilities);
                if (Build.VERSION.SDK_INT >= 23) {
                    int w = r.channelWidth;
                    j.put("width", w == 0 ? 20 : w == 1 ? 40 : w == 2 ? 80 : w == 3 ? 160 : w == 4 ? 80 : 320);
                }
                out.put(j);
            }
        } catch (Exception e) {
            Log.d(TAG, "Wi-Fi sonuçları okunamadı: " + e.getMessage());
        }
        return out;
    }

    /**
     * Uygulama açılış taraması: konum → çevredeki Wi-Fi ağları → bağlı ağın cihaz taraması.
     * Hepsi konumla birlikte sunucuya gider ve haritaya işlenir. Kullanıcıya gösterilecek özet döner.
     */
    static String openingScan(Context c, int port, String token) {
        Location l = push(c, port, token, 10000);
        org.json.JSONArray aps = scanWifi(c, 10000);
        StringBuilder msg = new StringBuilder("📡 Açılış taraması: ");
        try {
            if (aps.length() > 0) {
                JSONObject j = new JSONObject();
                j.put("aps", aps);
                j.put("src", "android");
                putLoc(j, l);
                JSONObject r = post(port, token, "/api/wifiscan", j);
                int nw = r == null ? 0 : r.optInt("new");
                msg.append(aps.length()).append(" Wi-Fi ağı").append(nw > 0 ? " (" + nw + " yeni)" : "");
            } else {
                msg.append(hasLocation(c) ? "Wi-Fi ağı bulunamadı" : "Wi-Fi taraması için konum izni gerekli");
            }
            JSONObject s = new JSONObject();
            s.put("ports", "fast");
            s.put("source", "auto");
            putLoc(s, l);
            JSONObject r = post(port, token, "/api/scan", s);
            int code = r == null ? 0 : r.optInt("_status");
            if (code == 202) msg.append(", cihaz taraması başladı");
            else if (code == 409) msg.append(", cihaz taraması zaten sürüyor");
            else if (r != null && r.has("error")) msg.append(", cihaz taraması yok: ").append(r.optString("error"));
            if (l == null) msg.append(" · konum alınamadı");
        } catch (Exception e) {
            msg.append("hata: ").append(e.getMessage());
        }
        return msg.toString();
    }

    static boolean onMainThread() {
        return Looper.myLooper() == Looper.getMainLooper();
    }
}
