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

    /** Wi-Fi + konumu sunucuya gönderir (arka plan iş parçacığında çalıştırın). */
    static void push(Context c, int port, String token, long freshWaitMs) {
        try {
            JSONObject j = new JSONObject();
            String[] w = wifi(c);
            j.put("ssid", w[0]);
            j.put("bssid", w[1]);
            Location l = location(c, freshWaitMs);
            if (l != null) {
                j.put("lat", l.getLatitude());
                j.put("lng", l.getLongitude());
                if (l.hasAccuracy()) j.put("acc", l.getAccuracy());
            }
            HttpURLConnection con = (HttpURLConnection) new URL("http://127.0.0.1:" + port + "/api/context").openConnection();
            con.setRequestMethod("POST");
            con.setDoOutput(true);
            con.setConnectTimeout(1500);
            con.setReadTimeout(3000);
            con.setRequestProperty("Content-Type", "application/json");
            con.setRequestProperty("X-Requested-With", "lanradar");
            con.setRequestProperty("X-Radar-Token", token);
            try (OutputStream o = con.getOutputStream()) {
                o.write(j.toString().getBytes(StandardCharsets.UTF_8));
            }
            con.getResponseCode();
            con.disconnect();
        } catch (Exception e) {
            Log.d(TAG, "Konum bilgisi gönderilemedi: " + e.getMessage());
        }
    }

    static boolean onMainThread() {
        return Looper.myLooper() == Looper.getMainLooper();
    }
}
