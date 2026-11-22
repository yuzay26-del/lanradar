package com.lanradar.app;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.IBinder;
import android.os.PowerManager;
import android.os.Process;
import android.util.Log;

import com.chaquo.python.PyObject;
import com.chaquo.python.Python;
import com.chaquo.python.android.AndroidPlatform;

/**
 * Ön plan servisi: LAN Radar Python sunucusunu (pano + web terminali + Cloudflare tüneli) çalıştırır.
 * Kendi sürecinde (:radar) çalışır; uygulama kapatılsa da açık kalır, sistem öldürürse yeniden başlar.
 */
public class RadarService extends Service {
    static final String ACTION_STOP = "com.lanradar.app.STOP";
    private static final String TAG = "LanRadar";
    private static final String CHANNEL = "radar";
    private static final int NOTIF_ID = 1;
    static final int PORT = 8770;

    private Thread pyThread;
    private volatile boolean stopping;
    private PowerManager.WakeLock wakeLock;
    private WifiManager.WifiLock wifiLock;
    private WifiManager.MulticastLock multicastLock;
    private ConnectivityManager.NetworkCallback netCallback;

    static void start(Context c) {
        Intent i = new Intent(c, RadarService.class);
        if (Build.VERSION.SDK_INT >= 26) c.startForegroundService(i);
        else c.startService(i);
    }

    static void stop(Context c) {
        Intent i = new Intent(c, RadarService.class).setAction(ACTION_STOP);
        c.startService(i);
    }

    @Override
    public void onCreate() {
        super.onCreate();
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationChannel ch = new NotificationChannel(CHANNEL, "LAN Radar servisi",
                    NotificationManager.IMPORTANCE_LOW);
            ch.setDescription("Pano, web terminali ve tünel çalışırken gösterilir");
            getSystemService(NotificationManager.class).createNotificationChannel(ch);
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            stopEverything();
            return START_NOT_STICKY;
        }
        Notification n = buildNotification();
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIF_ID, n);
        }
        if (pyThread == null) {
            acquireLocks();
            pyThread = new Thread(this::runPython, "lanradar-python");
            pyThread.start();
        }
        return START_STICKY;
    }

    private Notification buildNotification() {
        PendingIntent open = PendingIntent.getActivity(this, 0,
                new Intent(this, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        PendingIntent stop = PendingIntent.getService(this, 1,
                new Intent(this, RadarService.class).setAction(ACTION_STOP),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification.Builder b = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(this, CHANNEL) : new Notification.Builder(this);
        b.setSmallIcon(android.R.drawable.ic_menu_compass)
                .setContentTitle("LAN Radar çalışıyor")
                .setContentText("Pano, web terminali ve Cloudflare tüneli aktif")
                .setContentIntent(open)
                .setOngoing(true)
                .addAction(new Notification.Action.Builder(null, "Durdur", stop).build());
        if (Build.VERSION.SDK_INT >= 31) {
            b.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE);
        }
        return b.build();
    }

    @SuppressWarnings("deprecation")
    private void acquireLocks() {
        PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);
        wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "LanRadar::server");
        wakeLock.setReferenceCounted(false);
        wakeLock.acquire();
        WifiManager wm = (WifiManager) getApplicationContext().getSystemService(WIFI_SERVICE);
        if (wm != null) {
            int mode = Build.VERSION.SDK_INT >= 29
                    ? WifiManager.WIFI_MODE_FULL_HIGH_PERF : WifiManager.WIFI_MODE_FULL;
            wifiLock = wm.createWifiLock(mode, "LanRadar::wifi");
            wifiLock.setReferenceCounted(false);
            wifiLock.acquire();
            // mDNS / SSDP cihaz keşfi için çok noktaya yayın paketlerinin alınması gerekir
            multicastLock = wm.createMulticastLock("LanRadar::mdns");
            multicastLock.setReferenceCounted(false);
            multicastLock.acquire();
        }
    }

    private void releaseLocks() {
        try { if (multicastLock != null && multicastLock.isHeld()) multicastLock.release(); } catch (Exception ignored) {}
        try { if (wifiLock != null && wifiLock.isHeld()) wifiLock.release(); } catch (Exception ignored) {}
        try { if (wakeLock != null && wakeLock.isHeld()) wakeLock.release(); } catch (Exception ignored) {}
    }

    /** Wi-Fi/Ethernet durumunu Python'a bildirir: mobil veride otomatik tarama yapılmaz. */
    private void watchNetwork(PyObject mod) {
        ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
        if (cm == null) return;
        // Android 12+: Wi-Fi adının (SSID) gizlenmeden gelmesi için konum bilgisi bayrağı gerekir
        netCallback = Build.VERSION.SDK_INT >= 31
                ? new NetCb(mod, ConnectivityManager.NetworkCallback.FLAG_INCLUDE_LOCATION_INFO)
                : new NetCb(mod);
        try {
            cm.registerDefaultNetworkCallback(netCallback);
        } catch (Exception e) {
            Log.w(TAG, "Ağ izleme başlatılamadı", e);
        }
    }

    private final class NetCb extends ConnectivityManager.NetworkCallback {
        private final PyObject mod;
        private String lastSsid = null;

        NetCb(PyObject mod) { super(); this.mod = mod; }

        NetCb(PyObject mod, int flags) { super(flags); this.mod = mod; }

        @Override
        public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) {
            boolean wifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI);
            boolean lan = wifi || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET);
            try { mod.callAttr("set_network_lan", lan); } catch (Throwable ignored) {}
            if (!wifi) return;
            String ssid = "", bssid = "";
            if (Build.VERSION.SDK_INT >= 29 && caps.getTransportInfo() instanceof android.net.wifi.WifiInfo) {
                android.net.wifi.WifiInfo wi = (android.net.wifi.WifiInfo) caps.getTransportInfo();
                ssid = DeviceContext.clean(wi.getSSID());
                bssid = wi.getBSSID() == null ? "" : wi.getBSSID();
            }
            if (ssid.isEmpty()) {
                String[] w = DeviceContext.wifi(RadarService.this);
                ssid = w[0];
                bssid = w[1];
            }
            if (ssid.isEmpty() || ssid.equals(lastSsid)) return;
            lastSsid = ssid;
            final String s = ssid, b = bssid;
            new Thread(() -> {
                try { mod.callAttr("set_network_info", s, b); } catch (Throwable ignored) {}
                // Yeni ağa geçildi: son bilinen konumu da ilet (arka planda taze ölçüm istenmez)
                android.location.Location l = DeviceContext.location(RadarService.this, 0);
                if (l != null) {
                    try {
                        mod.callAttr("set_device_location", l.getLatitude(), l.getLongitude(),
                                l.hasAccuracy() ? (double) l.getAccuracy() : null, "android");
                    } catch (Throwable ignored) {}
                }
            }, "lanradar-wifi").start();
        }

        @Override
        public void onLost(Network network) {
            lastSsid = null;
            try { mod.callAttr("set_network_lan", false); } catch (Throwable ignored) {}
        }
    }

    private void runPython() {
        try {
            if (!Python.isStarted()) Python.start(new AndroidPlatform(this));
            PyObject mod = Python.getInstance().getModule("lanradar");
            watchNetwork(mod);
            String cloudflared = getApplicationInfo().nativeLibraryDir + "/libcloudflared.so";
            mod.callAttr("android_start", Prefs.dataDir(this).getAbsolutePath(), cloudflared,
                    Prefs.token(this), Prefs.termPassword(this), PORT);
            Log.i(TAG, "Python sunucusu kapandı");
        } catch (Throwable t) {
            Log.e(TAG, "Python sunucusu hata ile durdu", t);
        }
        if (!stopping) {
            // Beklenmedik kapanma: süreç biter, START_STICKY sayesinde sistem servisi yeniden başlatır
            Process.killProcess(Process.myPid());
        }
    }

    private void stopEverything() {
        stopping = true;
        Thread t = new Thread(() -> {
            try {
                if (Python.isStarted()) Python.getInstance().getModule("lanradar").callAttr("shutdown");
            } catch (Throwable ignored) {}
            try { if (pyThread != null) pyThread.join(4000); } catch (InterruptedException ignored) {}
            if (netCallback != null) {
                try {
                    ((ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE))
                            .unregisterNetworkCallback(netCallback);
                } catch (Exception ignored) {}
            }
            releaseLocks();
            stopForeground(true);
            stopSelf();
            // Süreci tamamen kapat (Python iş parçacıkları dahil)
            Process.killProcess(Process.myPid());
        }, "lanradar-stop");
        t.start();
    }

    @Override
    public void onDestroy() {
        releaseLocks();
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
