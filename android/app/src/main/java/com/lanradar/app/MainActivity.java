package com.lanradar.app;

import android.Manifest;
import android.annotation.SuppressLint;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.DownloadManager;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.provider.Settings;
import android.view.Gravity;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.webkit.CookieManager;
import android.webkit.GeolocationPermissions;
import android.webkit.URLUtil;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.FrameLayout;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;

/** Pano ve terminali cihazın kendi sunucusundan (127.0.0.1) gösteren tam ekran WebView. */
public class MainActivity extends Activity {
    private WebView web;
    private TextView status;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private volatile int waitGen = 0;
    private static final int REQ_LOCATION = 2;
    private static final long PUSH_EVERY_MS = 90_000;
    private boolean resumed;
    private GeolocationPermissions.Callback pendingGeo;
    private String pendingGeoOrigin;

    /** Uygulama açıkken Wi-Fi adı + konum düzenli olarak sunucuya gider (tarama konumu için). */
    private final Runnable pushTask = new Runnable() {
        @Override
        public void run() {
            if (!resumed) return;
            pushContext(8000);
            ui.postDelayed(this, PUSH_EVERY_MS);
        }
    };

    private static final long OPEN_SCAN_GAP_MS = 5 * 60_000L;
    private static long lastOpenScan = 0;          // süreç boyunca: kısa ara geçişlerde tekrar taramaz
    private volatile boolean serverReady;

    /** Uygulama her açıldığında: çevredeki Wi-Fi ağları + bağlı ağın cihaz taraması, konumla haritaya. */
    private void openingScan(boolean force) {
        if (!serverReady) return;
        long now = System.currentTimeMillis();
        if (!force && now - lastOpenScan < OPEN_SCAN_GAP_MS) return;
        lastOpenScan = now;
        final int port = serverPort();
        final String token = Prefs.token(this);
        new Thread(() -> {
            String msg = DeviceContext.openingScan(getApplicationContext(), port, token);
            ui.post(() -> Toast.makeText(this, msg, Toast.LENGTH_LONG).show());
            // Açılışta GitHub güncellemesi: sunucunun son denetimi kullanılır (o 6 saatte bir denetler)
            org.json.JSONObject st = AppUpdate.status(port, token, false);
            if (st != null && st.optDouble("last_check", 0) == 0) st = AppUpdate.status(port, token, true);
            final org.json.JSONObject fs = st;
            ui.post(() -> { if (resumed) AppUpdate.offer(this, fs, false); });
        }, "lanradar-open-scan").start();
    }

    private void checkUpdateNow() {
        final int port = serverPort();
        final String token = Prefs.token(this);
        Toast.makeText(this, "🔄 GitHub denetleniyor…", Toast.LENGTH_SHORT).show();
        new Thread(() -> {
            org.json.JSONObject st = AppUpdate.status(port, token, true);
            ui.post(() -> AppUpdate.offer(this, st, true));
        }, "lanradar-update-check").start();
    }

    private void pushContext(long freshWaitMs) {
        final int port = serverPort();
        final String token = Prefs.token(this);
        new Thread(() -> DeviceContext.push(getApplicationContext(), port, token, freshWaitMs), "lanradar-ctx").start();
    }

    /** Konum izni: önce neden gerektiğini anlatır (bir kez), sonra sistem iznini ister. */
    private void askLocation() {
        if (Build.VERSION.SDK_INT < 23 || DeviceContext.hasLocation(this) || Prefs.flag(this, "loc_asked")) return;
        Prefs.setFlag(this, "loc_asked");
        new AlertDialog.Builder(this)
                .setTitle("📍 Konum izni")
                .setMessage("LAN Radar, uygulama her açıldığında bulunduğunuz yeri, bağlı olduğunuz ağı ve "
                        + "çevredeki Wi-Fi ağlarını tarayıp haritada gösterir. Android, Wi-Fi adlarını okumak ve "
                        + "çevredeki ağları taramak için de konum izni ister.\n\n"
                        + "Konum yalnızca bu telefonda saklanır. Adres bulma açıksa koordinat OpenStreetMap'e "
                        + "gönderilir (Ayarlar'dan kapatılabilir).")
                .setPositiveButton("İzin ver", (d, w) -> requestPermissions(new String[]{
                        Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION}, REQ_LOCATION))
                .setNegativeButton("Şimdi değil", null)
                .show();
    }

    @Override
    public void onRequestPermissionsResult(int code, String[] perms, int[] res) {
        super.onRequestPermissionsResult(code, perms, res);
        if (code == REQ_LOCATION) {
            boolean ok = DeviceContext.hasLocation(this);
            if (pendingGeo != null) {
                pendingGeo.invoke(pendingGeoOrigin, ok, false);
                pendingGeo = null;
            }
            if (ok) openingScan(true);         // izin yeni verildi: Wi-Fi ağlarını hemen tara
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        resumed = true;
        ui.removeCallbacks(pushTask);
        ui.postDelayed(pushTask, PUSH_EVERY_MS);
        openingScan(false);
    }

    @Override
    protected void onPause() {
        resumed = false;
        ui.removeCallbacks(pushTask);
        super.onPause();
    }

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        // Token ve şifre servis başlamadan önce kalıcı olarak yazılmış olmalı
        Prefs.token(this);
        Prefs.termPassword(this);

        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(Color.parseColor("#090d12"));
        web = new WebView(this);
        web.setBackgroundColor(Color.parseColor("#090d12"));
        root.addView(web, new FrameLayout.LayoutParams(-1, -1));
        status = new TextView(this);
        status.setTextColor(Color.parseColor("#00e5a0"));
        status.setTextSize(16);
        status.setGravity(Gravity.CENTER);
        status.setPadding(48, 48, 48, 48);
        root.addView(status, new FrameLayout.LayoutParams(-1, -1));
        setContentView(root);

        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setSupportMultipleWindows(false);     // window.open aynı görünümde açılır (CSV/JSON indirme)
        s.setMediaPlaybackRequiresUserGesture(true);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(false);
        s.setGeolocationEnabled(true);
        CookieManager.getInstance().setAcceptCookie(true);
        // Haritadaki "Buradasın" ve taramadaki konum: yalnızca kendi sunucumuza (127.0.0.1) izin verilir
        web.setWebChromeClient(new WebChromeClient() {
            @Override
            public void onGeolocationPermissionsShowPrompt(String origin, GeolocationPermissions.Callback cb) {
                Uri o = Uri.parse(origin);
                boolean local = "127.0.0.1".equals(o.getHost()) || "localhost".equals(o.getHost());
                if (!local) { cb.invoke(origin, false, false); return; }
                if (DeviceContext.hasLocation(MainActivity.this)) { cb.invoke(origin, true, false); return; }
                pendingGeo = cb;
                pendingGeoOrigin = origin;
                if (Build.VERSION.SDK_INT >= 23) {
                    requestPermissions(new String[]{Manifest.permission.ACCESS_FINE_LOCATION,
                            Manifest.permission.ACCESS_COARSE_LOCATION}, REQ_LOCATION);
                }
            }
        });

        web.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest req) {
                Uri u = req.getUrl();
                String h = u.getHost();
                if ("127.0.0.1".equals(h) || "localhost".equals(h)) return false;
                // Dış bağlantılar (ör. Telegram, tünel linki) tarayıcıda açılsın
                try { startActivity(new Intent(Intent.ACTION_VIEW, u)); } catch (Exception ignored) {}
                return true;
            }

            @Override
            public void onPageFinished(WebView view, String url) {
                status.setVisibility(View.GONE);
            }
        });
        web.setDownloadListener((url, userAgent, contentDisposition, mimeType, length) -> {
            try {
                DownloadManager.Request r = new DownloadManager.Request(Uri.parse(url));
                String cookie = CookieManager.getInstance().getCookie(url);
                if (cookie != null) r.addRequestHeader("Cookie", cookie);
                String name = URLUtil.guessFileName(url, contentDisposition, mimeType);
                r.setDestinationInExternalPublicDir(Environment.DIRECTORY_DOWNLOADS, name);
                r.setNotificationVisibility(DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED);
                ((DownloadManager) getSystemService(DOWNLOAD_SERVICE)).enqueue(r);
                Toast.makeText(this, "İndiriliyor: " + name, Toast.LENGTH_SHORT).show();
            } catch (Exception e) {
                Toast.makeText(this, "İndirme başarısız: " + e.getMessage(), Toast.LENGTH_LONG).show();
            }
            web.goBack();
        });

        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 1);
        }
        RadarService.start(this);
        askBatteryExemption();
        if (!Prefs.flag(this, "pw_shown")) {
            Prefs.setFlag(this, "pw_shown");
            ui.postDelayed(() -> showTermPassword(true), 600);
        } else {
            ui.postDelayed(this::askLocation, 800);
        }
        loadWhenReady();
    }

    /** Pil optimizasyonu sunucuyu uyuturdu; kesintisiz çalışma için muafiyet iste (bir kez). */
    @SuppressLint("BatteryLife")
    private void askBatteryExemption() {
        if (Build.VERSION.SDK_INT < 23 || Prefs.flag(this, "battery_asked")) return;
        PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);
        if (pm != null && !pm.isIgnoringBatteryOptimizations(getPackageName())) {
            Prefs.setFlag(this, "battery_asked");
            try {
                startActivity(new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                        Uri.parse("package:" + getPackageName())));
            } catch (Exception ignored) {}
        }
    }

    private int serverPort() {
        try {
            File f = new File(Prefs.dataDir(this), "server.json");
            byte[] b = new byte[(int) Math.min(f.length(), 4096)];
            try (FileInputStream in = new FileInputStream(f)) {
                int n = in.read(b);
                return new JSONObject(new String(b, 0, Math.max(n, 0), StandardCharsets.UTF_8)).getInt("port");
            }
        } catch (Exception e) {
            return RadarService.PORT;
        }
    }

    private void loadWhenReady() {
        final int gen = ++waitGen;
        status.setText("🛰️ LAN Radar başlatılıyor…\n(ilk açılış birkaç saniye sürebilir)");
        status.setVisibility(View.VISIBLE);
        new Thread(() -> {
            for (int i = 0; i < 240 && gen == waitGen; i++) {   // en fazla ~2 dk
                int port = serverPort();
                try {
                    HttpURLConnection c = (HttpURLConnection)
                            new URL("http://127.0.0.1:" + port + "/").openConnection();
                    c.setConnectTimeout(800);
                    c.setReadTimeout(1500);
                    if (c.getResponseCode() == 200) {
                        c.disconnect();
                        String url = "http://127.0.0.1:" + port + "/?token=" + Prefs.token(this);
                        ui.post(() -> {
                            if (gen == waitGen) web.loadUrl(url);
                            serverReady = true;
                            if (resumed) openingScan(false);   // sunucu hazır: açılış taraması
                        });
                        return;
                    }
                    c.disconnect();
                } catch (Exception ignored) {}
                try { Thread.sleep(500); } catch (InterruptedException e) { return; }
            }
            ui.post(() -> status.setText("⚠️ Sunucu başlatılamadı.\nMenüden 'Servisi yeniden başlat'ı deneyin."));
        }).start();
    }

    private void showTermPassword(boolean firstTime) {
        String pw = Prefs.termPassword(this);
        new AlertDialog.Builder(this)
                .setTitle("🔑 Web terminali şifresi")
                .setMessage((firstTime ? "Terminal (💻) bu şifreyle açılır. Kimseyle paylaşmayın.\n\n" : "")
                        + pw + "\n\nTekrar görmek için: menü → Terminal şifresi")
                .setPositiveButton("Kopyala", (d, w) -> {
                    ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
                    cm.setPrimaryClip(ClipData.newPlainText("LAN Radar terminal şifresi", pw));
                    Toast.makeText(this, "Kopyalandı", Toast.LENGTH_SHORT).show();
                })
                .setNegativeButton("Kapat", null)
                .setOnDismissListener(d -> { if (firstTime) askLocation(); })
                .show();
    }

    /** Tünel linki + panel anahtarı: Telegram çalışmasa da uzaktan girişi mümkün kılar. */
    private void showRemoteAccess() {
        final String token = Prefs.token(this);
        final int port = serverPort();
        new Thread(() -> {
            String link = null, err = null;
            try {
                HttpURLConnection c = (HttpURLConnection)
                        new URL("http://127.0.0.1:" + port + "/api/tunnel/status").openConnection();
                c.setRequestProperty("X-Radar-Token", token);
                c.setConnectTimeout(1500);
                c.setReadTimeout(3000);
                java.io.InputStream in = c.getInputStream();
                java.io.ByteArrayOutputStream bo = new java.io.ByteArrayOutputStream();
                byte[] buf = new byte[4096];
                int n;
                while ((n = in.read(buf)) > 0) bo.write(buf, 0, n);
                in.close();
                c.disconnect();
                JSONObject j = new JSONObject(bo.toString("UTF-8"));
                if (!j.isNull("full_url")) link = j.getString("full_url");
                else err = j.optString("error", "");
            } catch (Exception e) {
                err = "Sunucuya ulaşılamadı: " + e.getMessage();
            }
            final String fl = link, fe = err;
            ui.post(() -> {
                String msg = (fl != null
                        ? "🌐 Uzaktan giriş linki (anahtar dahil):\n" + fl
                        : "🌐 Tünel henüz hazır değil." + (fe != null && !fe.isEmpty() ? "\n(" + fe + ")" : ""))
                        + "\n\n🔑 Panel anahtarı (giriş ekranına yazılır):\n" + token
                        + "\n\nBu bilgileri kimseyle paylaşmayın.";
                AlertDialog.Builder b = new AlertDialog.Builder(this)
                        .setTitle("Uzaktan erişim bilgileri")
                        .setMessage(msg)
                        .setNegativeButton("Kapat", null)
                        .setNeutralButton("Anahtarı kopyala", (d, w) -> copy("LAN Radar panel anahtarı", token));
                if (fl != null) {
                    b.setPositiveButton("Linki paylaş", (d, w) -> {
                        Intent s = new Intent(Intent.ACTION_SEND);
                        s.setType("text/plain");
                        s.putExtra(Intent.EXTRA_TEXT, fl);
                        startActivity(Intent.createChooser(s, "Linki gönder"));
                    });
                }
                AlertDialog dlg = b.show();
                TextView tv = dlg.findViewById(android.R.id.message);
                if (tv != null) tv.setTextIsSelectable(true);
            });
        }).start();
    }

    private void copy(String label, String text) {
        ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        cm.setPrimaryClip(ClipData.newPlainText(label, text));
        Toast.makeText(this, "Kopyalandı", Toast.LENGTH_SHORT).show();
    }

    /** Eski süreç tamamen kapanana (port serbest kalana) kadar bekleyip servisi yeniden başlatır. */
    private void restartService() {
        waitGen++;
        RadarService.stop(this);
        status.setText("🔄 Servis yeniden başlatılıyor…");
        status.setVisibility(View.VISIBLE);
        final int port = serverPort();
        new Thread(() -> {
            for (int i = 0; i < 40; i++) {           // en fazla ~12 sn
                try {
                    java.net.Socket sk = new java.net.Socket();
                    sk.connect(new java.net.InetSocketAddress("127.0.0.1", port), 300);
                    sk.close();
                } catch (Exception closed) {
                    break;                              // port kapandı: eski sunucu durdu
                }
                try { Thread.sleep(300); } catch (InterruptedException e) { return; }
            }
            try { Thread.sleep(1500); } catch (InterruptedException e) { return; }
            ui.post(() -> {
                RadarService.start(this);
                loadWhenReady();
            });
        }).start();
    }

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        menu.add(0, 6, 0, "Uzaktan erişim bilgileri");
        menu.add(0, 1, 0, "Terminal şifresi");
        menu.add(0, 2, 0, "Yeni terminal şifresi oluştur");
        menu.add(0, 7, 0, "Güncellemeleri denetle (v" + BuildConfig.VERSION_NAME + ")");
        menu.add(0, 3, 0, "Sayfayı yenile");
        menu.add(0, 4, 0, "Servisi yeniden başlat");
        menu.add(0, 5, 0, "Servisi durdur ve çık");
        return true;
    }

    @Override
    public boolean onOptionsItemSelected(MenuItem item) {
        switch (item.getItemId()) {
            case 6:
                showRemoteAccess();
                return true;
            case 7:
                checkUpdateNow();
                return true;
            case 1:
                showTermPassword(false);
                return true;
            case 2:
                new AlertDialog.Builder(this)
                        .setTitle("Yeni terminal şifresi")
                        .setMessage("Eski şifre ve açık terminal girişleri geçersiz olur. Devam edilsin mi?")
                        .setPositiveButton("Oluştur", (d, w) -> {
                            Prefs.newTermPassword(this);
                            restartService();
                            ui.postDelayed(() -> showTermPassword(false), 800);
                        })
                        .setNegativeButton("Vazgeç", null)
                        .show();
                return true;
            case 3:
                loadWhenReady();
                return true;
            case 4:
                restartService();
                return true;
            case 5:
                RadarService.stop(this);
                finishAndRemoveTask();
                return true;
        }
        return super.onOptionsItemSelected(item);
    }

    @Override
    public void onBackPressed() {
        if (web.canGoBack()) web.goBack();
        else moveTaskToBack(true);      // uygulama arka plana geçer, servis çalışmaya devam eder
    }

    @Override
    protected void onDestroy() {
        waitGen++;
        web.destroy();
        super.onDestroy();
    }
}
