package com.lanradar.app;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.util.Log;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;

/**
 * GitHub sürüm güncellemesi (Android). Sürümü yerel sunucu denetler (/api/update); burada yeni sürüm
 * varsa kullanıcıya sorulur, bu uygulamanın mimarisine (arm64/arm32) uygun APK indirilir ve Android'in
 * kurulum ekranı açılır. Aynı imza anahtarıyla imzalı olduğu için mevcut uygulamanın üzerine kurulur.
 */
final class AppUpdate {
    private static final String TAG = "LanRadar";
    private AppUpdate() {}

    /** Sunucudan güncelleme durumunu alır; check=true ise önce GitHub'ı denetletir. Arka planda çağırın. */
    static JSONObject status(int port, String token, boolean check) {
        if (check) {
            try {
                return DeviceContext.post(port, token, "/api/update", new JSONObject().put("action", "check"));
            } catch (Exception e) {
                return null;
            }
        }
        try {
            HttpURLConnection c = (HttpURLConnection) new URL("http://127.0.0.1:" + port + "/api/update").openConnection();
            c.setRequestProperty("X-Radar-Token", token);
            c.setConnectTimeout(1500);
            c.setReadTimeout(5000);
            InputStream in = c.getInputStream();
            java.io.ByteArrayOutputStream bo = new java.io.ByteArrayOutputStream();
            byte[] b = new byte[4096];
            int n;
            while ((n = in.read(b)) > 0) bo.write(b, 0, n);
            in.close();
            c.disconnect();
            return new JSONObject(bo.toString("UTF-8"));
        } catch (Exception e) {
            return null;
        }
    }

    /** Bu derlemeye (flavor) uygun APK'nın adresi; yoksa null. */
    static String apkUrl(JSONObject s) {
        JSONObject assets = s.optJSONObject("assets");
        if (assets == null) return null;
        String want = "-" + BuildConfig.FLAVOR + ".apk";                     // LanRadar-3.4.0-arm64.apk
        java.util.Iterator<String> it = assets.keys();
        while (it.hasNext()) {
            String k = it.next();
            if (k.endsWith(want)) return assets.optString(k, null);
        }
        return null;
    }

    /** Yeni sürüm varsa (ve kullanıcı bu sürümü atlamadıysa) sorar. manual=true: her durumda sonuç gösterilir. */
    static void offer(Activity a, JSONObject s, boolean manual) {
        if (a.isFinishing()) return;
        if (s == null) {
            if (manual) Toast.makeText(a, "Güncelleme durumu alınamadı", Toast.LENGTH_LONG).show();
            return;
        }
        String latest = s.optString("latest", "");
        if (!s.optBoolean("newer")) {
            if (manual) {
                String err = s.optString("error", "");
                Toast.makeText(a, err.isEmpty() ? "✅ Güncel: v" + BuildConfig.VERSION_NAME : "⚠️ " + err,
                        Toast.LENGTH_LONG).show();
            }
            return;
        }
        if (!manual && latest.equals(a.getSharedPreferences("lanradar", 0).getString("skip_version", ""))) return;
        String url = apkUrl(s);
        String notes = s.optString("notes", "");
        AlertDialog.Builder b = new AlertDialog.Builder(a)
                .setTitle("⬆️ LAN Radar v" + latest)
                .setMessage("Kurulu sürüm: v" + BuildConfig.VERSION_NAME + "\n\n"
                        + (notes.isEmpty() ? "" : notes.substring(0, Math.min(notes.length(), 900)) + "\n\n")
                        + (url == null ? "Bu sürümde " + BuildConfig.FLAVOR + " APK'sı bulunamadı; GitHub sayfasından indirebilirsiniz."
                                       : "İndirilip Android kurulum ekranı açılacak. Ayarlarınız silinmez."))
                .setNegativeButton("Sonra", null)
                .setNeutralButton("Bu sürümü atla", (d, w) ->
                        a.getSharedPreferences("lanradar", 0).edit().putString("skip_version", latest).apply());
        if (url != null) {
            b.setPositiveButton("İndir ve kur", (d, w) -> {
                File done = pending(a, latest);          // izin beklerken indirilmiş olabilir
                if (done != null) install(a, done);
                else download(a, url, latest);
            });
        } else if (!s.optString("url").isEmpty()) {
            b.setPositiveButton("GitHub'da aç", (d, w) -> {
                try { a.startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(s.optString("url")))); } catch (Exception ignored) {}
            });
        }
        b.show();
    }

    private static void download(Activity a, String url, String version) {
        if (!url.startsWith("https://github.com/") && !url.startsWith("https://objects.githubusercontent.com/")) {
            Toast.makeText(a, "Beklenmeyen indirme adresi; iptal edildi", Toast.LENGTH_LONG).show();
            return;
        }
        TextView tv = new TextView(a);
        tv.setPadding(60, 40, 60, 20);
        tv.setText("İndiriliyor…");
        AlertDialog dlg = new AlertDialog.Builder(a).setTitle("⬆️ v" + version).setView(tv).setCancelable(false).show();
        Handler ui = new Handler(Looper.getMainLooper());
        new Thread(() -> {
            File dir = new File(a.getCacheDir(), "updates");
            File out = new File(dir, "LanRadar-" + version.replaceAll("[^0-9A-Za-z.]", "") + ".apk");
            String err = null;
            try {
                dir.mkdirs();
                File[] old = dir.listFiles();
                if (old != null) for (File f : old) if (!f.equals(out)) f.delete();
                HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
                c.setInstanceFollowRedirects(true);
                c.setConnectTimeout(15000);
                c.setReadTimeout(30000);
                c.setRequestProperty("User-Agent", "LANRadar/" + BuildConfig.VERSION_NAME);
                int code = c.getResponseCode();
                if (code != 200) throw new java.io.IOException("HTTP " + code);
                long total = c.getContentLengthLong();
                File part = new File(dir, out.getName() + ".part");
                try (InputStream in = c.getInputStream(); FileOutputStream fo = new FileOutputStream(part)) {
                    byte[] b = new byte[64 * 1024];
                    long got = 0, lastUi = 0;
                    int n;
                    while ((n = in.read(b)) > 0) {
                        fo.write(b, 0, n);
                        got += n;
                        if (got - lastUi > 512 * 1024) {
                            lastUi = got;
                            final long g = got;
                            ui.post(() -> tv.setText("İndiriliyor… " + (g >> 20) + " MB"
                                    + (total > 0 ? " / " + (total >> 20) + " MB (%" + (g * 100 / total) + ")" : "")));
                        }
                    }
                }
                c.disconnect();
                if (total > 0 && part.length() != total) throw new java.io.IOException("eksik indirme");
                if (!part.renameTo(out)) throw new java.io.IOException("dosya yazılamadı");
            } catch (Exception e) {
                Log.w(TAG, "Güncelleme indirilemedi", e);
                err = e.getMessage();
            }
            final String fe = err;
            ui.post(() -> {
                try { dlg.dismiss(); } catch (Exception ignored) {}
                if (fe != null) {
                    Toast.makeText(a, "İndirme başarısız: " + fe, Toast.LENGTH_LONG).show();
                } else {
                    install(a, out);
                }
            });
        }, "lanradar-update").start();
    }

    static void install(Activity a, File apk) {
        if (Build.VERSION.SDK_INT >= 26 && !a.getPackageManager().canRequestPackageInstalls()) {
            new AlertDialog.Builder(a)
                    .setTitle("Kurulum izni")
                    .setMessage("Güncellemeyi kurmak için LAN Radar'a \"Bilinmeyen uygulamaları yükle\" izni verin, "
                            + "sonra geri dönüp tekrar \"Güncellemeleri denetle\"ye basın. (İndirilen dosya saklanır.)")
                    .setPositiveButton("Ayarları aç", (d, w) -> {
                        try {
                            a.startActivity(new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                                    Uri.parse("package:" + a.getPackageName())));
                        } catch (Exception ignored) {}
                    })
                    .setNegativeButton("Vazgeç", null)
                    .show();
            return;
        }
        Intent i = new Intent(Intent.ACTION_VIEW)
                .setDataAndType(ApkProvider.uriFor(apk), "application/vnd.android.package-archive")
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_ACTIVITY_NEW_TASK);
        try {
            a.startActivity(i);
        } catch (Exception e) {
            Toast.makeText(a, "Kurulum ekranı açılamadı: " + e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    /** Daha önce indirilmiş (izin beklerken kalan) güncel APK varsa onu döndürür. */
    static File pending(Activity a, String version) {
        File f = new File(new File(a.getCacheDir(), "updates"), "LanRadar-" + version.replaceAll("[^0-9A-Za-z.]", "") + ".apk");
        return f.isFile() ? f : null;
    }
}
