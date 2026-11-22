package com.lanradar.app;

import android.content.Context;
import android.content.SharedPreferences;

import java.io.File;
import java.security.SecureRandom;

/** Pano token'ı ve terminal şifresi: ilk açılışta güvenli rastgele üretilir, cihazda saklanır. */
final class Prefs {
    private static final String URLSAFE =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    private static final String READABLE =
            "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789";
    private static final SecureRandom RNG = new SecureRandom();

    private Prefs() {}

    private static SharedPreferences sp(Context c) {
        return c.getSharedPreferences("lanradar", Context.MODE_PRIVATE);
    }

    static String random(int n, String alphabet) {
        StringBuilder sb = new StringBuilder(n);
        for (int i = 0; i < n; i++) sb.append(alphabet.charAt(RNG.nextInt(alphabet.length())));
        return sb.toString();
    }

    static synchronized String token(Context c) {
        String t = sp(c).getString("token", null);
        if (t == null) {
            t = random(32, URLSAFE);
            sp(c).edit().putString("token", t).commit();
        }
        return t;
    }

    static synchronized String termPassword(Context c) {
        String p = sp(c).getString("term_pw", null);
        if (p == null) {
            p = random(12, READABLE);
            sp(c).edit().putString("term_pw", p).commit();
        }
        return p;
    }

    static synchronized String newTermPassword(Context c) {
        String p = random(12, READABLE);
        sp(c).edit().putString("term_pw", p).commit();
        return p;
    }

    static boolean flag(Context c, String key) {
        return sp(c).getBoolean(key, false);
    }

    static void setFlag(Context c, String key) {
        sp(c).edit().putBoolean(key, true).apply();
    }

    /** Python tarafının veri klasörü (veritabanı, OUI önbelleği, terminal ev dizini). */
    static File dataDir(Context c) {
        File d = new File(c.getFilesDir(), "radar");
        //noinspection ResultOfMethodCallIgnored
        d.mkdirs();
        return d;
    }
}
