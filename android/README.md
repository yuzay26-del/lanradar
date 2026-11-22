# LAN Radar — Android APK

Termux gerektirmeyen bağımsız Android uygulaması. Python kodu deponun kökündeki **tek** `lanradar.py` dosyasıdır.
Gradle derlemede onu ve `lanradar_static/` klasörünü APK'ya kopyalar; ayrı bir kopya tutulmaz.

- `MainActivity`: pano ve terminal için WebView (127.0.0.1). Konum izni ister; uygulama açıkken Wi-Fi adını ve konumu sunucuya gönderir.
- `RadarService`: ön plan servisi, `:radar` sürecinde çalışan Python sunucusu. Wi-Fi ya da mobil veri ayrımı, Wi-Fi adı.
- `DeviceContext`: Wi-Fi adı (SSID/BSSID) ve konum (fused, GPS veya ağ) okuma.
- `BootReceiver`: telefon açılınca ve uygulama güncellenince servisi başlatır.

## Bağımlılıklar
| Bileşen | Neden |
|---|---|
| Chaquopy 17 (arm64'te Python 3.12, arm32'de 3.11) | `lanradar.py`'yi çalıştırmak için. Yalnızca standart kütüphane, pip paketi yok |
| cloudflared (Termux paketi, SHA256 doğrulamalı) | Tünel. Depoda tutulmaz, `fetch.py` indirir |
| xterm.js 5.5 ve Leaflet 1.9.4 (`lanradar_static/`) | Terminal ve harita; APK'nın içinde |

AndroidX dahil başka kütüphane yok.

## Derleme (Windows)
```powershell
python android\fetch.py                                   # cloudflared (ilk seferde)
cd android; C:\Android\gradle-8.10.2\bin\gradle.bat assembleRelease
```
Çıktılar: `app/build/outputs/apk/{arm64,arm32}/release/`.
Gerekenler: JDK 17, Android SDK (`local.properties` → `sdk.dir`), imza anahtarı.

## İmza anahtarı — KAYBETMEYİN, YÜKLEMEYİN
`lanradar-release.jks` ve `keystore.properties` git'e girmez (`.gitignore`).
Güncellemelerin eski sürümün üzerine kurulabilmesi için hep aynı anahtarla imzalanmalıdır. Ayrıca yedekleyin.
