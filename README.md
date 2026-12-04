# 🛰️ LAN Radar

Yerel ağ keşif ve izleme aracı: web panosu, Telegram'dan tam kontrol, tarama yapılan yerlerin
haritası, web terminali ve her açılışta kendiliğinden kurulan Cloudflare tüneli.

Üç şekilde çalışır: **Android uygulaması (APK)**, **Termux** ve **bilgisayar** (Windows, Linux, macOS).
Hepsi aynı `lanradar.py` dosyasını kullanır ve yalnızca Python'un standart kütüphanesine ihtiyaç duyar.

## Özellikler

- **Tarama:** ping atmadan, saf asyncio ile port taraması; mDNS/SSDP ile cihaz adları; MAC üretici listesi (OUI)
- **Nöbetçi modu:** ağ arka planda düzenli taranır; yeni cihaz katılınca veya biri ayrılınca Telegram'a uyarı gelir
- **Telegram kontrol botu:** web arayüzündeki her şey düğmeli menülerle yönetilir:
  - tarama (hızlı, geniş, tam ya da kendi yazdığınız hedef)
  - cihaz listesi ve cihaz kartları: gecikme ölçme, Wake-on-LAN, takma ad, not
  - ağlar ve konumlar
  - nöbetçi modu
  - tünel ve uzak erişim
  - sistem durumu
  - CSV/JSON dışa aktarma
- **Harita:** her tarama, yapıldığı yerin konumuyla kaydedilir.
  - Ağlar haritada Wi-Fi adlarıyla görünür; tıklayınca bilgi kartı açılır (adres, cihazlar, tarama geçmişi, yol tarifi).
  - Konum dört yoldan gelebilir: telefonun GPS'i, tarayıcı, Termux:API veya Telegram'a gönderilen konum. Elle de düzeltilebilir.
- **Açılış taraması (Android):** uygulama her açıldığında (5 dakikada en fazla bir kez) telefonun konumu alınır,
  çevredeki Wi-Fi ağları taranır ve bağlı ağdaki cihazlar taranır; hepsi haritaya işlenir.
  - Haritadaki **📶 Çevre Wi-Fi** katmanında ağ adı, sinyal gücü, şifreleme (açık/WEP/WPA/WPA2/WPA3), bant/kanal ve üretici görünür.
  - Erişim noktasının yeri yaklaşıktır: sinyalin en güçlü alındığı noktanın yakını.
  - Termux'ta aynı tarama `termux-wifi-scaninfo` ile her taramada yapılır. Telegram'da: `/wifi`
- **Uzaktan erişim:** Cloudflare Quick Tunnel her açılışta başlar, düşerse yeniden kurulur ve yeni link Telegram'a gider.
  Linksiz girişte panel anahtarı istenir.
- **GitHub'dan otomatik güncelleme:** yeni sürümler [Releases](../../releases) sayfasında yayınlanır.
  - **Termux/bilgisayar:** 6 saatte bir denetlenir. Yeni kod indirilir (git deposuysa `git pull`), sistem testinden geçirilir;
    test başarısızsa eski sürüme dönülür, geçerse LAN Radar kendini yeniden başlatır.
    Tarama ya da açık terminal oturumu varken güncelleme ertelenir.
  - **Android:** uygulama açılınca "İndir ve kur" sorar; doğru APK (arm64/arm32) uygulamanın içinde indirilir ve Android kurulum ekranı açılır.
    Menüden **Güncellemeleri denetle** ile de tetiklenebilir.
  - Ayarlardan ya da Telegram'dan (`/guncelle`) kapatılıp açılabilir; `--no-update` tamamen kapatır.
- **Web terminali:** xterm.js ile; panel anahtarından ayrı bir şifreyle korunur.
- **Güvenlik:**
  - panel anahtarı (HttpOnly çerez), CSRF ve DNS-rebinding koruması, XSS kaçışlama
  - yalnızca yerel ağ hedefleri taranabilir
  - Telegram botu yalnızca kayıtlı chat ID'ye yanıt verir ve kabuk komutu çalıştırmaz

## Kurulum

### Android uygulaması
[Releases](../../releases) sayfasından APK'yı indirin. Çoğu telefon için `arm64`, eski 32 bit telefonlar için `arm32`.
Termux gerekmez. İlk açılışta terminal şifresi gösterilir, ardından konum izni istenir.
Uzaktan giriş linki ve panel anahtarı uygulama menüsündeki **Uzaktan erişim bilgileri**'nde.

### Termux
```bash
pkg install -y git
git clone https://github.com/yuzay26-del/lanradar ~/lanradar
bash ~/lanradar/scripts/install-termux.sh
lanradar
```
Tek satırda: `curl -fsSL https://raw.githubusercontent.com/yuzay26-del/lanradar/main/scripts/install-termux.sh | bash`

- Güncellemek için: `lanradar-guncelle`
- Wi-Fi adı ve konum için **Termux:API** uygulaması ve `termux-api` paketi gerekir (betik kurar).
- Telefon açılınca otomatik başlatma için **Termux:Boot** uygulaması gerekir.

### Bilgisayar
```bash
git clone https://github.com/yuzay26-del/lanradar && cd lanradar
python lanradar.py            # cloudflared yoksa GitHub'dan indirilir ve SHA256 ile doğrulanır
```

## Telegram kurulumu
1. @BotFather'dan bot oluşturun ve token'ı alın.
2. Panoda ⚙️ Ayarlar → Telegram bölümüne token'ı yazıp kaydedin. Chat ID'yi henüz boş bırakın.
3. Telegram'da bota `/start` yazın. Bot, chat ID'nizi yanıt olarak söyler.
4. Chat ID'yi panoya yazıp kaydedin. Bota deneme mesajı gelir; artık `/menu` ile her şeyi Telegram'dan yönetebilirsiniz.

Bota istediğiniz an konum gönderebilirsiniz; hangi ağa ait olduğunu sorar.
Aynı bot aynı anda yalnızca bir kopyada çalışır. APK ve Termux'u birlikte çalıştıracaksanız iki ayrı bot kullanın.

## Gizlilik
- Tüm veriler cihazınızdaki SQLite veritabanında durur: Android'de uygulama klasöründe, diğerlerinde `~/.lanradar/`.
- Adres bulma açıksa koordinatlar OpenStreetMap Nominatim'e gönderilir. Ayarlardan kapatabilirsiniz.
- Harita karoları OpenStreetMap'ten yüklenir.

## Geliştirme
```bash
python -m unittest discover -s tests -v      # testler (internet gerektirmez)
python lanradar.py --selftest
```
APK derlemesi için [android/README.md](android/README.md) dosyasına bakın.

**Yeni sürüm yayınlamak:** `lanradar.py` içindeki `__version__` ve `android/app/build.gradle.kts` içindeki
`versionName`/`versionCode` yükseltilir, commit edilir, sonra `bash scripts/release.sh`.
Betik testleri çalıştırır, APK'ları derleyip imzayı doğrular, `vX.Y.Z` etiketini gönderir ve APK'lar ekli GitHub sürümünü oluşturur.

Üçüncü taraf bileşenler: [Leaflet](https://leafletjs.com) 1.9.4 (BSD-2, `lanradar_static/LEAFLET-LICENSE`),
[xterm.js](https://xtermjs.org) 5.5 (MIT), [cloudflared](https://github.com/cloudflare/cloudflared) (Apache-2.0, Termux paketi).
