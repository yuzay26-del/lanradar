#!/usr/bin/env bash
# LAN Radar Termux kurulumu / güncellemesi.
#
# Kullanım:
#   bash scripts/install-termux.sh [--no-boot] [--no-api] [--evet]
#   curl -fsSL https://raw.githubusercontent.com/yuzay26-del/lanradar/main/scripts/install-termux.sh | bash
#
#   --no-boot  Telefon açılınca otomatik başlatmayı (Termux:Boot) kurma
#   --no-api   termux-api paketini kurma (Wi-Fi adı ve konum için gerekir)
#   --evet     Soru sorma, varsayılanları kullan
#
# Betik depo klasörünün içinden çalıştırılırsa o kodu kurar; tek başına (curl | bash) çalıştırılırsa
# depoyu ~/lanradar klasörüne GitHub'dan indirir. Güncelleme: lanradar-guncelle
set -euo pipefail

REPO_URL="${LANRADAR_REPO:-https://github.com/yuzay26-del/lanradar.git}"
WITH_BOOT=1
WITH_API=1
ASSUME_YES=0
while [ $# -gt 0 ]; do
  case "$1" in
    --no-boot) WITH_BOOT=0; shift ;;
    --no-api) WITH_API=0; shift ;;
    --evet|-y) ASSUME_YES=1; shift ;;
    -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
    *) echo "Bilinmeyen seçenek: $1" >&2; exit 2 ;;
  esac
done

say()  { printf '\033[1;36m▸ %s\033[0m\n' "$*"; }
ok()   { printf '\033[1;32m✓ %s\033[0m\n' "$*"; }
warn() { printf '\033[1;33m! %s\033[0m\n' "$*"; }
die()  { printf '\033[1;31m✗ %s\033[0m\n' "$*" >&2; exit 1; }

# curl | bash ile çalışırken bile soruları klavyeden okuyabilmek için /dev/tty kullanılır
ask() {  # ask "soru" varsayılan -> ANSWER
  ANSWER="$2"
  if [ "$ASSUME_YES" = 0 ] && ( : > /dev/tty ) 2>/dev/null; then
    printf '%s ' "$1" > /dev/tty
    IFS= read -r ANSWER < /dev/tty || ANSWER="$2"
    [ -n "$ANSWER" ] || ANSWER="$2"
  fi
}

# Paket yöneticisi, "curl | bash" durumunda betiğin kendisini girdi olarak okumasın
pkg_quiet() { DEBIAN_FRONTEND=noninteractive pkg "$@" </dev/null; }
PKG_OPTS=(-y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)

IS_TERMUX=0
if [ -n "${PREFIX:-}" ] && [[ "$PREFIX" == *com.termux* ]]; then IS_TERMUX=1; fi
BIN_DIR="${PREFIX:-$HOME/.local}/bin"
[ "$IS_TERMUX" = 1 ] || { BIN_DIR="$HOME/.local/bin"; warn "Termux dışında çalışıyor; sistem paketleri kurulmayacak."; }
mkdir -p "$BIN_DIR"

# ---------- Paketler ----------
if [ "$IS_TERMUX" = 1 ]; then
  say "Termux paketleri güncelleniyor"
  pkg_quiet update -y || warn "Paket listesi güncellenemedi; mevcut listeyle devam ediliyor."
  say "Python, git ve cloudflared kuruluyor"
  pkg_quiet install "${PKG_OPTS[@]}" python git cloudflared \
    || die "Paketler kurulamadı. İnternet bağlantısını kontrol edin; 'pkg upgrade' çalıştırıp tekrar deneyin."
  if [ "$WITH_API" = 1 ]; then
    if pkg_quiet install "${PKG_OPTS[@]}" termux-api; then
      ok "termux-api kuruldu (Wi-Fi adı ve konum için ayrıca Termux:API uygulaması gerekir)"
    else
      warn "termux-api kurulamadı; ağ adı ve konum Termux'tan okunamaz (tarayıcı/Telegram konumu yine çalışır)."
    fi
  fi
fi

PY=""
for cand in python3 python; do
  p="$(command -v "$cand" 2>/dev/null || true)"
  if [ -n "$p" ] && "$p" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; then
    PY="$p"; break
  fi
done
[ -n "$PY" ] || die "Python 3.8 veya üstü bulunamadı."
ok "Python: $("$PY" --version)"

# ---------- Kod ----------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || true)"
if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/../lanradar.py" ]; then
  APP_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
  ok "Kod: $APP_DIR"
else
  APP_DIR="${LANRADAR_DIR:-$HOME/lanradar}"
  command -v git >/dev/null || die "git yok: pkg install git"
  if [ -d "$APP_DIR/.git" ]; then
    say "Güncelleniyor: $APP_DIR"
    git -C "$APP_DIR" pull --ff-only || die "git pull başarısız (yerel değişiklik olabilir): cd $APP_DIR && git status"
  else
    say "İndiriliyor: $REPO_URL → $APP_DIR"
    git clone --depth 1 "$REPO_URL" "$APP_DIR" || die "Depo indirilemedi: $REPO_URL"
  fi
fi
[ -f "$APP_DIR/lanradar.py" ] || die "$APP_DIR içinde lanradar.py yok."
[ -f "$APP_DIR/lanradar_static/leaflet.js" ] || warn "lanradar_static/ eksik; terminal ve harita kütüphaneleri internetten (CDN) yüklenecek."

# ---------- Komutlar ----------
cat > "$BIN_DIR/lanradar" <<EOF
#!/usr/bin/env bash
# LAN Radar başlatıcı (install-termux.sh tarafından oluşturuldu)
exec "$PY" "$APP_DIR/lanradar.py" "\$@"
EOF
chmod +x "$BIN_DIR/lanradar"

cat > "$BIN_DIR/lanradar-guncelle" <<EOF
#!/usr/bin/env bash
# LAN Radar'ı GitHub'daki son sürüme günceller
set -e
cd "$APP_DIR"
if [ -d .git ]; then
  git pull --ff-only
else
  echo "Bu kurulum git deposu değil; yeniden kurun: curl -fsSL https://raw.githubusercontent.com/yuzay26-del/lanradar/main/scripts/install-termux.sh | bash"
  exit 1
fi
bash scripts/install-termux.sh --evet --no-boot
echo "Güncellendi. Çalışan LAN Radar'ı kapatıp (Ctrl+C) yeniden başlatın: lanradar"
EOF
chmod +x "$BIN_DIR/lanradar-guncelle"
ok "Komutlar: lanradar, lanradar-guncelle  ($BIN_DIR)"

# ---------- Otomatik başlatma (Termux:Boot) ----------
if [ "$IS_TERMUX" = 1 ] && [ "$WITH_BOOT" = 1 ]; then
  ask "Telefon açılınca LAN Radar otomatik başlasın mı? (Termux:Boot uygulaması gerekir) [E/h]" "E"
  case "$ANSWER" in
    [hHnN]*) warn "Otomatik başlatma kurulmadı." ;;
    *)
      mkdir -p "$HOME/.termux/boot" "$HOME/.lanradar"
      cat > "$HOME/.termux/boot/lanradar.sh" <<EOF
#!/data/data/com.termux/files/usr/bin/sh
# Telefon açılınca LAN Radar'ı başlatır (Termux:Boot)
termux-wake-lock
exec "$BIN_DIR/lanradar" >> "$HOME/.lanradar/boot.log" 2>&1
EOF
      chmod +x "$HOME/.termux/boot/lanradar.sh"
      ok "Termux:Boot betiği: ~/.termux/boot/lanradar.sh (günlük: ~/.lanradar/boot.log)"
      ;;
  esac
fi

# ---------- Kontrol ----------
say "Sistem testi"
"$BIN_DIR/lanradar" --selftest || die "Sistem testi başarısız."

cat <<EOF

$(printf '\033[1;32m')LAN Radar kuruldu.$(printf '\033[0m')
  Başlat:      lanradar           (ilk açılışta panel linki ve terminal şifresi yazılır)
  Güncelle:    lanradar-guncelle
  Arka planda: termux-wake-lock && lanradar

Wi-Fi adı ve konum için: Play Store/F-Droid'den "Termux:API" uygulamasını kurun ve konum izni verin.
Not: Aynı Telegram botunu hem APK hem Termux kullanırsa bot yalnızca birinde çalışır.
EOF
