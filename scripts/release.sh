#!/usr/bin/env bash
# Yeni LAN Radar sürümünü GitHub'da yayınlar (otomatik güncellemenin kaynağı):
#   1. Çalışma ağacı temiz mi, sürüm numaraları (lanradar.py ↔ APK) aynı mı?
#   2. Testler ve sistem testi
#   3. APK'lar (arm64, arm32) derlenir ve imza doğrulanır
#   4. vX.Y.Z etiketi + main GitHub'a gönderilir
#   5. GitHub sürümü (Release) oluşturulur, APK'lar eklenir
# Termux/bilgisayar kurulumları bu sürümü 6 saat içinde kendiliğinden kurar; Android uygulaması
# açılınca "İndir ve kur" sorar.
#
# Kullanım (Windows'ta Git Bash):  bash scripts/release.sh [-m "sürüm notu"] [--no-apk]
# Gerekenler: GitHub girişi (git credential-manager github login), JDK 17, Android SDK, imza anahtarı.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

NOTES=""
BUILD_APK=1
while [ $# -gt 0 ]; do
  case "$1" in
    -m) NOTES="$2"; shift 2 ;;
    --no-apk) BUILD_APK=0; shift ;;
    -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
    *) echo "Bilinmeyen seçenek: $1" >&2; exit 2 ;;
  esac
done

say()  { printf '\033[1;36m▸ %s\033[0m\n' "$*"; }
ok()   { printf '\033[1;32m✓ %s\033[0m\n' "$*"; }
die()  { printf '\033[1;31m✗ %s\033[0m\n' "$*" >&2; exit 1; }

REPO="${LANRADAR_REPO:-yuzay26-del/lanradar}"
PY="$(command -v python3 >/dev/null 2>&1 && python3 -c '' 2>/dev/null && echo python3 || echo python)"
VER="$(sed -n 's/^__version__ = "\(.*\)"/\1/p' lanradar.py)"
APKVER="$(sed -n 's/.*versionName = "\(.*\)".*/\1/p' android/app/build.gradle.kts)"
TAG="v$VER"
[ -n "$VER" ] || die "lanradar.py içinde __version__ bulunamadı"
[ "$VER" = "$APKVER" ] || die "Sürümler farklı: lanradar.py $VER, APK $APKVER (android/app/build.gradle.kts)"
[ "$(git rev-parse --abbrev-ref HEAD)" = main ] || die "main dalında değilsiniz"
[ -z "$(git status --porcelain)" ] || die "Commit edilmemiş değişiklik var (git status)"
git rev-parse -q --verify "refs/tags/$TAG" >/dev/null && die "$TAG etiketi zaten var; önce sürümü yükseltin"
if git ls-files | grep -Ei '\.jks$|keystore\.properties|\.db$' >/dev/null; then die "İmza anahtarı/veritabanı depoda!"; fi

TOKEN="$(printf 'protocol=https\nhost=github.com\n\n' | GIT_TERMINAL_PROMPT=0 git credential fill 2>/dev/null | sed -n 's/^password=//p')"
[ -n "$TOKEN" ] || die "GitHub girişi yok: git credential-manager github login"
api() { curl -sS -H "Authorization: Bearer $TOKEN" -H "Accept: application/vnd.github+json" -H "User-Agent: lanradar-release" "$@"; }

say "Testler ($VER)"
PYTHONIOENCODING=utf-8 "$PY" -m unittest discover -s tests >/dev/null 2>&1 || { PYTHONIOENCODING=utf-8 "$PY" -m unittest discover -s tests; die "Testler başarısız"; }
PYTHONIOENCODING=utf-8 "$PY" lanradar.py --selftest >/dev/null || die "Sistem testi başarısız"
ok "Testler geçti"

mkdir -p dist
APKS=()
if [ "$BUILD_APK" = 1 ]; then
  say "APK derleniyor"
  [ -f android/app/src/main/jniLibs/arm64-v8a/libcloudflared.so ] || "$PY" android/fetch.py
  GRADLE="${GRADLE:-/c/Android/gradle-8.10.2/bin/gradle.bat}"
  if [[ "$GRADLE" == *.bat ]]; then
    (cd android && cmd.exe //c "$(cygpath -w "$GRADLE")" assembleRelease --no-daemon --console=plain -q) || die "APK derlenemedi"
  else
    (cd android && "$GRADLE" assembleRelease --no-daemon --console=plain -q) || die "APK derlenemedi"
  fi
  SIGNER="$(ls -d /c/Android/build-tools/*/apksigner.bat 2>/dev/null | tail -1 || true)"
  for abi in arm64 arm32; do
    src="android/app/build/outputs/apk/$abi/release/app-$abi-release.apk"
    dst="dist/LanRadar-$VER-$abi.apk"
    [ -f "$src" ] || die "$src yok"
    cp "$src" "$dst"
    if [ -n "$SIGNER" ]; then cmd.exe //c "$(cygpath -w "$SIGNER")" verify "$(cygpath -w "$dst")" || die "$dst imzası geçersiz"; fi
    APKS+=("$dst")
  done
  ok "APK'lar: ${APKS[*]}"
fi

say "Etiket ve gönderim: $TAG"
PREV="$(git describe --tags --abbrev=0 2>/dev/null || true)"
git tag -a "$TAG" -m "LAN Radar $VER"
GIT_TERMINAL_PROMPT=0 git push origin main "$TAG"

if [ -z "$NOTES" ]; then
  RANGE="${PREV:+$PREV..}HEAD"
  NOTES="$(git log --no-merges --format='- %s' $RANGE | grep -v '^- Merge' | head -40)"
fi
NOTES="$NOTES

**Kurulum**
- Android: LanRadar-$VER-arm64.apk (çoğu telefon) veya -arm32.apk. Uygulama açılınca güncellemeyi kendisi önerir.
- Termux: lanradar kendiliğinden günceller (ya da: lanradar-guncelle)."

say "GitHub sürümü oluşturuluyor"
BODY="$("$PY" -c 'import json,sys; print(json.dumps({"tag_name":sys.argv[1],"name":"LAN Radar "+sys.argv[2],"body":sys.argv[3],"draft":False,"prerelease":False}))' "$TAG" "$VER" "$NOTES")"
REL="$(api -X POST "https://api.github.com/repos/$REPO/releases" --data-binary "$BODY")"
RID="$(printf '%s' "$REL" | "$PY" -c 'import json,sys; print(json.load(sys.stdin).get("id",""))')"
[ -n "$RID" ] || die "Sürüm oluşturulamadı: $REL"
for f in "${APKS[@]}"; do
  name="$(basename "$f")"
  code="$(api -o /dev/null -w '%{http_code}' -X POST -H "Content-Type: application/vnd.android.package-archive" \
          --data-binary @"$f" "https://uploads.github.com/repos/$REPO/releases/$RID/assets?name=$name")"
  [ "$code" = 201 ] || die "$name yüklenemedi (HTTP $code)"
  ok "Yüklendi: $name"
done
unset TOKEN
ok "Yayında: https://github.com/$REPO/releases/tag/$TAG"
