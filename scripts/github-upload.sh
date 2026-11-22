#!/usr/bin/env bash
# LAN Radar'ı GitHub'a yükler (Termux'ta veya bilgisayarda). Yüklemeden önce ve sonra kontrol eder:
#   1. İmza anahtarı / şifre dosyası commit'e girmiş mi? (girmişse durur)
#   2. GitHub'da burada olmayan commit var mı? (varsa zorla yazmaz, durur)
#   3. Yüklemeden sonra GitHub'daki commit yerel commit ile aynı mı?
#
# Kullanım:  bash scripts/github-upload.sh [-r https://github.com/KULLANICI/lanradar.git] [-b main] [-m "mesaj"] [--check]
set -euo pipefail

REMOTE_URL="${LANRADAR_REMOTE:-}"
BRANCH="main"
MESSAGE=""
CHECK_ONLY=0
while [ $# -gt 0 ]; do
  case "$1" in
    -r) REMOTE_URL="$2"; shift 2 ;;
    -b) BRANCH="$2"; shift 2 ;;
    -m) MESSAGE="$2"; shift 2 ;;
    --check) CHECK_ONLY=1; shift ;;
    -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
    *) echo "Bilinmeyen seçenek: $1" >&2; exit 2 ;;
  esac
done

say()  { printf '\033[1;36m▸ %s\033[0m\n' "$*"; }
ok()   { printf '\033[1;32m✓ %s\033[0m\n' "$*"; }
warn() { printf '\033[1;33m! %s\033[0m\n' "$*"; }
die()  { printf '\033[1;31m✗ %s\033[0m\n' "$*" >&2; exit 1; }

command -v git >/dev/null || die "git yok. Termux'ta: pkg install git"
cd "$(dirname "${BASH_SOURCE[0]}")/.."
[ -f lanradar.py ] || die "Bu betik LAN Radar deposunun içinde çalışmalı."

if [ ! -d .git ]; then
  [ "$CHECK_ONLY" = 1 ] && { warn "Bu klasör henüz git deposu değil."; exit 3; }
  say "Yerel git deposu oluşturuluyor"
  git init -q -b "$BRANCH"
fi

if [ -n "$(git status --porcelain)" ]; then
  if [ "$CHECK_ONLY" = 1 ]; then
    warn "Commit edilmemiş değişiklikler var:"; git status --short | head -20
  else
    say "Değişiklikler commit ediliyor"
    git add -A
    git commit -q -m "${MESSAGE:-LAN Radar güncellemesi $(date '+%Y-%m-%d %H:%M')}"
  fi
fi

# Gizli dosya kontrolü (gitignore'a rağmen elle eklenmiş olabilir)
if git ls-files | grep -E '(\.jks|\.keystore|keystore\.properties|inventory\.db)$' >/dev/null; then
  git ls-files | grep -E '(\.jks|\.keystore|keystore\.properties|inventory\.db)$' >&2
  die "İmza anahtarı veya veritabanı depoda! 'git rm --cached <dosya>' ile çıkarın."
fi

if [ -z "$REMOTE_URL" ]; then
  REMOTE_URL="$(git remote get-url origin 2>/dev/null || true)"
fi
[ -n "$REMOTE_URL" ] || die "GitHub adresi yok. Örnek: bash scripts/github-upload.sh -r https://github.com/KULLANICI/lanradar.git"
git remote get-url origin >/dev/null 2>&1 || git remote add origin "$REMOTE_URL"

LOCAL="$(git rev-parse HEAD)"
say "GitHub kontrol ediliyor: $REMOTE_URL"
REMOTE="$(git ls-remote origin "refs/heads/$BRANCH" 2>/dev/null | cut -f1 || true)"
if [ "$REMOTE" = "$LOCAL" ]; then
  ok "GitHub zaten güncel ($BRANCH @ ${LOCAL:0:7})"; exit 0
fi
if [ -n "$REMOTE" ]; then
  git fetch -q origin "$BRANCH" || die "GitHub'dan alınamadı."
  git merge-base --is-ancestor "origin/$BRANCH" HEAD \
    || die "GitHub'da burada olmayan değişiklikler var. Önce: git pull --rebase origin $BRANCH"
fi
[ "$CHECK_ONLY" = 1 ] && { warn "Yüklenmemiş commit var (yerel ${LOCAL:0:7}, GitHub ${REMOTE:0:7})."; exit 4; }

say "Yükleniyor"
git push -u origin "HEAD:$BRANCH"
AFTER="$(git ls-remote origin "refs/heads/$BRANCH" | cut -f1)"
[ "$AFTER" = "$LOCAL" ] || die "Yükleme doğrulanamadı (GitHub: ${AFTER:0:7}, yerel: ${LOCAL:0:7})."
ok "GitHub güncel: $BRANCH @ ${LOCAL:0:7}"
