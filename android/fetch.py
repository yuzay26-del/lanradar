"""APK derlemesi için cloudflared'i indirir (depoda tutulmaz: her biri ~27 MB).

Termux'un Android (bionic) için derlediği cloudflared paketi kullanılır: Android DNS'i ile çalışır.
Paketlerin SHA256 değerleri Termux paket indeksinden doğrulanır.

Kullanım:  python android/fetch.py            (yoksa indirir)
           python android/fetch.py --force    (yeniden indirir)
Çıktı:     android/app/src/main/jniLibs/<abi>/libcloudflared.so
"""
import hashlib
import io
import sys
import tarfile
import urllib.request
from pathlib import Path

OUT = Path(__file__).resolve().parent / "app" / "src" / "main" / "jniLibs"
BASE = "https://packages-cf.termux.dev/apt/termux-main"
FORCE = "--force" in sys.argv


def get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "lanradar-build"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


def parse_packages(text: str):
    for block in text.split("\n\n"):
        f = {}
        for line in block.splitlines():
            if ":" in line and not line.startswith(" "):
                k, v = line.split(":", 1)
                f[k] = v.strip()
        yield f


def ar_members(data: bytes):
    assert data[:8] == b"!<arch>\n", "geçersiz .deb"
    i = 8
    while i < len(data):
        h = data[i:i + 60]
        name = h[:16].decode().strip().rstrip("/")
        size = int(h[48:58])
        yield name, data[i + 60:i + 60 + size]
        i += 60 + size + (size & 1)


for arch, abi in (("aarch64", "arm64-v8a"), ("arm", "armeabi-v7a")):
    dst = OUT / abi / "libcloudflared.so"
    if dst.exists() and not FORCE:
        print(f"{abi}: zaten var ({dst.stat().st_size // 1024} KB) — yeniden indirmek için --force")
        continue
    pk = get(f"{BASE}/dists/stable/main/binary-{arch}/Packages").decode()
    meta = next(p for p in parse_packages(pk) if p.get("Package") == "cloudflared")
    deb = get(f"{BASE}/{meta['Filename']}")
    if hashlib.sha256(deb).hexdigest() != meta["SHA256"]:
        sys.exit(f"{abi}: SHA256 uyuşmuyor, dosya kullanılmadı!")
    data = next(d for n, d in ar_members(deb) if n.startswith("data.tar"))
    tf = tarfile.open(fileobj=io.BytesIO(data))
    m = next(x for x in tf.getmembers() if x.name.endswith("/bin/cloudflared"))
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(tf.extractfile(m).read())
    print(f"cloudflared {meta['Version']} {abi}: {dst.stat().st_size // 1024} KB (SHA256 doğrulandı)")
