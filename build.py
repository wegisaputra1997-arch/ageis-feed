"""Membuat public/signatures.json dari feed ancaman. Hanya pustaka standar Python."""
import io, ipaddress, json, os, re, sys, time, urllib.parse, urllib.request, zipfile
from datetime import datetime, timezone

OUT = "public/signatures.json"
KEY = os.environ.get("ABUSE_CH_AUTH_KEY", "").strip()
# OpenPhish: nyalakan HANYA jika sudah punya izin tertulis dari OpenPhish.
USE_OPENPHISH = os.environ.get("ENABLE_OPENPHISH", "").lower() == "true"
MAX_HASHES, MAX_HOSTS = 5000, 5000
# Layanan bersama: jangan diblokir satu domain penuh.
SHARED = ("github.com", "githubusercontent.com", "github.io", "gitlab.com", "google.com",
          "googleapis.com", "googleusercontent.com", "dropbox.com", "dropboxusercontent.com",
          "discordapp.com", "discordapp.net", "discord.com", "telegram.org", "t.me",
          "onedrive.live.com", "sharepoint.com", "amazonaws.com", "bitbucket.org",
          "mediafire.com", "cloudflare.com", "weebly.com", "blogspot.com", "pages.dev",
          "workers.dev", "web.app", "firebaseapp.com")


def fetch(url, data=None, headers=None, tries=4):
    req = urllib.request.Request(url, data=data,
                                 headers={"User-Agent": "aegis-feed/1.0", **(headers or {})})
    for n in range(1, tries + 1):
        try:
            with urllib.request.urlopen(req, timeout=90) as res:
                return res.read()
        except Exception as e:
            code = getattr(e, "code", 0)
            if n == tries or 400 <= code < 500:  # 4xx: percuma diulang
                raise
            time.sleep(20 * n)


def host_of(url):
    try:
        host = (urllib.parse.urlsplit(url.strip()).hostname or "").rstrip(".")
    except ValueError:
        return None
    if not host or any(host == s or host.endswith("." + s) for s in SHARED):
        return None
    try:
        return host if ipaddress.ip_address(host).is_global else None
    except ValueError:
        return host if "." in host else None


def malwarebazaar():
    body = urllib.parse.urlencode({"query": "get_taginfo", "tag": "android", "limit": 1000}).encode()
    res = json.loads(fetch("https://mb-api.abuse.ch/api/v1/", body, {"Auth-Key": KEY}))
    if res.get("query_status") != "ok":
        raise RuntimeError(res.get("query_status"))
    found = [d.get("sha256_hash", "").lower() for d in res["data"]]
    return [h for h in found if re.fullmatch(r"[0-9a-f]{64}", h)]


def parse_urlhaus(raw):
    if raw[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            raw = z.read(z.namelist()[0])
    # baris hostfile: "127.0.0.1<tab>domain"
    lines = (l.split() for l in raw.decode("utf-8", "replace").splitlines() if not l.startswith("#"))
    hosts = (host_of("http://" + p[-1]) for p in lines if p)
    return list(dict.fromkeys(h for h in hosts if h))


def urlhaus():
    return parse_urlhaus(fetch(f"https://urlhaus-api.abuse.ch/v2/files/exports/{KEY}/hostfile.txt"))


def openphish():
    text = fetch("https://openphish.com/feed.txt").decode("utf-8", "replace")
    return list(dict.fromkeys(h for h in map(host_of, text.splitlines()) if h))


def main():
    try:
        with open(OUT, encoding="utf-8") as f:
            old = json.load(f)
    except (OSError, ValueError):
        old = {}

    sources = {"malwarebazaar": malwarebazaar, "urlhaus": urlhaus}
    if USE_OPENPHISH:
        sources["openphish"] = openphish

    results, status = {}, {}
    for name, func in sources.items():
        try:
            results[name] = func()
            if not results[name]:
                raise RuntimeError("hasil kosong")
            status[name] = "ok"
        except Exception as e:
            status[name] = "gagal"
            print(f"{name}: {str(e).replace(KEY or chr(0), '***')}", file=sys.stderr)

    if "ok" not in status.values():
        sys.exit("Semua sumber gagal; file lama tidak diubah.")

    # Hash lama dipertahankan (terbaru di depan). Domain diganti, kecuali sumbernya gagal.
    hashes = list(dict.fromkeys((results.get("malwarebazaar") or []) + old.get("sha256", [])))
    domains = {}
    for name in ("urlhaus", "openphish"):
        if name in sources:
            domains[name] = (results[name] if status[name] == "ok"
                             else old.get("domains", {}).get(name, []))[:MAX_HOSTS]

    now = datetime.now(timezone.utc)
    out = {"schema": 1, "version": int(now.timestamp()),
           "generated_at": now.isoformat(timespec="seconds"), "status": status,
           "sha256": hashes[:MAX_HASHES], "domains": domains}
    os.makedirs("public", exist_ok=True)
    with open(OUT + ".tmp", "w", encoding="utf-8") as f:
        json.dump(out, f, separators=(",", ":"))
    os.replace(OUT + ".tmp", OUT)
    print(status, len(out["sha256"]), "hash,", {k: len(v) for k, v in domains.items()})


if __name__ == "__main__":
    main()
