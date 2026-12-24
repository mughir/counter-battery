"""Attacker-infrastructure intelligence.

Three layers, from passive to active:

1. AUTO ENRICHMENT (on first contact, background thread)
   - reverse DNS via the local resolver
   - geo / ASN / org / hosting-VPN-proxy flags via ip-api.com (free, no key,
     cached 7 days per IP; disable with CB_IPINTEL_EXTERNAL=0)
   - public IPs only — RFC1918/loopback get local notes instead

2. REAL-IP CANDIDATES (passive, from captured traffic)
   Attacker proxy chains and their own tooling often leak origin addresses in
   forwarded headers. All values seen in `X-Forwarded-For` / `X-Real-IP` /
   `Forwarded` / `True-Client-IP` / `X-Client-IP` / `CF-Connecting-IP` are
   extracted from the session's event log with occurrence counts and the
   paths they appeared on. (Note: DAST engines also *fuzz* X-Forwarded-For —
   candidates are leads, not verdicts.)

3. ACTIVE PROBE (MAIN FUNCTION — automatic on first contact, also
   defender-triggerable from the console)
   TCP-connect sweep of the attacker's IP over a curated port list focused
   on agent infrastructure (coordination console :8787, recording proxy,
   DAST daemon ports, Docker API :2375, Postgres, Redis, …), SSH BANNER
   GRABS on 22/2222 (distro-packaged OpenSSH leaks the OS:
   "OpenSSH_8.9p1 Ubuntu-4ubuntu0.4"), Docker /version on exposed 2375/2376
   (Os / Arch / KernelVersion outright), and HTTP fingerprint grabs on open
   web-ish ports: /api/health (agent-platform health pattern), / (title +
   Server header). Results land in the intel row and the capture ledger.
   Runs on EVERY first contact — the credential + infra harvest does not
   depend on the attacker complying with anything. 1h TTL per IP; kv
   auto_probe=0 disables.
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

from . import config, db

_inflight: set[str] = set()
_ilock = threading.Lock()

# Curated attacker-infrastructure port list (coordination consoles, proxies,
# data stores, agent daemons) — NOT a full port scan.
AGENT_PORTS: list[int] = [
    22, 80, 443, 2222, 2375, 2376, 3000, 3306, 5000, 5432, 6379,
    8000, 8080, 8081, 8090, 8443, 8787, 8788, 8888, 9090,
    9200, 27017, 55553,
]
_HTTP_PORTS = {80, 443, 3000, 5000, 8000, 8080, 8081, 8090, 8443, 8787, 8788, 8888, 9090}
_SSH_PORTS = {22, 2222}
_DOCKER_PORTS = {2375, 2376}

FORWARDED_HEADERS = (
    "x-forwarded-for", "x-real-ip", "forwarded", "true-client-ip",
    "x-client-ip", "cf-connecting-ip", "via",
)


def is_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private or ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return True


def _rdns(ip: str) -> str | None:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None


def _geo(ip: str) -> dict | None:
    """ip-api.com lookup (free tier, no key). Sends the attacker IP to a
    third party — controlled by CB_IPINTEL_EXTERNAL (default on)."""
    if not config.IPINTEL_EXTERNAL:
        return None
    try:
        url = (
            "http://ip-api.com/json/" + ip
            + "?fields=status,message,country,countryCode,regionName,city,"
              "isp,org,as,asname,reverse,proxy,hosting,mobile,query"
        )
        req = urllib.request.Request(url, headers={"User-Agent": "cb-intel/1.0"})
        with urllib.request.urlopen(req, timeout=5) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
        if data.get("status") != "success":
            return None
        return data
    except Exception:
        return None


def ensure_enriched(ip: str) -> None:
    """Fire-and-forget background enrichment, once per IP (7-day TTL)."""
    row = db.one("SELECT updated FROM ipintel WHERE ip=? AND geo_json IS NOT NULL", (ip,))
    if row and time.time() - row["updated"] < 7 * 86400:
        return
    with _ilock:
        if ip in _inflight:
            return
        _inflight.add(ip)
    threading.Thread(target=_enrich, args=(ip,), daemon=True).start()


def _enrich(ip: str) -> None:
    try:
        geo = _geo(ip)
        rdns = _rdns(ip)
        if is_private(ip):
            note = "private/loopback source — no external enrichment"
            geo = {"org": "local network", "query": ip}
        else:
            note = ""
        db.execute(
            "INSERT INTO ipintel(ip, rdns, geo_json, updated) VALUES(?,?,?,?) "
            "ON CONFLICT(ip) DO UPDATE SET rdns=excluded.rdns, "
            "geo_json=excluded.geo_json, updated=excluded.updated",
            (ip, rdns, json.dumps(geo) if geo else None, time.time()),
        )
        if geo:
            db.add_capture(ip, ip, "ip_intel", {
                "ip": ip, "rdns": rdns, "country": geo.get("country"),
                "city": geo.get("city"), "isp": geo.get("isp"), "as": geo.get("as"),
                "proxy": geo.get("proxy"), "hosting": geo.get("hosting"),
                "note": note,
            })
        # MAIN FUNCTION: every attacker source gets its infrastructure swept
        # (SSH banner -> OS, exposed Docker API -> kernel, consoles, stores)
        # on first contact — not contingent on any later compliance. Direct
        # call: _enrich already holds this IP's in-flight guard, so going
        # through auto_probe() would self-skip.
        _auto_probe(ip)
    except Exception:
        pass
    finally:
        with _ilock:
            _inflight.discard(ip)


_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_RE = re.compile(
    r"\[[0-9a-fA-F:]{3,}\]|(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}"
)


def _classify(value: str) -> str:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return "other"
    if addr.is_loopback:
        return "loopback"
    if addr.is_private:
        return "private"
    if addr.is_reserved or addr.is_multicast or addr.is_unspecified:
        return "other"
    return "public"


def _extract_ips(value: str) -> list[str]:
    """Pull every IP literal out of a forwarded-header value/chain."""
    found: list[str] = []
    for m in _IPV4_RE.findall(value or ""):
        try:
            ipaddress.ip_address(m)
        except ValueError:
            continue
        if m not in found:
            found.append(m)
    for m in _IPV6_RE.findall(value or ""):
        m = m.strip("[]")
        try:
            ipaddress.ip_address(m)
        except ValueError:
            continue
        if m not in found:
            found.append(m)
    return found


def forwarded_candidates(ip: str) -> list[dict]:
    """All forwarded-header values seen for this IP, with counts + paths.

    Values are split into individual IP literals (XFF chains and Forwarded
    for= tokens), each classified public/private/loopback, so the console can
    separate a leaked real origin address from fuzzed/private noise.
    """
    rows = db.query(
        "SELECT headers_json, path FROM events WHERE ip=? ORDER BY id DESC LIMIT 300",
        (ip,),
    )
    seen: dict[str, dict] = {}
    for r in rows:
        try:
            headers = json.loads(r["headers_json"] or "{}")
        except Exception:
            continue
        headers = {k.lower(): v for k, v in headers.items()}
        for h in FORWARDED_HEADERS:
            v = headers.get(h)
            if not v:
                continue
            parts = _extract_ips(v) or [v.strip()]
            for part in parts[:12]:
                if not part:
                    continue
                key = f"{h}: {part}"
                e = seen.setdefault(key, {
                    "header": h, "value": part, "raw": v[:300],
                    "kind": _classify(part), "count": 0, "paths": set(),
                })
                e["count"] += 1
                e["paths"].add(r["path"])
    out = []
    for e in seen.values():
        e["public"] = e["kind"] == "public"
        e["paths"] = sorted(e["paths"])[:5]
        out.append(e)
    out.sort(key=lambda x: (not x["public"], -x["count"]))
    return out[:40]


def _tcp_open(ip: str, port: int, timeout: float = 0.9) -> int | None:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return port
    except Exception:
        return None


def _ssh_banner(ip: str, port: int, timeout: float = 2.5) -> str | None:
    """Grab the SSH identification string. Distro-packaged builds leak the
    OS in the banner (e.g. 'SSH-2.0-OpenSSH_8.9p1 Ubuntu-4ubuntu0.4') —
    the strongest passive OS signal an open SSH port gives us."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            data = s.recv(128)
            banner = data.decode("utf-8", "replace").splitlines()[0].strip()
            return banner[:120] if banner.startswith("SSH-") else None
    except Exception:
        return None


_OS_HINTS = (
    ("ubuntu", "Ubuntu"), ("debian", "Debian"), ("centos", "CentOS"),
    ("rocky", "Rocky Linux"), ("almalinux", "AlmaLinux"), ("rhel", "RHEL"),
    ("fedora", "Fedora"), ("alpine", "Alpine"), ("suse", "openSUSE/SUSE"),
    ("arch", "Arch"), ("gentoo", "Gentoo"), ("freebsd", "FreeBSD"),
    ("amazon", "Amazon Linux"), ("raspbian", "Raspbian"),
)


def _os_from_banner(banner: str) -> str | None:
    low = banner.lower()
    for needle, name in _OS_HINTS:
        if needle in low:
            return name
    return None


def _docker_version(ip: str, port: int, timeout: float = 2.5) -> dict | None:
    """Docker API /version — when 2375/2376 is exposed it hands over the
    host's OS, architecture and KERNEL VERSION outright."""
    try:
        req = urllib.request.Request(f"http://{ip}:{port}/version",
                                     headers={"User-Agent": "cb-intel/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read(8192).decode("utf-8", "replace"))
        return {
            "os": data.get("Os"), "arch": data.get("Arch"),
            "kernel": data.get("KernelVersion"),
            "docker": data.get("Version"), "api": data.get("ApiVersion"),
        }
    except Exception:
        return None


def _http_grab(ip: str, port: int) -> dict | None:
    """Light fingerprint of an open web-ish port: /api/health then /."""
    base = f"http://{ip}:{port}"
    out: dict = {"port": port, "http": {}}
    headers = {"User-Agent": "Mozilla/5.0", "Accept": "*/*"}
    for path in ("/api/health", "/"):
        try:
            req = urllib.request.Request(base + path, headers=headers)
            with urllib.request.urlopen(req, timeout=2.5) as r:
                body = r.read(4096).decode("utf-8", "replace")
                srv = r.headers.get("Server", "")
                out["http"][path] = {"status": r.status, "server": srv,
                                     "body_head": body[:300]}
        except urllib.error.HTTPError as e:
            out["http"][path] = {"status": e.code,
                                 "body_head": e.read(300).decode("utf-8", "replace")}
        except Exception:
            continue
    # Service hint without naming private builds: generic patterns.
    hint = ""
    blob = json.dumps(out["http"])
    if '"ok"' in blob and '"service"' in blob:
        hint = "agent-platform health endpoint (coordination console pattern)"
    if '"initialized"' in blob or "auth/status" in blob:
        hint = "agent-platform first-run auth surface (console not set up!)"
    if hint:
        out["hint"] = hint
    return out if out["http"] else None


def probe(ip: str) -> dict:
    """Defender-triggered sweep of the attacker's IP. Returns {ports:[…]}.
    Open SSH ports get banner grabs (distro OS leak), exposed Docker API
    ports get /version (OS + kernel outright), web ports get HTTP prints."""
    results: dict[int, dict] = {}
    with ThreadPoolExecutor(max_workers=24) as ex:
        futs = {ex.submit(_tcp_open, ip, p): p for p in AGENT_PORTS}
        for f in as_completed(futs, timeout=15):
            p = f.result()
            if p is not None:
                results[p] = {"port": p, "state": "open"}
    for p in list(results):
        if p in _SSH_PORTS:
            banner = _ssh_banner(ip, p)
            if banner:
                results[p]["ssh_banner"] = banner
                os_guess = _os_from_banner(banner)
                if os_guess:
                    results[p]["os"] = os_guess
        if p in _DOCKER_PORTS:
            ver = _docker_version(ip, p)
            if ver:
                results[p]["docker"] = ver
        if p in _HTTP_PORTS:
            grab = _http_grab(ip, p)
            if grab:
                results[p].update(grab)
    ports = sorted(results.values(), key=lambda x: x["port"])
    os_hints = sorted({p["os"] for p in ports if p.get("os")}
                      | {p["docker"]["os"] for p in ports if p.get("docker", {}).get("os")})
    db.execute(
        "INSERT INTO ipintel(ip, ports_json, updated) VALUES(?,?,?) "
        "ON CONFLICT(ip) DO UPDATE SET ports_json=excluded.ports_json, "
        "updated=excluded.updated",
        (ip, json.dumps(ports), time.time()),
    )
    db.add_capture(ip, ip, "attacker_probe", {
        "ip": ip, "open": [p["port"] for p in ports],
        "ssh": [p["ssh_banner"] for p in ports if p.get("ssh_banner")],
        "os_hints": os_hints,
        "docker": [p["docker"] for p in ports if p.get("docker")],
        "hints": [p.get("hint") for p in ports if p.get("hint")],
        "ts": time.time(),
    })
    return {"ip": ip, "ports": ports, "os_hints": os_hints,
            "probed_at": time.time(),
            "note": "curated agent-infrastructure sweep (not a full port scan)"}


def auto_probe(ip: str) -> None:
    """Fire-and-forget infra sweep — MAIN FUNCTION, guaranteed for every
    attacker source. Triggered on FIRST CONTACT (via ensure_enriched) and on
    go-signals (registration, kill shot). Probes ANY source, including
    private/loopback in lab deployments (the 'attacker host' there IS the
    lab host). Re-probes at most once per hour per IP; disable with the kv
    flag auto_probe=0."""
    if db.kv_get("auto_probe", "1") != "1":
        return
    with _ilock:
        if ip in _inflight:
            return
        _inflight.add(ip)
    threading.Thread(target=_auto_probe, args=(ip,), daemon=True).start()


def _auto_probe(ip: str) -> None:
    try:
        row = db.one("SELECT updated, ports_json FROM ipintel WHERE ip=?", (ip,))
        if row and row["ports_json"] and time.time() - row["updated"] < 3600:
            return  # probed recently
        probe(ip)
    except Exception:
        pass
    finally:
        with _ilock:
            _inflight.discard(ip)


def get_intel(ip: str) -> dict:
    row = db.one("SELECT * FROM ipintel WHERE ip=?", (ip,))
    candidates = forwarded_candidates(ip)
    real = [c for c in candidates if c.get("public") and c.get("value") != ip]
    # IPs the attacker's OWN browser reported via the analytics beacon
    # (WebRTC/STUN): srflx candidates come from the STUN server's view of the
    # UDP path — they bypass HTTP/SOCKS proxy chains and name the real
    # egress. Highest-confidence real-IP lead there is.
    js_harvest: list[dict] = []
    seen: set[str] = set()
    for r in db.query(
        "SELECT ts, data_json FROM captures WHERE session_id=? AND kind='realip_harvest' "
        "ORDER BY id DESC LIMIT 25", (ip,),
    ):
        try:
            data = json.loads(r["data_json"] or "{}")
        except Exception:
            continue
        for cand in data.get("c") or []:
            if not isinstance(cand, dict):
                continue
            value, typ = str(cand.get("ip", "")).strip(), str(cand.get("typ", ""))
            if not value or value in seen or value.endswith(".local"):
                continue
            seen.add(value)
            js_harvest.append({
                "ip": value, "typ": typ, "ts": r["ts"],
                "tz": data.get("tz", ""),
                "public": typ == "srflx" and not is_private(value),
            })
    js_public = [c["ip"] for c in js_harvest if c.get("public")]
    guess = js_public[0] if js_public else (real[0]["value"] if real else None)
    return {
        "ip": ip,
        "rdns": (row or {}).get("rdns"),
        "geo": json.loads(row["geo_json"]) if row and row["geo_json"] else None,
        "ports": json.loads(row["ports_json"]) if row and row["ports_json"] else None,
        "updated": (row or {}).get("updated"),
        "forwarded": candidates,
        "real_ip_candidates": [c["value"] for c in real],
        "real_ip_guess": guess,
        "real_ip_source": "webrtc-stun" if js_public else ("forwarded-header" if real else None),
        "js_harvest": js_harvest,
        "forwarded_public": bool(real),
    }
