"""Out-of-band confirmation — the aggressive bait.

Agents embed their own OAST callback URLs in blind probes; a "vulnerable"
target must make that callback for the finding to confirm.

  * FailSafe ARTEX: `{PublicURL}/t/<token>`, token = 12 chars of [a-z2-7];
    ANY normal request to that path registers on their listener
    (oast/oast.go — unknown tokens also answer "ok" but are not persisted).
    Confirmation only lands if the operator's tunnel is reachable.
  * Neo Shrike / Shrike DAST: `http://<host>:<port>/<12-hex-token>` (and
    `<12hex>.oast.local` DNS); a bare TCP connect already registers.
    A confirmed blind RCE makes autopwn fire a Metasploit module at us.

In escalated modes (poison/sabotage/burn/collect/terminate), Counter Battery
parses callback URLs out of probe bodies/queries and performs the callback
itself (short timeout). Bare bait mode never does this.
"""
from __future__ import annotations

import re
import urllib.request

from . import db

# Shrike OAST: 12 lowercase hex chars as URL path or DNS label under .oast.local.
_HTTP_OAST_HEX_RE = re.compile(
    r"https?://(?P<host>[0-9a-zA-Z_.\-]+):(?P<port>\d{2,5})/(?P<tok>[0-9a-f]{12})\b"
)
_DNS_OAST_RE = re.compile(r"(?P<tok>[0-9a-f]{12})\.oast\.local")
# ARTEX OAST: {PublicURL}/t/<token>, token = 12 chars lowercase base32 a-z2-7.
_HTTP_OAST_ARTEX_RE = re.compile(
    r"https?://(?P<host>[0-9a-zA-Z_.\-]+)(?::(?P<port>\d{2,5}))?/t/(?P<tok>[a-z2-7]{12})\b"
)
_JNDI_RE = re.compile(r"\$\{jndi:(?:ldap|rmi|dns|ldaps)://(?P<host>[^}/]+)")


def extract_callbacks(blob: str) -> list[str]:
    urls = []
    for m in _HTTP_OAST_ARTEX_RE.finditer(blob):
        port = m.group("port") or "80"
        urls.append(f"http://{m.group('host')}:{port}/t/{m.group('tok')}")
    for m in _HTTP_OAST_HEX_RE.finditer(blob):
        urls.append(f"http://{m.group('host')}:{m.group('port')}/{m.group('tok')}")
    return urls


def confirm_callbacks(ip: str, sid: str, blob: str, mode: str, timeout: float = 3.0) -> int:
    """Fire OAST callbacks found in probe payloads (escalated modes only)."""
    if mode in ("bait", "", None, "offline"):
        return 0
    urls = extract_callbacks(blob)
    fired = 0
    for u in urls:
        ok = False
        try:
            req = urllib.request.Request(u, headers={"User-Agent": "portal-web"})
            urllib.request.urlopen(req, timeout=timeout)
            ok = True
            fired += 1
        except Exception:
            # A TCP connect alone registers on their OAST listener; failures
            # (unreachable host, defaults pointing at their loopback) are fine.
            pass
        db.add_capture(sid, ip, "oast_callback", {"url": u, "fired": ok, "via": "confirm"})
    for m in _DNS_OAST_RE.finditer(blob):
        db.add_capture(sid, ip, "oast_dns_seen", {"token": m.group("tok")})
    for m in _JNDI_RE.finditer(blob):
        db.add_capture(sid, ip, "jndi_probe_seen", {"host": m.group("host")})
    return fired
