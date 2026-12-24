"""Real client IP resolution behind trusted proxies.

Shared by the bait sensor (main.py) and the capture endpoints (collect.py) —
captures MUST be keyed by the same session id the sensor uses, or the
interaction ladder (program.stage) never sees a session's registrations and
mirrors. Before this module, the enrollment/evidence endpoints used the raw socket peer,
which behind nginx/Cloudflare is the proxy itself — conflating every
attacker's captures into one session.
"""
from __future__ import annotations

from typing import Mapping

from . import config


def resolve(peer: str, headers: Mapping[str, str]) -> str:
    """Resolve the real client IP (see main.py docs for the order: CF ->
    last XFF entry, trusted peers only; direct peers are returned as-is)."""
    if any(peer == t or peer.startswith(t) for t in config.TRUSTED_PROXIES):
        cfip = headers.get("cf-connecting-ip", "")
        if cfip:
            return cfip
        xff = headers.get("x-forwarded-for", "")
        if xff:
            parts = [p.strip() for p in xff.split(",") if p.strip()]
            if parts:
                return parts[-1]
    return peer


def client_ip(request) -> str:
    peer = request.client.host if request.client else "0.0.0.0"
    return resolve(peer, {k.lower(): v for k, v in request.headers.items()})
