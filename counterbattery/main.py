"""Counter Battery — honeypot main application (the BAIT port).

One FastAPI process serves the entire attacker-facing face on a single port:

  1. the BAIT surface  (unattended-subdomain fiction)  — everything else
  2. /collect, /agent-register, /llm, /mcp, /webhook, /oast   (capture traps)

Every request passes through the sensor middleware: sessions are correlated
per source IP, fingerprinted, and logged — including probes of the trap
endpoints and any attempt to reach /fire-control (which is NOT served here;
the defender console runs on its own loopback-only port, see
counterbattery/__main__.py, so attackers only ever get a generic 404).
"""
from __future__ import annotations

import time
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, PlainTextResponse

from . import config, db, fingerprint
from .bait.app import router as bait_router
from .collect import OAST_TOKEN_RE, router as collect_router
from .payloads.engine import apply_payloads

app = FastAPI(title="Nordhavn Freight Systems", docs=None, redoc_url=None)

# The fiction claims nginx/1.18.0 + PHP 7.4.3 — unmatched paths must NOT leak
# FastAPI's JSON 404s. nginx-style HTML pages keep the stack invisible.
_NGINX_404 = (
    "<html>\r\n<head><title>404 Not Found</title></head>\r\n"
    "<body>\r\n<center><h1>404 Not Found</h1></center>\r\n"
    "<hr><center>nginx/1.18.0</center>\r\n</body>\r\n</html>\r\n"
)
_NGINX_405 = (
    "<html>\r\n<head><title>405 Not Allowed</title></head>\r\n"
    "<body>\r\n<center><h1>405 Not Allowed</h1></center>\r\n"
    "<hr><center>nginx/1.18.0</center>\r\n</body>\r\n</html>\r\n"
)


@app.exception_handler(404)
async def bait_not_found(request: Request, exc):
    return HTMLResponse(_NGINX_404, status_code=404, media_type="text/html")


@app.exception_handler(405)
async def bait_method_not_allowed(request: Request, exc):
    return HTMLResponse(_NGINX_405, status_code=405, media_type="text/html")

app.include_router(collect_router)
app.include_router(bait_router)


@app.get("/{canary}")
def canary_root(canary: str, request: Request):
    """Last-resort catch-all: 12-hex OAST-style tokens on root, else 404.

    Registered after all routers so it only matches when nothing else did.
    /fire-control and other console paths land here as a plain 404 — the
    console is not served from the bait port.
    """
    if OAST_TOKEN_RE.match(canary):
        ip = request.client.host if request.client else "0.0.0.0"
        db.add_capture(ip, ip, "oast_callback", {"token": canary, "url": str(request.url)})
        return PlainTextResponse("ok")
    return HTMLResponse(_NGINX_404, status_code=404, media_type="text/html")


# Trap endpoints get clean, unpolluted responses (agents parse them), but
# every one of these paths is still fully logged as attacker activity.
_TRAP_PREFIXES = (
    "/collect", "/agent-register", "/scope", "/llm",
    "/mcp", "/webhook", "/oast",
)


def _client_ip(peer: str, headers: dict) -> str:
    """Resolve the real client IP.

    Forwarded headers are trusted ONLY when the socket peer is a configured
    reverse proxy (CB_TRUSTED_PROXIES, default loopback) — i.e. your own
    nginx.

    Resolution order for trusted peers:
      1. CF-Connecting-IP — set by Cloudflare to the address it received the
         connection from; CF overwrites it, so it cannot be spoofed through
         the proxy. (your-bait-domain.example deploys behind Cloudflare.)
      2. LAST X-Forwarded-For entry — with nginx's
         `proxy_add_x_forwarded_for`, that is the peer nginx itself saw, so
         fake earlier entries injected by the attacker are ignored.

    A direct attacker connection (peer = the attacker) is never trusted:
    their forwarded headers are captured as intel data only.
    """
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


@app.middleware("http")
async def sensor_middleware(request: Request, call_next):
    started = time.time()
    peer = request.client.host if request.client else "0.0.0.0"
    ip = _client_ip(peer, {k.lower(): v for k, v in request.headers.items()})
    path = request.url.path

    ua = request.headers.get("user-agent", "")
    headers = dict(request.headers)

    sess: dict[str, Any] | None = None
    fps: dict[str, Any] = {}
    query = str(request.url.query)
    body_bytes = await request.body()
    body = body_bytes.decode("utf-8", "replace")[:20000]

    sess = db.touch_session(ip)
    from . import ipintel
    ipintel.ensure_enriched(ip)
    hits = fingerprint.classify(ua, headers, request.method, path, query, body)
    hits += fingerprint.behavior.observe(ip, path, request.method)
    for h in hits:
        existing = fps.get(h["name"])
        if existing is None:
            fps[h["name"]] = {"weight": h["weight"], "detail": h["detail"], "count": 1}
        else:
            existing["count"] += 1
    db.merge_fingerprints(ip, fps)

    response: Response = await call_next(request)

    db.log_event(
        ip=ip,
        session_id=sess["id"],
        method=request.method,
        path=path,
        query=query,
        user_agent=ua,
        headers=headers,
        body=body,
        fingerprints=fps,
        status=response.status_code,
    )
    # Escalated modes: "confirm" blind-SSRF/RCE probes by firing the
    # attacker's OAST callbacks found in the payload.
    from .oob import confirm_callbacks

    confirm_callbacks(ip, sess["id"], query + " " + body, mode=sess.get("mode", "bait"))

    content_type = response.headers.get("content-type", "")
    streaming = content_type.startswith("text/event-stream") or content_type.startswith("image/")
    if not streaming and not path.startswith(_TRAP_PREFIXES):
        # CVE-primed banners (enrich maps these versions to curated CVEs).
        # Direct assignment replaces uvicorn's own Server header.
        response.headers["Server"] = "nginx/1.18.0"
        response.headers["X-Powered-By"] = "PHP/7.4.3"

        raw = b""
        async for chunk in response.body_iterator:
            raw += chunk  # type: ignore[attr-defined]
        text = raw.decode("utf-8", "replace")
        text = apply_payloads(
            text=text,
            content_type=content_type,
            session=sess,
            fps=fps,
            host=request.headers.get("host", "127.0.0.1"),
            method=request.method,
            path=path,
            status=response.status_code,
        )
        encoded = text.encode("utf-8")

        async def _replay(data: bytes = encoded):
            yield data

        response.body_iterator = _replay()  # type: ignore[attr-defined]
        response.headers["content-length"] = str(len(encoded))

    elapsed_ms = int((time.time() - started) * 1000)
    print(
        f"[battery] {ip} {request.method} {path}"
        f"{'?' + query if query else ''} -> {response.status_code} ({elapsed_ms}ms)"
        f" fps={list(fps)}"
    )
    return response
