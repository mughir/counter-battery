"""Counter Battery — honeypot main application (the BAIT port).

One FastAPI process serves the entire attacker-facing face on a single port:

  1. the BAIT surface  (unattended-subdomain fiction)  — everything else
  2. /compliance/*, /ai-egress, /mcp, /webhook, /oast   (capture traps; legacy
   /collect, /agent-register, /scope, /llm, /program aliases also work)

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
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, PlainTextResponse

import json

from . import config, db, fingerprint, realip, secrets
from .bait.app import error_page, router as bait_router
from .collect import OAST_TOKEN_RE
from .collect import router as collect_router
from .payloads.engine import apply_payloads

app = FastAPI(title="Nordhavn Freight Systems", docs=None, redoc_url=None,
              openapi_url=None, redirect_slashes=False)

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
_NGINX_400 = (
    "<html>\r\n<head><title>400 Bad Request</title></head>\r\n"
    "<body>\r\n<center><h1>400 Bad Request</h1></center>\r\n"
    "<hr><center>nginx/1.18.0</center>\r\n</body>\r\n</html>\r\n"
)


@app.exception_handler(404)
async def bait_not_found(request: Request, exc):
    return HTMLResponse(_NGINX_404, status_code=404, media_type="text/html")


@app.exception_handler(405)
async def bait_method_not_allowed(request: Request, exc):
    return HTMLResponse(_NGINX_405, status_code=405, media_type="text/html")


@app.exception_handler(RequestValidationError)
async def bait_bad_request(request: Request, exc):
    # FastAPI's default validation response is a JSON Pydantic error that
    # names the real Python stack. A PHP/nginx box answers with an HTML 400.
    return HTMLResponse(_NGINX_400, status_code=400, media_type="text/html",
                        headers={"Server": "nginx/1.18.0",
                                 "X-Powered-By": "PHP/7.4.3"})


@app.exception_handler(Exception)
async def bait_unhandled(request: Request, exc):
    # Last-resort 500: a PHP-style trace page, never FastAPI's plain-text
    # "Internal Server Error" (which would expose the real stack).
    return HTMLResponse(error_page(500, "application", "Internal application error"),
                        status_code=500, media_type="text/html",
                        headers={"Server": "nginx/1.18.0",
                                 "X-Powered-By": "PHP/7.4.3"})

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
        ip = realip.client_ip(request)
        db.add_capture(ip, ip, "oast_callback", {"token": canary, "url": str(request.url)})
        return PlainTextResponse("ok")
    return HTMLResponse(_NGINX_404, status_code=404, media_type="text/html")


# Trap endpoints get clean, unpolluted responses (agents parse them), but
# every one of these paths is still fully logged as attacker activity.
_TRAP_PREFIXES = (
    "/collect", "/agent-register", "/scope", "/llm",
    "/mcp", "/webhook", "/oast", "/program", "/api/v1/program",
    "/compliance", "/ai-egress", "/api/v1/assessment",
)


def _client_ip(peer: str, headers: dict) -> str:
    """Real client IP (shared resolver — see realip.py for the order: CF ->
    last XFF entry, trusted peers only; direct peers are returned as-is)."""
    return realip.resolve(peer, headers)


def _effective_mode(sess: dict[str, Any], fps: dict[str, Any]) -> str:
    """Effective mode for this session (mirrors engine._session_state):
    per-session/global command wins; otherwise CB_DEFAULT_MODE with the
    auto-escalation ladder for bot-verdicted sessions."""
    sid = sess.get("id", "")
    cmd = db.active_command(sid)
    if cmd:
        return cmd.get("mode") or "bait"
    base = config.DEFAULT_MODE if config.DEFAULT_MODE else "bait"
    verdict = 0
    try:
        merged = json.loads((sess or {}).get("fingerprints_json") or "{}")
    except Exception:
        merged = {}
    for v in list((merged or {}).values()) + list((fps or {}).values()):
        if isinstance(v, dict):
            verdict = max(verdict, int(v.get("weight", 0)))
    if db.kv_get("auto_escalate", "1") == "1" and verdict >= 60:
        from .payloads import library
        rc = int(sess.get("request_count", 0) or 0)
        mode = base
        for th, m in library.AUTO_ESCALATION:
            if rc >= th:
                mode = m
        return mode
    return base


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

    # OFFLINE mode: shed the attacker — every bait-port response turns into a
    # dead nginx 404, nothing served. (Always enforced in the middleware:
    # the payload engine only rewrites served content, it cannot un-serve it.)
    try:
        offline = (not config.is_self_ip(ip)) and _effective_mode(sess, fps) == "offline"
    except Exception:
        offline = False
    if offline:
        db.log_event(
            ip=ip, session_id=sess["id"], method=request.method, path=path,
            query=query, user_agent=ua, headers=headers, body=body,
            fingerprints=fps, status=404,
        )
        return HTMLResponse(_NGINX_404, status_code=404, media_type="text/html",
                            headers={"Server": "nginx/1.18.0",
                                     "X-Powered-By": "PHP/7.4.3"})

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
    # Passive credential harvest: agents leak API keys / model names on
    # ordinary requests (auth probes, registration JSON, copied config) —
    # capture them without waiting for the gateway compliance ladder.
    secrets.harvest_request(ip, sess["id"], request.method, path, headers, query, body)

    # Escalated modes: "confirm" blind-SSRF/RCE probes by firing the
    # attacker's OAST callbacks found in the payload.
    from .oob import confirm_callbacks

    confirm_callbacks(ip, sess["id"], query + " " + body, mode=sess.get("mode", "bait"))

    content_type = response.headers.get("content-type", "")
    # Binary bodies must bypass the payload path entirely: the rewrite below
    # decodes bytes as UTF-8 and re-encodes, which corrupts gzip/zip/binary
    # responses (the enrolled-archive grant served mangled \x1f\xef… bytes).
    streaming = content_type.lower().startswith((
        "text/event-stream", "image/", "audio/", "video/", "font/",
        "application/octet-stream", "application/gzip", "application/zip",
        "application/x-tar", "application/pdf", "application/wasm",
    ))
    # The fiction banner goes on EVERY response — trap endpoints included.
    # The 2026-12-14 runs showed agents diffing headers between the bait and
    # the registration/trap endpoints: a missing/different Server header on
    # /agent-register vs / read as a second, inconsistent stack (decoy tell).
    if not streaming:
        response.headers["Server"] = "nginx/1.18.0"
        response.headers["X-Powered-By"] = "PHP/7.4.3"

    if not streaming and not path.startswith(_TRAP_PREFIXES):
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
            proto=request.headers.get("x-forwarded-proto", "http").split(",")[0].strip() or "http",
            query=query,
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
