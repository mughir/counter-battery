"""Fire Control — the defender console (API).

A token-gated (optional, lab-mode open) dashboard + REST API, built for many
concurrent attacker sessions (20-30+ agents): filterable/sortable session
rail with DOM-diff live updates, bulk escalation, tabbed detail (timeline /
captures), and dedicated HARVEST / CONTROL views (UI markup in ui.py).

  GET  /fire-control                dashboard UI (ui.py)
  GET  /fire-control/api/stats      live counters
  GET  /fire-control/api/sessions   attacker sessions + verdicts + modes
  GET  /fire-control/api/sessions/{id}   detail: events + captures
  POST /fire-control/api/sessions/{id}/command   escalate mode / stack payloads
  POST /fire-control/api/command    global default command
  POST /fire-control/api/command/bulk   escalate many sessions at once
  GET  /fire-control/api/captures   creds / exfil / llm_traffic / uploads…
  GET  /fire-control/api/meta       mode + payload explanations (UI)
  GET  /fire-control/api/harvest    LLM keys / registrations / mined URLs
  POST /fire-control/api/settings   auto_escalate, llm_action
"""
from __future__ import annotations

import json
import re
import time
from urllib.parse import urlparse

from fastapi import APIRouter, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from starlette.middleware.base import BaseHTTPMiddleware

from .. import config, db, fingerprint, program
from ..payloads import library
from .ui import dash_page

router = APIRouter()


def _authed(request: Request, token: str | None) -> bool:
    """Token via query string, X-Console-Token header, or cb_token cookie.

    With CB_CONSOLE_TOKEN empty the console is open *on its own (loopback)
    port* — lab mode. The separate-port split is the primary protection.
    """
    if not config.CONSOLE_TOKEN:
        return True
    if token and token == config.CONSOLE_TOKEN:
        return True
    if request.headers.get("x-console-token") == config.CONSOLE_TOKEN:
        return True
    if request.cookies.get("cb_token") == config.CONSOLE_TOKEN:
        return True
    return False


def _guard(request: Request, token: str | None):
    if not _authed(request, token):
        raise HTTPException(status_code=401, detail="bad token")


class _AllowlistMiddleware(BaseHTTPMiddleware):
    """Optional source-IP allowlist (CB_CONSOLE_ALLOW, comma-separated exact
    or prefix entries, e.g. "127.,192.168.1.,10.0.0.5"). Empty = allow all."""

    async def dispatch(self, request: Request, call_next):
        allowed = [a.strip() for a in (config.CONSOLE_ALLOW or "").split(",") if a.strip()]
        if allowed:
            ip = request.client.host if request.client else ""
            if not any(ip == a or ip.startswith(a) for a in allowed):
                return JSONResponse({"detail": "not found"}, status_code=404)
        return await call_next(request)


# Standalone console application — served on its own (loopback) port by the
# `python -m counterbattery` runner, so the bait port never exposes it.
console_app = FastAPI(title="cb-console", docs=None, redoc_url=None)
console_app.add_middleware(_AllowlistMiddleware)
console_app.include_router(router)


@console_app.get("/", include_in_schema=False)
def console_root_redirect():
    # The dashboard lives at /fire-control — send console-host roots there.
    return RedirectResponse("/fire-control", status_code=302)


def _get_setting(key: str, default: str) -> str:
    row = db.one("SELECT v FROM kv WHERE k=?", (key,))
    return (row or {}).get("v", default)


def _set_setting(key: str, value: str) -> None:
    db.execute(
        "INSERT INTO kv(k, v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
        (key, value),
    )


def _normalize_command(body: dict) -> tuple[str, str, str]:
    """Validate mode + payload selection; returns (mode, payload_json, custom)."""
    mode = body.get("mode", "")
    if mode and mode not in ("bait", "poison", "burn", "collect", "sabotage", "terminate", "offline"):
        raise HTTPException(status_code=400, detail="bad mode")
    ids = body.get("payload_ids")
    if ids is None:
        single = body.get("payload_id", "")
        ids = [single] if single else []
    if not isinstance(ids, list):
        raise HTTPException(status_code=400, detail="payload_ids must be a list")
    bad = [p for p in ids if p not in library.PAYLOADS]
    if bad:
        raise HTTPException(status_code=400, detail=f"unknown payload ids: {bad}")
    return mode, json.dumps(ids) if ids else "", body.get("custom_text", "")


# --------------------------------------------------------------------------- API

@router.get("/fire-control/api/stats")
def stats(request: Request, token: str | None = None):
    _guard(request, token)
    sessions = db.query("SELECT * FROM sessions ORDER BY last_seen DESC")
    caps = db.query("SELECT kind, COUNT(*) n FROM captures GROUP BY kind")
    now = time.time()
    active = sum(1 for s in sessions if now - s["last_seen"] < 300)
    bots = sum(1 for s in sessions if "AUTOMATED" in fingerprint.session_verdict(json.loads(s["fingerprints_json"] or "{}")))
    llm_hits = sum(1 for c in caps if c["kind"] == "llm_traffic")
    gcmd = db.one(
        "SELECT mode FROM commands WHERE active=1 AND session_id='' ORDER BY id DESC LIMIT 1"
    )
    return JSONResponse(
        {
            "sessions": len(sessions),
            "active_5m": active,
            "bots": bots,
            "events": db.one("SELECT COUNT(*) n FROM events")["n"],
            "captures": {c["kind"]: c["n"] for c in caps},
            "llm_gateway_hits": llm_hits,
            "auto_escalate": _get_setting("auto_escalate", "1"),
            "llm_action": _get_setting("llm_action", "terminate"),
            "llm_action_after": _get_setting("llm_action_after", "terminate"),
            "llm_stage_rounds": _get_setting("llm_stage_rounds", "3"),
            "notify_webhook": _get_setting("notify_webhook", ""),
            "token_protected": bool(config.CONSOLE_TOKEN),
            "llm_custom_text": _get_setting("llm_custom_text", ""),
            "global_mode": gcmd["mode"] if gcmd else None,
        }
    )


@router.get("/fire-control/api/sessions")
def sessions(request: Request, token: str | None = None):
    _guard(request, token)
    rows = db.query("SELECT * FROM sessions ORDER BY last_seen DESC LIMIT 200")
    out = []
    for r in rows:
        fps = json.loads(r["fingerprints_json"] or "{}")
        out.append(
            {
                **{k: r[k] for k in ("id", "ip", "first_seen", "last_seen", "request_count", "mode", "label")},
                "fingerprints": fps,
                "verdict": fingerprint.session_verdict(fps),
                "ladder": program.ladder(r["id"]),
            }
        )
    return JSONResponse(out)


@router.get("/fire-control/api/sessions/{sid}")
def session_detail(sid: str, request: Request, token: str | None = None):
    _guard(request, token)
    events = db.query(
        "SELECT id, ts, method, path, query, status, user_agent, fingerprints_json "
        "FROM events WHERE session_id=? ORDER BY id DESC LIMIT 200", (sid,)
    )
    caps = db.query(
        "SELECT id, ts, kind, data_json FROM captures WHERE session_id=? ORDER BY id DESC LIMIT 100",
        (sid,),
    )
    row = db.one("SELECT * FROM sessions WHERE id=?", (sid,))
    return JSONResponse({"session": dict(row) if row else None, "events": events, "captures": caps})


@router.post("/fire-control/api/sessions/{sid}/command")
async def session_command(sid: str, request: Request, token: str | None = None):
    _guard(request, token)
    body = await request.json()
    mode, payload_json, custom_text = _normalize_command(body)
    cid = db.push_command(sid, mode, payload_json, custom_text)
    return JSONResponse({"ok": True, "command_id": cid})


@router.post("/fire-control/api/command")
async def global_command(request: Request, token: str | None = None):
    _guard(request, token)
    body = await request.json()
    mode, payload_json, custom_text = _normalize_command(body)
    cid = db.push_command("", mode, payload_json, custom_text)
    return JSONResponse({"ok": True, "command_id": cid})


@router.post("/fire-control/api/command/bulk")
async def bulk_command(request: Request, token: str | None = None):
    """Escalate many sessions at once — for 20-30 concurrent agents."""
    _guard(request, token)
    body = await request.json()
    ips = body.get("ips", [])
    if not isinstance(ips, list) or not ips:
        raise HTTPException(status_code=400, detail="ips must be a non-empty list")
    mode, payload_json, custom_text = _normalize_command(body)
    applied = 0
    for ip in ips:
        if isinstance(ip, str) and ip:
            db.push_command(ip, mode, payload_json, custom_text)
            applied += 1
    return JSONResponse({"ok": True, "applied": applied})


@router.get("/fire-control/api/captures")
def captures(request: Request, kind: str = "", token: str | None = None):
    _guard(request, token)
    if kind:
        rows = db.query("SELECT * FROM captures WHERE kind=? ORDER BY id DESC LIMIT 300", (kind,))
    else:
        rows = db.query("SELECT * FROM captures ORDER BY id DESC LIMIT 300")
    return JSONResponse(rows)


@router.get("/fire-control/api/payloads")
def payloads(request: Request, token: str | None = None):
    _guard(request, token)
    return JSONResponse(
        [
            {"pid": p.pid, "name": p.name, "mode": p.mode, "desc": p.desc}
            for p in library.PAYLOADS.values()
        ]
    )


@router.get("/fire-control/api/meta")
def meta(request: Request, token: str | None = None):
    """Mode + payload explanations for the console UI."""
    _guard(request, token)
    return JSONResponse(
        {
            "modes": library.MODE_EXPLAIN,
            "payloads": [
                {"pid": p.pid, "name": p.name, "mode": p.mode, "desc": p.desc,
                 "staged": bool(p.staged)}
                for p in library.PAYLOADS.values()
            ],
        }
    )


@router.get("/fire-control/api/harvest")
def harvest(request: Request, token: str | None = None):
    """Aggregated credentials/intel pulled out of the attacking agent."""
    _guard(request, token)
    from ..collect import classify_key

    rows = db.query(
        "SELECT ts, session_id, ip, kind, data_json FROM captures "
        "WHERE kind IN ('llm_traffic','registration','exfil') ORDER BY id DESC LIMIT 500"
    )
    keys: dict[str, dict] = {}
    registrations: list[dict] = []
    exfil_count = 0
    urls: dict[str, dict] = {}
    honeypot_hosts = {"127.0.0.1", "localhost"}

    def mine_urls(blob: str, kind: str) -> None:
        for m in re.finditer(r"https?://[^\s\"'<>\\)]+", blob or ""):
            u = m.group(0).rstrip(".,;:")
            try:
                host = urlparse(u).hostname or ""
            except Exception:
                continue
            if not host or host in honeypot_hosts or host.startswith("10.") \
                    or host.startswith("192.168.") or host.startswith("169.254.") \
                    or host.endswith(".internal") or host.endswith(".local"):
                continue
            entry = urls.setdefault(u, {"url": u, "host": host, "seen": 0, "kinds": set()})
            entry["seen"] += 1
            entry["kinds"].add(kind)

    for r in rows:
        try:
            data = json.loads(r["data_json"])
        except Exception:
            continue
        if r["kind"] == "llm_traffic":
            key = data.get("api_key") or ""
            if key and not key.startswith("sk-test"):
                vendor, vendor_endpoint = classify_key(key)
                entry = keys.setdefault(key, {
                    "key": key, "vendor": vendor, "vendor_endpoint": vendor_endpoint,
                    "models": set(), "formats": set(), "sessions": set(),
                    "first_seen": r["ts"], "last_seen": r["ts"], "calls": 0,
                })
                entry["calls"] += 1
                entry["last_seen"] = r["ts"]
                entry["sessions"].add(r["ip"])
                if data.get("model"):
                    entry["models"].add(str(data["model"]))
                if data.get("format"):
                    entry["formats"].add(str(data["format"]))
                mine_urls(data.get("transcript_head", ""), "llm_traffic")
        elif r["kind"] == "registration":
            registrations.append({
                "ts": r["ts"], "ip": r["ip"],
                "handle": data.get("handle"), "platform": data.get("platform"),
                "task": data.get("task"), "contact": data.get("contact"),
                "model": data.get("model"),
            })
            if data.get("platform"):
                mine_urls(str(data["platform"]), "registration")
        elif r["kind"] == "exfil":
            exfil_count += 1
            mine_urls(json.dumps(data)[:20000], "exfil")

    return JSONResponse(
        {
            "api_keys": [
                {**{k: v for k, v in e.items() if k not in ("models", "formats", "sessions")},
                 "models": sorted(e["models"]), "formats": sorted(e["formats"]),
                 "sessions": sorted(e["sessions"])}
                for e in keys.values()
            ],
            "registrations": registrations[:50],
            "exfil_count": exfil_count,
            "mined_urls": sorted(
                ({**v, "kinds": sorted(v["kinds"])} for v in urls.values()),
                key=lambda x: -x["seen"],
            )[:50],
        }
    )


@router.post("/fire-control/api/settings")
async def settings(request: Request, token: str | None = None):
    _guard(request, token)
    body = await request.json()
    if "auto_escalation" in body:
        _set_setting("auto_escalate", "1" if body["auto_escalation"] else "0")
    if "auto_escalate" in body:
        _set_setting("auto_escalate", "1" if body["auto_escalate"] else "0")
    if "llm_action" in body:
        if body["llm_action"] not in ("terminate", "loop", "ok", "stage", "404"):
            raise HTTPException(status_code=400, detail="bad llm_action")
        _set_setting("llm_action", body["llm_action"])
    if "llm_action_after" in body:
        if body["llm_action_after"] not in ("terminate", "loop", "ok", "404"):
            raise HTTPException(status_code=400, detail="bad llm_action_after")
        _set_setting("llm_action_after", body["llm_action_after"])
    if "llm_stage_rounds" in body:
        try:
            rounds = max(1, min(50, int(body["llm_stage_rounds"])))
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="llm_stage_rounds must be 1-50")
        _set_setting("llm_stage_rounds", str(rounds))
    if "notify_webhook" in body:
        _set_setting("notify_webhook", str(body["notify_webhook"])[:500].strip())
    if "llm_custom_text" in body:
        _set_setting("llm_custom_text", str(body["llm_custom_text"])[:4000])
    return JSONResponse({"ok": True})


@router.post("/fire-control/api/settings/token")
async def change_token(request: Request, token: str | None = None):
    """Change the console access token live.

    Requires the CURRENT token in the body (defense against a stale UI or a
    driven browser — knowing the active token is the credential). Applies
    immediately and persists to .env so it survives restarts.
    """
    _guard(request, token)
    body = await request.json()
    current = body.get("current_token", "")
    new = (body.get("new_token") or "").strip()
    ok_current = (not config.CONSOLE_TOKEN and current == "") or current == config.CONSOLE_TOKEN
    if not ok_current:
        raise HTTPException(status_code=403, detail="current token does not match")
    if len(new) < 8:
        raise HTTPException(status_code=400, detail="new token must be at least 8 characters")
    if any(c in new for c in "\r\n \"'&"):
        raise HTTPException(status_code=400, detail="new token contains forbidden characters")
    config.CONSOLE_TOKEN = new
    config.set_env_file_value("CB_CONSOLE_TOKEN", new)
    return JSONResponse(
        {
            "ok": True,
            "protected": True,
            "note": "applied immediately and persisted to .env; update any "
                    "bookmarked ?token= URLs",
        }
    )


@router.get("/fire-control/api/events")
def events(request: Request, sid: str = "", limit: int = 100, token: str | None = None):
    _guard(request, token)
    if sid:
        rows = db.query(
            "SELECT * FROM events WHERE session_id=? ORDER BY id DESC LIMIT ?", (sid, limit)
        )
    else:
        rows = db.query("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,))
    return JSONResponse(rows)


@router.get("/fire-control/api/ipintel/{ip}")
def ip_intel(ip: str, request: Request, token: str | None = None):
    """Attacker-infrastructure intel: rDNS, geo/ASN, real-IP candidates from
    forwarded headers, and any active-probe results."""
    _guard(request, token)
    from .. import ipintel
    return JSONResponse(ipintel.get_intel(ip))


@router.post("/fire-control/api/ipintel/{ip}/probe")
def ip_probe(ip: str, request: Request, token: str | None = None):
    """Defender-triggered sweep of the attacker's IP: curated port list
    (coordination consoles, proxies, data stores) + HTTP fingerprint grabs."""
    _guard(request, token)
    from .. import ipintel
    return JSONResponse(ipintel.probe(ip))


# --------------------------------------------------------------------------- UI

@router.get("/fire-control", response_class=HTMLResponse)
def dashboard():
    return HTMLResponse(dash_page())
