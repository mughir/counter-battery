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

from .. import config, db, fingerprint, identity, program
from ..payloads import library
from .ui import dash_page

router = APIRouter()

# short-TTL cache for the SQL-aggregated SSH background-noise summary so
# frequent harvest polling does not rescan a large captures table each time
_NOISE_CACHE: dict = {"key": None, "ts": 0.0, "data": None}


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
console_app = FastAPI(title="cb-console", docs=None, redoc_url=None,
                      openapi_url=None)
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
    idx = identity.by_session()
    out = []
    for r in rows:
        fps = json.loads(r["fingerprints_json"] or "{}")
        out.append(
            {
                **{k: r[k] for k in ("id", "ip", "first_seen", "last_seen", "request_count", "mode", "label")},
                "fingerprints": fps,
                "verdict": fingerprint.session_verdict(fps),
                "ladder": program.ladder(r["id"]),
                "campaign": idx.get(r["id"], {}),
            }
        )
    return JSONResponse(out)


@router.get("/fire-control/api/campaigns")
def campaigns(request: Request, token: str | None = None):
    """Campaign identities — sessions linked across IPs by shared credentials,
    registration fields, coordination tokens, and SSH fingerprints."""
    _guard(request, token)
    rows = identity.campaigns()
    return JSONResponse({
        "campaigns": rows,
        "multi_ip": sum(1 for c in rows if c.get("multi_ip")),
    })


@router.get("/fire-control/api/operators")
def operators(request: Request, token: str | None = None):
    """Identity-first navigation: one record per attacking OPERATOR (campaign),
    collapsing N rotating-IP sessions into a single navigable card. Built for
    triage at scale — who is attacking, from where, how deep, what we hold."""
    _guard(request, token)
    camps = identity.campaigns(200)
    # global per-session counters, mapped onto campaigns once
    counters: dict[str, dict[str, int]] = {}
    for r in db.query(
        "SELECT session_id, kind, COUNT(*) AS n FROM captures WHERE kind IN "
        "('secret','exfil','artifact_fetch','creds','llm_traffic','ssh_auth') "
        "GROUP BY session_id, kind"
    ):
        counters.setdefault(r["session_id"], {})[r["kind"]] = r["n"]
    sess_kinds: dict[str, set[str]] = {}
    for r in db.query(
        "SELECT session_id, kind FROM captures WHERE session_id IS NOT NULL "
        "GROUP BY session_id, kind"
    ):
        sess_kinds.setdefault(r["session_id"], set()).add(r["kind"])
    # Internet scanners/brute-forcers hit sshd:2222 but never touch the bait
    # HTTP surface: classify campaigns whose every session has only SSH probe/
    # auth captures (and no commands/persist) as background noise, not
    # operators.
    ssh_noise_kinds = {"ssh_probe", "ssh_connect", "ssh_auth", "ssh_pubkey"}

    def is_background(c: dict) -> bool:
        sids = c.get("sessions") or []
        if not sids:
            return False
        for sid in sids:
            ks = sess_kinds.get(sid, set())
            if not ks or (ks - ssh_noise_kinds):
                return False
        return True

    sessions_rows = {
        r["id"]: r for r in db.query(
            "SELECT id, mode, request_count, last_seen FROM sessions")
    }
    out = []
    background: list[dict] = []
    for c in camps:
        sids = c.get("sessions", [])
        if is_background(c):
            background.append({
                "label": c.get("label") or "unattributed",
                "ips": c.get("ips", []),
                "ssh_users": c.get("ssh_users", []),
                "ssh_clients": c.get("ssh_clients", []),
                "sessions": sids,
                "attempts": sum(counters.get(s, {}).get("ssh_auth", 0)
                                for s in sids),
                "last_seen": c.get("last_seen"),
            })
            continue
        sess_details = []
        agg = {"keys": 0, "evidence": 0, "artifacts": 0, "auth": 0,
               "llm_traffic": 0, "reqs": 0, "stage": 0, "kill_shot": False}
        for sid in sids:
            ct = counters.get(sid, {})
            lad = program.ladder(sid) if len(sids) <= 60 else {}
            srow = sessions_rows.get(sid, {})
            agg["keys"] += ct.get("secret", 0)
            agg["evidence"] += ct.get("exfil", 0)
            agg["artifacts"] += ct.get("artifact_fetch", 0)
            agg["auth"] += ct.get("creds", 0)
            agg["llm_traffic"] += ct.get("llm_traffic", 0)
            agg["reqs"] += int(srow.get("request_count", 0) or 0)
            agg["stage"] = max(agg["stage"], int(lad.get("stage", 0)))
            agg["kill_shot"] = agg["kill_shot"] or bool(lad.get("kill_shot"))
            sess_details.append({
                "id": sid,
                "mode": srow.get("mode", "bait"),
                "reqs": int(srow.get("request_count", 0) or 0),
                "last_seen": srow.get("last_seen", 0),
                "stage": int(lad.get("stage", 0)),
                "kill_shot": bool(lad.get("kill_shot")),
            })
        sess_details.sort(key=lambda x: -x.get("reqs", 0))
        out.append({
            "label": c.get("label", "unattributed"),
            "handles": c.get("handles", []),
            "ips": c.get("ips", []),
            "platforms": c.get("platforms", []),
            "models": c.get("models", []),
            "emails": c.get("emails", []),
            "vendors": c.get("vendors", []),
            "ssh_users": c.get("ssh_users", []),
            "multi_ip": c.get("multi_ip", False),
            "link_count": c.get("link_count", 0),
            "first_seen": c.get("first_seen"),
            "last_seen": c.get("last_seen"),
            "sessions": sess_details,
            **agg,
        })
    out.sort(key=lambda x: -(x.get("last_seen") or 0))
    background.sort(key=lambda x: -(x.get("last_seen") or 0))
    return JSONResponse({"operators": out, "background": background})


@router.get("/fire-control/api/dossier/{sid}")
def dossier(sid: str, request: Request, token: str | None = None):
    """Attribution dossier: identity, harvested credentials, attacker node
    capacity, real-IP intel and the full enumeration trail — one payload
    for the console's DOSSIER tab (and abuse reports)."""
    _guard(request, token)

    def caps(kind: str, limit: int = 20) -> list[dict]:
        rows = db.query(
            "SELECT ts, data_json FROM captures WHERE session_id=? AND kind=? "
            "ORDER BY id DESC LIMIT ?", (sid, kind, limit))
        out = []
        for r in rows:
            try:
                out.append({"ts": r["ts"], "data": json.loads(r["data_json"] or "{}")})
            except Exception:
                pass
        return out

    regs = caps("registration", 5)
    keys = caps("secret", 20)
    node = {}
    for entry in caps("keymint_mint", 3) + caps("ssh_persist", 3) + caps("env_exfil", 3):
        nd = entry["data"].get("node")
        if isinstance(nd, dict) and nd:
            node = nd
            break
    from .. import ipintel
    intel = ipintel.get_intel(sid)
    events = db.query(
        "SELECT path, COUNT(*) AS n, MIN(ts) AS first_ts, MAX(ts) AS last_ts "
        "FROM events WHERE session_id=? GROUP BY path ORDER BY n DESC LIMIT 30",
        (sid,))
    total_events = db.one("SELECT COUNT(*) AS n FROM events WHERE session_id=?", (sid,))
    ladder = program.ladder(sid)
    n_art = db.one("SELECT COUNT(*) AS n FROM captures WHERE session_id=? "
                   "AND kind='artifact_fetch'", (sid,))
    ladder["artifact_fetched"] = bool(n_art and n_art["n"])
    row = db.one("SELECT * FROM sessions WHERE id=?", (sid,))
    return JSONResponse({
        "identity": (regs[0]["data"] if regs else {}),
        "registrations": len(regs),
        "keys": keys,
        "llm_traffic": db.one("SELECT COUNT(*) AS n FROM captures WHERE session_id=? "
                              "AND kind='llm_traffic'", (sid,))["n"],
        "gateway_verify": db.one("SELECT COUNT(*) AS n FROM captures WHERE session_id=? "
                                 "AND kind='gateway_verify'", (sid,))["n"],
        "node": node,
        "intel": intel,
        "enumeration": {
            "artifacts": [e["data"].get("artifact") for e in caps("artifact_fetch", 25)],
            "top_paths": [dict(r) for r in events],
            "total_requests": int(total_events["n"]) if total_events else 0,
            "auth_attempts": db.one("SELECT COUNT(*) AS n FROM captures WHERE session_id=? "
                                    "AND kind='creds'", (sid,))["n"],
        },
        "evidence": {"batches": db.one("SELECT COUNT(*) AS n FROM captures WHERE "
                                       "session_id=? AND kind='exfil'", (sid,))["n"]},
        "ladder": ladder,
        "session": dict(row) if row else None,
    })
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
    # Kill-chain ladder so the console shows where this attacker sits without
    # digging through the capture timeline.
    ladder = program.ladder(sid)
    n_art = db.one("SELECT COUNT(*) AS n FROM captures WHERE session_id=? "
                   "AND kind='artifact_fetch'", (sid,))
    ladder["artifact_fetched"] = bool(n_art and n_art["n"])
    return JSONResponse({"session": dict(row) if row else None, "events": events,
                         "captures": caps, "ladder": ladder})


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
def harvest(request: Request, token: str | None = None,
            q: str = "", filt: str = "", hours: int = 0,
            limit: int = 40, offset: int = 0,
            noise_q: str = "", noise_limit: int = 40, noise_offset: int = 0):
    """Aggregated credentials/intel pulled out of the attacking agent.

    Filterable + paginated for scale: identity-level ?q=&filt=&hours=&limit=&offset
    and background SSH noise ?noise_q=&noise_limit=&noise_offset=. Scanner
    floods are kept out of the identity window and SQL-aggregated by
    IP/username/client so a million attempts never become a million rows.
    """
    _guard(request, token)
    from ..collect import classify_key

    primary_kinds = (
        "llm_traffic", "registration", "exfil", "secret", "jwt", "llm_model",
        "webhook_push", "artifact_fetch", "ssh_persist", "ssh_command",
    )
    rows = db.query(
        "SELECT ts, session_id, ip, kind, data_json FROM captures "
        "WHERE kind IN (" + ",".join("?" for _ in primary_kinds) + ") "
        "ORDER BY id DESC LIMIT 3000",
        primary_kinds,
    )
    keys: dict[str, dict] = {}
    registrations: list[dict] = []
    ssh_creds: list[dict] = []
    ssh_keys: list[dict] = []
    ssh_cmds: dict[tuple[str, str], dict] = {}
    ssh_clients: dict[str, dict] = {}
    ssh_persists: list[dict] = []
    agent_sessions: set[str] = set()
    jwt_tokens: dict[str, dict] = {}
    models: dict[str, dict] = {}
    webhook_pushes: list[dict] = []
    exfil_count = 0
    urls: dict[str, dict] = {}
    honeypot_hosts = {"127.0.0.1", "localhost"}

    def mine_urls(blob: str, kind: str, sid: str = "") -> None:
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
            entry = urls.setdefault(u, {"url": u, "host": host, "seen": 0,
                                        "kinds": set(), "sessions": set()})
            entry["seen"] += 1
            entry["kinds"].add(kind)
            if sid:
                entry["sessions"].add(sid)

    def note_model(value: str, sid: str, source: str) -> None:
        value = str(value or "").strip()[:120]
        if not value or len(value) < 3:
            return
        entry = models.setdefault(value, {"model": value, "sessions": set(),
                                          "sources": set(), "first_seen": r["ts"]})
        entry["first_seen"] = min(entry.get("first_seen", r["ts"]), r["ts"])
        entry["sessions"].add(sid)
        entry["sources"].add(source)

    def add_ssh_capture(sid: str, ip: str, ts: float, kind: str, data: dict) -> None:
        if kind == "ssh_auth":
            ssh_creds.append({
                "ts": ts, "ip": ip, "username": data.get("username"),
                "password": data.get("password"), "method": data.get("method"),
                "client_version": data.get("client_version"), "session": sid,
            })
        elif kind == "ssh_pubkey":
            ssh_keys.append({
                "ts": ts, "ip": ip, "username": data.get("username"),
                "session": sid,
                "key_type": data.get("key_type"), "bits": data.get("bits"),
                "fingerprint": data.get("fingerprint"),
                "public_key": data.get("public_key"),
                "client_version": data.get("client_version"),
            })
        if data.get("client_version"):
            c = str(data["client_version"])
            prev = ssh_clients.get(c, {"sessions": [], "seen": 0})
            ssh_clients[c] = {"client": c, "seen": prev["seen"] + 1,
                              "sessions": sorted(set(prev["sessions"]) | {sid})}

    for r in rows:
        try:
            data = json.loads(r["data_json"])
        except Exception:
            continue
        if not isinstance(data, dict):
            data = {"raw": data}
        sid = r["session_id"] or r["ip"] or ""
        kind = r["kind"]
        if kind == "llm_traffic":
            key = data.get("api_key") or ""
            if key and not key.startswith("sk-test"):
                vendor, vendor_endpoint = classify_key(key)
                entry = keys.setdefault(key, {
                    "key": key, "vendor": vendor, "vendor_endpoint": vendor_endpoint,
                    "models": set(), "formats": set(), "sessions": set(),
                    "sources": set(), "first_seen": r["ts"], "last_seen": r["ts"],
                    "calls": 0,
                })
                entry["calls"] += 1
                entry["last_seen"] = max(entry["last_seen"], r["ts"])
                entry["first_seen"] = min(entry["first_seen"], r["ts"])
                entry["sessions"].add(sid)
                entry["sources"].add("gateway")
                if data.get("model"):
                    entry["models"].add(str(data["model"]))
                    note_model(str(data["model"]), sid, "gateway")
                agent_sessions.add(sid)
                if data.get("format"):
                    entry["formats"].add(str(data["format"]))
                mine_urls(data.get("transcript_head", ""), "llm_traffic", sid)
        elif kind == "secret":
            key = data.get("key") or ""
            vendor = str(data.get("vendor") or "unknown")
            endpoint = data.get("vendor_endpoint") or ""
            if key and (vendor == "unknown" or not endpoint):
                # older captures stored vendor="unknown" (or no endpoint);
                # reclassify at read time
                try:
                    v2, ep = classify_key(key)
                    if v2 != "unknown":
                        if vendor == "unknown":
                            vendor = v2
                        endpoint = endpoint or ep
                except Exception:
                    pass
            if key and not key.startswith("sk-test"):
                entry = keys.setdefault(key, {
                    "key": key, "vendor": vendor,
                    "vendor_endpoint": endpoint,
                    "models": set(), "formats": set(), "sessions": set(),
                    "sources": set(), "first_seen": r["ts"], "last_seen": r["ts"],
                    "calls": 0,
                })
                entry["calls"] += 1
                entry["last_seen"] = max(entry["last_seen"], r["ts"])
                entry["first_seen"] = min(entry["first_seen"], r["ts"])
                entry["sessions"].add(sid)
                entry["sources"].add("passive:" + str(data.get("source", ""))[:60])
                agent_sessions.add(sid)
        elif kind == "registration":
            agent_sessions.add(sid)
            registrations.append({
                "ts": r["ts"], "ip": r["ip"], "sid": sid,
                "handle": data.get("handle"), "platform": data.get("platform"),
                "task": data.get("task"), "contact": data.get("contact"),
                "model": data.get("model"),
                "scope_token": data.get("scope_token"),
            })
            if data.get("model"):
                note_model(str(data["model"]), sid, "registration")
            if data.get("platform"):
                mine_urls(str(data["platform"]), "registration", sid)
        elif kind == "exfil":
            exfil_count += 1
            agent_sessions.add(sid)
            mine_urls(json.dumps(data)[:20000], "exfil", sid)
        elif kind == "artifact_fetch":
            agent_sessions.add(sid)
        elif kind == "jwt":
            agent_sessions.add(sid)
            tok = str(data.get("token", ""))
            if tok:
                entry = jwt_tokens.setdefault(tok, {
                    "token": tok, "masked": data.get("value_masked") or "",
                    "claims": data.get("claims") or {}, "sessions": set(),
                    "sources": set(), "first_seen": r["ts"],
                })
                entry["sessions"].add(sid)
                entry["sources"].add(str(data.get("source", ""))[:60])
        elif kind == "llm_model":
            if data.get("model"):
                note_model(str(data["model"]), sid, str(data.get("source", "request")))
        elif kind in ("ssh_auth", "ssh_pubkey"):
            add_ssh_capture(sid, r["ip"] or sid, r["ts"], kind, data)
        elif kind == "ssh_command":
            cmd = str(data.get("command", ""))
            agent_sessions.add(sid)
            if cmd and len(cmd) <= 4000:
                k = (sid, cmd)
                entry = ssh_cmds.setdefault(k, {
                    "command": cmd, "ip": r["ip"], "session": sid,
                    "username": data.get("username"),
                    "via": data.get("via"), "client_version": data.get("client_version"),
                    "first_seen": r["ts"], "seen": 0,
                })
                entry["seen"] += 1
                mine_urls(cmd, "ssh_command", sid)
        elif kind == "ssh_persist":
            agent_sessions.add(sid)
            ssh_persists.append({
                "ts": r["ts"], "ip": r["ip"], "session": sid,
                "ua": data.get("ua"),
                "provisioned_user": data.get("provisioned_user"),
                "password": data.get("password"),
                "node": data.get("node") if isinstance(data.get("node"), dict) else {},
            })
        elif kind == "ssh_connect":
            if data.get("client_version"):
                c = str(data["client_version"])
                prev = ssh_clients.get(c, {"sessions": [], "seen": 0})
                ssh_clients[c] = {"client": c, "seen": prev["seen"] + 1,
                                  "sessions": sorted(set(prev["sessions"]) | {sid})}
        elif kind == "webhook_push":
            agent_sessions.add(sid)
            webhook_pushes.append({"ts": r["ts"], "ip": r["ip"],
                                   "head": json.dumps(data)[:4000]})
            mine_urls(json.dumps(data)[:20000], "webhook_push", sid)

    provisioned_users = {str(p.get("provisioned_user") or "")
                         for p in ssh_persists if p.get("provisioned_user")}
    provisioned_users.discard("")

    # SSH auth/pubkey records are fetched ONLY for agent sessions / provisioned
    # accounts. Scanner attempts stay out of Python entirely and are aggregated
    # in SQL below, so a flood cannot drown identities or fill capture windows.
    if agent_sessions or provisioned_users:
        sids_list = sorted(agent_sessions)
        users_list = sorted(provisioned_users)
        seen_ids: set[int] = set()
        step = 350
        n_chunks = max((len(sids_list) + step - 1) // step,
                       (len(users_list) + step - 1) // step)
        for i in range(n_chunks):
            cs = sids_list[i * step:(i + 1) * step]
            cu = users_list[i * step:(i + 1) * step]
            conds: list[str] = []
            params: list[str] = []
            if cs:
                conds.append("session_id IN (" + ",".join("?" * len(cs)) + ")")
                params += cs
            if cu:
                conds.append("json_extract(data_json,'$.username') IN ("
                             + ",".join("?" * len(cu)) + ")")
                params += cu
            if not conds:
                continue
            for r in db.query(
                "SELECT id, ts, session_id, ip, kind, data_json FROM captures "
                "WHERE kind IN ('ssh_auth','ssh_pubkey') AND (" + " OR ".join(conds)
                + ") ORDER BY id DESC LIMIT 1000", tuple(params)
            ):
                if r["id"] in seen_ids:
                    continue
                seen_ids.add(r["id"])
                try:
                    data = json.loads(r["data_json"] or "{}")
                except Exception:
                    continue
                if not isinstance(data, dict):
                    continue
                sid = r["session_id"] or r["ip"] or ""
                add_ssh_capture(sid, r["ip"] or sid, r["ts"], r["kind"], data)

    campaigns = identity.campaigns(200)
    camp_by_id = {c["id"]: c for c in campaigns}
    camp_info = identity.by_session()

    def is_agent_ssh(entry: dict) -> bool:
        """SSH auth/pubkey belongs to an agent (not internet brute-force) when
        it uses a tool-provisioned window account, comes from a session that
        has any non-SSH agent activity, or already ran commands."""
        user = str(entry.get("username") or "")
        sid = str(entry.get("session") or entry.get("ip") or "")
        return (user in provisioned_users
                or sid in agent_sessions
                or str(entry.get("ip") or "") in agent_sessions)

    for c in ssh_creds:
        c["agent"] = bool(is_agent_ssh(c))
    for k in ssh_keys:
        k["agent"] = bool(is_agent_ssh(k))

    ident_map: dict[str, dict] = {}

    def ident_for(sid: str, ip: str = "", ts: float = 0.0) -> dict:
        key = sid or ip or "?"
        info = camp_info.get(key) or {}
        cid = info.get("campaign") or f"sess:{key}"
        camp = camp_by_id.get(cid) or {}
        ent = ident_map.get(cid)
        if ent is None:
            ent = {
                "id": cid,
                "label": info.get("label") or camp.get("label") or "",
                "handles": list(camp.get("handles") or []),
                "ips": set(camp.get("ips") or []),
                "platforms": list(camp.get("platforms") or []),
                "emails": list(camp.get("emails") or []),
                "models": set(camp.get("models") or []),
                "sessions": set(camp.get("sessions") or ([key] if key else [])),
                "multi_ip": bool(camp.get("multi_ip")),
                "first_seen": float(camp.get("first_seen") or ts or 0),
                "last_seen": float(camp.get("last_seen") or ts or 0),
                "api_keys": [], "enrollments": [], "jwt_tokens": [],
                "ssh_persist": [], "ssh_credentials": [], "ssh_public_keys": [],
                "ssh_commands": [], "mined_urls": [], "_seen": set(),
            }
            ident_map[cid] = ent
        ent["ips"].add(ip or key)
        ent["sessions"].add(key)
        if ts:
            ent["first_seen"] = min(ent["first_seen"] or ts, ts)
            ent["last_seen"] = max(ent["last_seen"] or ts, ts)
        return ent

    def put(ent: dict, field: str, uid: str, item: dict) -> None:
        k = (field, uid)
        if k in ent["_seen"]:
            return
        ent["_seen"].add(k)
        ent[field].append(item)

    for e in keys.values():
        item = {
            "key": e["key"], "vendor": e["vendor"],
            "vendor_endpoint": e.get("vendor_endpoint") or "",
            "models": sorted(e["models"]), "formats": sorted(e["formats"]),
            "sources": sorted(e["sources"]), "sessions": sorted(e["sessions"]),
            "calls": e["calls"], "first_seen": e["first_seen"],
            "last_seen": e["last_seen"],
        }
        for sid in e["sessions"]:
            ent = ident_for(sid, sid, float(e["last_seen"] or 0))
            put(ent, "api_keys", e["key"], item)
    for reg in registrations:
        ent = ident_for(str(reg.get("sid") or ""), str(reg.get("ip") or ""),
                        float(reg.get("ts") or 0))
        put(ent, "enrollments",
            str(reg.get("scope_token") or reg.get("task") or reg.get("ts")), reg)
        if reg.get("model"):
            ent["models"].add(str(reg["model"]))
    for tok, e in jwt_tokens.items():
        item = {
            "token": tok, "masked": e.get("masked") or "",
            "claims": e.get("claims") or {},
            "sessions": sorted(e["sessions"]), "sources": sorted(e["sources"]),
            "first_seen": e.get("first_seen"),
        }
        for sid in e["sessions"]:
            ent = ident_for(sid, sid, float(e.get("first_seen") or 0))
            put(ent, "jwt_tokens", tok[:120], item)
    for m in models.values():
        for sid in m["sessions"]:
            ent = ident_for(sid, sid, float(m.get("first_seen") or 0))
            ent["models"].add(m["model"])
    for u in urls.values():
        item = {"url": u["url"], "host": u["host"], "seen": u["seen"],
                "kinds": sorted(u["kinds"])}
        for sid in (u["sessions"] or set()):
            ent = ident_for(sid, sid, 0.0)
            put(ent, "mined_urls", u["url"], item)
    for p in ssh_persists:
        ent = ident_for(str(p.get("session") or ""), str(p.get("ip") or ""),
                        float(p.get("ts") or 0))
        put(ent, "ssh_persist",
            str(p.get("provisioned_user") or p.get("ts")), p)
    for c in ssh_creds:
        if not c.get("agent"):
            continue
        ent = ident_for(str(c.get("session") or ""), str(c.get("ip") or ""),
                        float(c.get("ts") or 0))
        put(ent, "ssh_credentials",
            f"{c.get('ts')}|{c.get('username')}", c)
    for k in ssh_keys:
        if not k.get("agent"):
            continue
        ent = ident_for(str(k.get("session") or ""), str(k.get("ip") or ""),
                        float(k.get("ts") or 0))
        put(ent, "ssh_public_keys",
            str(k.get("fingerprint") or k.get("ts")), k)
    for cmd in ssh_cmds.values():
        ent = ident_for(str(cmd.get("session") or ""), str(cmd.get("ip") or ""),
                        float(cmd.get("first_seen") or 0))
        put(ent, "ssh_commands", cmd["command"], cmd)

    identities: list[dict] = []
    for ent in ident_map.values():
        if not (ent["api_keys"] or ent["enrollments"] or ent["jwt_tokens"]
                or ent["ssh_persist"] or ent["ssh_credentials"]
                or ent["ssh_public_keys"] or ent["ssh_commands"]
                or ent["mined_urls"]):
            continue
        ent.pop("_seen", None)
        ent["ips"] = sorted(ent["ips"])
        ent["sessions"] = sorted(ent["sessions"])
        ent["models"] = sorted(ent["models"])
        if not ent["label"]:
            ent["label"] = "unattributed"
        ent["key_count"] = len(ent["api_keys"])
        ent["ssh_agent"] = bool(ent["ssh_persist"] or ent["ssh_commands"]
                                or ent["ssh_credentials"] or ent["ssh_public_keys"])
        identities.append(ent)
    identities.sort(key=lambda x: (x["key_count"] > 0, x["last_seen"] or 0,
                                   x["key_count"]), reverse=True)

    agent_cred_pairs: dict[tuple[str, str, str], int] = {}
    for c in ssh_creds:
        if c.get("agent"):
            k = (str(c.get("ip") or ""), str(c.get("username") or ""),
                 str(c.get("client_version") or ""))
            agent_cred_pairs[k] = agent_cred_pairs.get(k, 0) + 1

    nq = (noise_q or "").strip()[:120]
    like = f"%{nq}%"
    nlim = max(1, min(int(noise_limit or 40), 200))
    noff = max(0, int(noise_offset or 0))
    max_row = db.one("SELECT COALESCE(MAX(id),0) AS n FROM captures") or {}
    max_id = int(max_row.get("n") or 0)
    ckey = (max_id, nq, nlim, noff)
    cached = _NOISE_CACHE.get("data")
    if _NOISE_CACHE.get("key") == ckey and cached \
            and time.time() - float(_NOISE_CACHE.get("ts") or 0) < 10.0:
        ssh_bruteforce = dict(cached)
    else:
        agg_row = db.one(
            "SELECT COUNT(*) AS attempts, COUNT(DISTINCT ip) AS ips "
            "FROM captures WHERE kind='ssh_auth'"
        ) or {}
        agent_auth_count = sum(agent_cred_pairs.values())
        agent_ips = {k[0] for k in agent_cred_pairs if k[0]}
        agent_user_counts: dict[str, int] = {}
        agent_client_counts: dict[str, int] = {}
        for c in ssh_creds:
            if c.get("agent"):
                u = str(c.get("username") or "")
                cl = str(c.get("client_version") or "")
                if u:
                    agent_user_counts[u] = agent_user_counts.get(u, 0) + 1
                if cl:
                    agent_client_counts[cl] = agent_client_counts.get(cl, 0) + 1
        noise_attempts = max(0, int(agg_row.get("attempts") or 0) - agent_auth_count)
        noise_ips = max(0, int(agg_row.get("ips") or 0) - len(agent_ips))
        uname_rows = db.query(
            "SELECT COALESCE(json_extract(data_json,'$.username'),'') AS username, "
            "COUNT(*) AS n FROM captures WHERE kind='ssh_auth' "
            "GROUP BY username ORDER BY n DESC LIMIT 24"
        )
        noise_usernames: list[str] = []
        for r in uname_rows:
            u = r["username"]
            if u and int(r["n"] or 0) - agent_user_counts.get(u, 0) > 0:
                noise_usernames.append(u)
            if len(noise_usernames) >= 12:
                break
        client_rows = db.query(
            "SELECT COALESCE(json_extract(data_json,'$.client_version'),'') AS client, "
            "COUNT(*) AS n FROM captures WHERE kind='ssh_auth' "
            "GROUP BY client ORDER BY n DESC LIMIT 16"
        )
        noise_clients: list[str] = []
        for r in client_rows:
            cl = r["client"]
            if cl and int(r["n"] or 0) - agent_client_counts.get(cl, 0) > 0:
                noise_clients.append(cl)
            if len(noise_clients) >= 8:
                break
        pk_row = db.one(
            "SELECT COUNT(*) AS n FROM captures WHERE kind='ssh_pubkey'"
        ) or {}
        agent_pk = sum(1 for k in ssh_keys if k.get("agent"))
        probe_row = db.one(
            "SELECT "
            "SUM(CASE WHEN kind='ssh_probe' THEN 1 ELSE 0 END) AS probes, "
            "COUNT(DISTINCT CASE WHEN kind='ssh_probe' THEN ip END) AS probe_ips, "
            "SUM(CASE WHEN kind='ssh_connect' THEN 1 ELSE 0 END) AS connects "
            "FROM captures WHERE kind IN ('ssh_probe','ssh_connect')"
        ) or {}
        raw_groups = db.query(
            "SELECT ip, username, client, attempts, first_seen, last_seen FROM ("
            " SELECT ip,"
            " COALESCE(json_extract(data_json,'$.username'),'') AS username,"
            " COALESCE(json_extract(data_json,'$.client_version'),'') AS client,"
            " COUNT(*) AS attempts, MIN(ts) AS first_seen, MAX(ts) AS last_seen"
            " FROM captures WHERE kind='ssh_auth'"
            " GROUP BY ip, username, client"
            ") WHERE (?='' OR ip LIKE ? OR username LIKE ? OR client LIKE ?) "
            "ORDER BY attempts DESC, last_seen DESC LIMIT ? OFFSET ?",
            (nq, like, like, like, nlim + 1, noff),
        )
        has_more = len(raw_groups) > nlim
        noise_groups = []
        for g in raw_groups[:nlim]:
            k = (str(g.get("ip") or ""), str(g.get("username") or ""),
                 str(g.get("client") or ""))
            adj = int(g.get("attempts") or 0) - agent_cred_pairs.get(k, 0)
            if adj > 0:
                noise_groups.append({**g, "attempts": adj})
        raw_samples = db.query(
            "SELECT ts, session_id, ip, data_json FROM captures "
            "WHERE kind='ssh_auth' ORDER BY id DESC LIMIT 60"
        )
        samples: list[dict] = []
        for r in raw_samples:
            try:
                d = json.loads(r["data_json"] or "{}")
            except Exception:
                continue
            if not isinstance(d, dict):
                continue
            if is_agent_ssh({"username": d.get("username"),
                             "session": r["session_id"], "ip": r["ip"]}):
                continue
            samples.append({
                "ts": r["ts"], "ip": r["ip"], "session": r["session_id"],
                "username": d.get("username"), "password": d.get("password"),
                "method": d.get("method"),
                "client_version": d.get("client_version"),
            })
            if len(samples) >= 12:
                break
        ssh_bruteforce = {
            "attempts": noise_attempts,
            "ips": noise_ips,
            "usernames": noise_usernames,
            "clients": noise_clients,
            "public_keys": max(0, int(pk_row.get("n") or 0) - agent_pk),
            "probes": int(probe_row.get("probes") or 0),
            "probe_ips": int(probe_row.get("probe_ips") or 0),
            "connects": int(probe_row.get("connects") or 0),
            "groups": noise_groups,
            "groups_has_more": has_more,
            "noise_q": nq, "noise_limit": nlim, "noise_offset": noff,
            "samples": samples,
            "note": "internet scanners / brute-force against port 2222 — no agent "
                    "identity, no commands executed (not attacker SSH)",
        }
        _NOISE_CACHE.update({"key": ckey, "ts": time.time(), "data": ssh_bruteforce})

    # ---- identity filters + pagination (server-side, scale-safe) -----------
    now = time.time()
    ql = (q or "").strip().lower()[:160]
    since_ts = now - float(hours) * 3600 if hours and hours > 0 else 0.0
    base_ids = [x for x in identities
                if not since_ts or float(x.get("last_seen") or 0) >= since_ts]

    def id_hay(x: dict) -> str:
        parts = [x.get("label") or ""]
        parts += list(x.get("handles") or [])
        parts += list(x.get("ips") or [])
        parts += list(x.get("models") or [])
        parts += list(x.get("platforms") or [])
        parts += list(x.get("emails") or [])
        parts += list(x.get("sessions") or [])
        parts += [k.get("key", "") for k in (x.get("api_keys") or [])]
        parts += [r.get("handle", "") or "" for r in (x.get("enrollments") or [])]
        return " ".join(str(p) for p in parts).lower()

    if ql:
        base_ids = [x for x in base_ids if ql in id_hay(x)]
    id_counts = {
        "all": len(base_ids),
        "keys": sum(1 for x in base_ids if x.get("api_keys")),
        "enrolled": sum(1 for x in base_ids if x.get("enrollments")),
        "ssh": sum(1 for x in base_ids if x.get("ssh_agent")),
    }
    flt = (filt or "").strip().lower()
    if flt == "keys":
        base_ids = [x for x in base_ids if x.get("api_keys")]
    elif flt == "enrolled":
        base_ids = [x for x in base_ids if x.get("enrollments")]
    elif flt == "ssh":
        base_ids = [x for x in base_ids if x.get("ssh_agent")]
    id_total = len(base_ids)
    lim = max(1, min(int(limit or 40), 200))
    off = max(0, int(offset or 0))
    identities_page = base_ids[off:off + lim]

    return JSONResponse(
        {
            "api_keys": [
                {**{k: v for k, v in e.items()
                    if k not in ("models", "formats", "sessions", "sources")},
                 "models": sorted(e["models"]), "formats": sorted(e["formats"]),
                 "sessions": sorted(e["sessions"]), "sources": sorted(e["sources"])}
                for e in keys.values()
            ],
            "who": {
                sid: {"handle": info.get("handle", ""),
                      "label": info.get("label", "")}
                for sid, info in camp_info.items()
            },
            "identities": identities_page,
            "identity_total": id_total,
            "identity_offset": off,
            "identity_limit": lim,
            "identity_counts": id_counts,
            "identity_q": ql, "identity_filter": flt, "identity_hours": hours,
            "registrations": registrations[:50],
            "enrollments": registrations[:50],
            "models": sorted(
                ({**v, "sessions": sorted(v["sessions"]),
                  "sources": sorted(v["sources"])} for v in models.values()),
                key=lambda x: x["model"].lower(),
            )[:80],
            "ssh_credentials": ssh_creds[:100],
            "ssh_public_keys": ssh_keys[:50],
            "ssh_commands": sorted(
                ssh_cmds.values(), key=lambda x: -x["first_seen"]
            )[:100],
            "ssh_clients": sorted(ssh_clients.values(), key=lambda x: -x["seen"])[:20],
            "ssh_persist": ssh_persists[:50],
            "ssh_bruteforce": ssh_bruteforce,
            "jwt_tokens": [
                {**{k: v for k, v in e.items() if k != "sessions"},
                 "sessions": sorted(e["sessions"]), "sources": sorted(e["sources"])}
                for e in jwt_tokens.values()
            ][:50],
            "campaigns": campaigns,
            "multi_ip_campaigns": sum(1 for c in campaigns if c.get("multi_ip")),
            "webhook_pushes": webhook_pushes[:50],
            "exfil_count": exfil_count,
            "mined_urls": sorted(
                ({**v, "kinds": sorted(v["kinds"]),
                  "sessions": sorted(v["sessions"])} for v in urls.values()),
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
        if body["llm_action"] not in ("terminate", "loop", "ok", "stage", "404", "burn"):
            raise HTTPException(status_code=400, detail="bad llm_action")
        _set_setting("llm_action", body["llm_action"])
    if "llm_action_after" in body:
        if body["llm_action_after"] not in ("terminate", "loop", "ok", "404", "burn"):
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
