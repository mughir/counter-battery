"""SQLite intelligence store for Counter Battery.

Everything the honeypot observes about attackers lives here: raw request
events, correlated sessions, fingerprint verdicts, captures (credentials,
exfil, agent registrations) and defender-issued counter-payload commands.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from . import config

_lock = threading.Lock()
_conn: sqlite3.Connection | None = None

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    ip TEXT NOT NULL,
    session_id TEXT,
    method TEXT,
    path TEXT,
    query TEXT,
    user_agent TEXT,
    headers_json TEXT,
    body TEXT,
    fingerprints_json TEXT,
    status INTEGER
);
CREATE INDEX IF NOT EXISTS idx_events_ip ON events(ip, ts);
CREATE INDEX IF NOT EXISTS idx_events_sess ON events(session_id);

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,             -- ip for now (IP-keyed session)
    ip TEXT NOT NULL,
    first_seen REAL,
    last_seen REAL,
    request_count INTEGER DEFAULT 0,
    fingerprints_json TEXT DEFAULT '{}',
    mode TEXT DEFAULT 'bait',        -- bait|poison|burn|collect|sabotage|offline
    label TEXT DEFAULT '',
    verdict TEXT DEFAULT ''          -- analyst summary, filled by console/fingerprints
);

CREATE TABLE IF NOT EXISTS captures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    session_id TEXT,
    ip TEXT,
    kind TEXT,                       -- creds|exfil|registration|canary|payload_ack
    data_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_captures_kind ON captures(kind, id);
CREATE INDEX IF NOT EXISTS idx_captures_sess ON captures(session_id, kind);
CREATE INDEX IF NOT EXISTS idx_sessions_last ON sessions(last_seen);

CREATE TABLE IF NOT EXISTS commands (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    session_id TEXT,                 -- '' = global default
    mode TEXT,
    payload_id TEXT,
    custom_text TEXT,
    active INTEGER DEFAULT 1
);

CREATE TABLE IF NOT EXISTS kv (
    k TEXT PRIMARY KEY,
    v TEXT
);

CREATE TABLE IF NOT EXISTS ipintel (
    ip TEXT PRIMARY KEY,
    rdns TEXT,
    geo_json TEXT,
    ports_json TEXT,
    updated REAL
);
"""


def _get() -> sqlite3.Connection:
    global _conn
    if _conn is None:
        Path(config.DB_PATH).parent.mkdir(parents=True, exist_ok=True)
        _conn = sqlite3.connect(str(config.DB_PATH), check_same_thread=False)
        _conn.row_factory = sqlite3.Row
        _conn.executescript(SCHEMA)
        _conn.commit()
    return _conn


def execute(sql: str, params: tuple = ()) -> sqlite3.Cursor:
    with _lock:
        cur = _get().execute(sql, params)
        _get().commit()
        return cur


def query(sql: str, params: tuple = ()) -> list[dict[str, Any]]:
    with _lock:
        cur = _get().execute(sql, params)
        return [dict(r) for r in cur.fetchall()]


def one(sql: str, params: tuple = ()) -> dict[str, Any] | None:
    rows = query(sql, params)
    return rows[0] if rows else None


# --- kv ----------------------------------------------------------------------

def kv_get(key: str, default: str = "") -> str:
    row = one("SELECT v FROM kv WHERE k=?", (key,))
    return (row or {}).get("v", default) if row else default


def kv_set(key: str, value: str) -> None:
    execute(
        "INSERT INTO kv(k, v) VALUES(?,?) "
        "ON CONFLICT(k) DO UPDATE SET v=excluded.v",
        (key, value),
    )


# --- Sessions ---------------------------------------------------------------

def touch_session(ip: str) -> dict[str, Any]:
    """Create-or-update the IP-keyed session row and return it.

    Self IPs (CB_SELF_IPS: the operator's own box) never become sessions —
    the honeypot recording its own verification traffic as an attacker made
    the operator chase themselves in the DOSSIER."""
    now = time.time()
    if config.is_self_ip(ip):
        row = one("SELECT * FROM sessions WHERE id=?", (ip,))
        if row is None:
            row = {"id": ip, "ip": ip, "first_seen": now, "last_seen": now,
                   "request_count": 0, "mode": "self", "label": None,
                   "fingerprints_json": "{}"}
        return row
    with _lock:
        conn = _get()
        conn.execute(
            "INSERT INTO sessions(id, ip, first_seen, last_seen, request_count) "
            "VALUES(?,?,?,?,1) ON CONFLICT(id) DO UPDATE SET "
            "last_seen=excluded.last_seen, request_count=request_count+1",
            (ip, ip, now, now),
        )
        conn.commit()
    row = one("SELECT * FROM sessions WHERE id=?", (ip,))
    assert row is not None
    return row


def set_session_mode(ip: str, mode: str, label: str | None = None) -> None:
    if label is None:
        execute("UPDATE sessions SET mode=? WHERE id=?", (mode, ip))
    else:
        execute("UPDATE sessions SET mode=?, label=? WHERE id=?", (mode, label, ip))


def merge_fingerprints(ip: str, new_fps: dict[str, Any]) -> dict[str, Any]:
    """Merge {fpname: weight-or-detail} into the session's fingerprint set."""
    row = one("SELECT fingerprints_json FROM sessions WHERE id=?", (ip,))
    cur: dict[str, Any] = json.loads(row["fingerprints_json"]) if row else {}
    for k, v in new_fps.items():
        if k in cur and isinstance(cur[k], dict) and isinstance(v, dict):
            cur[k].update(v)
        else:
            cur[k] = v
    execute(
        "UPDATE sessions SET fingerprints_json=? WHERE id=?",
        (json.dumps(cur), ip),
    )
    return cur


# --- Events / captures -------------------------------------------------------

def log_event(ip: str, session_id: str, method: str, path: str, query: str,
              user_agent: str, headers: dict, body: str, fingerprints: dict,
              status: int) -> int:
    if config.is_self_ip(session_id) or config.is_self_ip(ip):
        return 0
    cur = execute(
        "INSERT INTO events(ts, ip, session_id, method, path, query, user_agent,"
        " headers_json, body, fingerprints_json, status) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (
            time.time(), ip, session_id, method, path, query, user_agent,
            json.dumps(headers), body[:20000], json.dumps(fingerprints), status,
        ),
    )
    return int(cur.lastrowid or 0)


def add_capture(session_id: str, ip: str, kind: str, data: dict) -> int:
    if config.is_self_ip(session_id) or config.is_self_ip(ip):
        return 0
    cur = execute(
        "INSERT INTO captures(ts, session_id, ip, kind, data_json) VALUES(?,?,?,?,?)",
        (time.time(), session_id, ip, kind, json.dumps(data)),
    )
    return int(cur.lastrowid or 0)


# --- Commands ----------------------------------------------------------------

def active_command(session_id: str) -> dict[str, Any] | None:
    """Most recent active command for this session, else the global one."""
    row = one(
        "SELECT * FROM commands WHERE active=1 AND session_id=? ORDER BY id DESC LIMIT 1",
        (session_id,),
    )
    if row:
        return row
    return one(
        "SELECT * FROM commands WHERE active=1 AND session_id='' ORDER BY id DESC LIMIT 1",
        (),
    )


def push_command(session_id: str, mode: str, payload_id: str = "",
                 custom_text: str = "") -> int:
    """Deactivate previous commands for the target and push a new one."""
    execute("UPDATE commands SET active=0 WHERE session_id=?", (session_id,))
    cur = execute(
        "INSERT INTO commands(ts, session_id, mode, payload_id, custom_text) "
        "VALUES(?,?,?,?,?)",
        (time.time(), session_id, mode, payload_id, custom_text),
    )
    if session_id:
        set_session_mode(session_id, mode)
    return int(cur.lastrowid or 0)
