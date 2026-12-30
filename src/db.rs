//! SQLite intelligence store for Counter Battery (Rust port).
//!
//! Everything the honeypot observes about attackers lives here: raw request
//! events, correlated sessions, fingerprint verdicts, captures (credentials,
//! exfil, agent registrations) and defender-issued counter-payload commands.
//!
//! The Python original keeps one module-global connection behind a lock; this
//! mirrors that with a `Mutex<Connection>`. The honeypot's load (hundreds of
//! attacker bots, not the protected site's traffic) is trivial for a single
//! serialized SQLite connection.

use once_cell::sync::Lazy;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Map, Value};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::CONFIG;

const SCHEMA: &str = r#"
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
    id TEXT PRIMARY KEY,
    ip TEXT NOT NULL,
    first_seen REAL,
    last_seen REAL,
    request_count INTEGER DEFAULT 0,
    fingerprints_json TEXT DEFAULT '{}',
    mode TEXT DEFAULT 'bait',
    label TEXT DEFAULT '',
    verdict TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS captures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    session_id TEXT,
    ip TEXT,
    kind TEXT,
    data_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_captures_kind ON captures(kind, id);
CREATE INDEX IF NOT EXISTS idx_captures_sess ON captures(session_id, kind);
CREATE INDEX IF NOT EXISTS idx_sessions_last ON sessions(last_seen);

CREATE TABLE IF NOT EXISTS commands (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    session_id TEXT,
    mode TEXT,
    payload_id TEXT,
    custom_text TEXT,
    active INTEGER DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_commands_active ON commands(active, session_id, id);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);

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

CREATE TABLE IF NOT EXISTS program_tokens (
    token TEXT PRIMARY KEY,
    session_id TEXT,
    issued_at REAL,
    data_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_program_tokens_session ON program_tokens(session_id, issued_at);
"#;

static CONN: Lazy<Mutex<Connection>> = Lazy::new(|| {
    if let Some(parent) = CONFIG.db_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let conn = Connection::open(&CONFIG.db_path).expect("open sqlite db");
    conn.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000;",
    )
    .expect("configure sqlite pragmas");
    conn.execute_batch(SCHEMA).expect("init schema");
    migrate_legacy_program_tokens(&conn);
    Mutex::new(conn)
});

/// One-time migration from the legacy `kv['program_tokens']` JSON blob into the
/// dedicated `program_tokens` table. Preserves existing tokens across upgrades.
fn migrate_legacy_program_tokens(conn: &Connection) {
    let raw: Option<String> = conn
        .query_row(
            "SELECT v FROM kv WHERE k='program_tokens'",
            [],
            |r| r.get(0),
        )
        .optional()
        .unwrap_or(None);
    let Some(raw) = raw else { return };
    if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&raw) {
        for (tok, info) in map {
            let sid = info
                .get("session")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let issued_at = info
                .get("issued_at")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let _ = conn.execute(
                "INSERT OR IGNORE INTO program_tokens(token, session_id, issued_at, data_json) \
                 VALUES(?1,?2,?3,?4)",
                params![tok, sid, issued_at, info.to_string()],
            );
        }
    }
    let _ = conn.execute("DELETE FROM kv WHERE k='program_tokens'", []);
}

/// Unix epoch seconds as a float, matching Python's `time.time()`.
pub fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Force the connection open (and schema applied) at startup so a bad path
/// fails loudly before we start serving.
pub fn init() {
    Lazy::force(&CONN);
}

// --- Session row -------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Session {
    pub id: String,
    pub ip: String,
    pub request_count: i64,
    pub fingerprints_json: String,
    pub mode: String,
}

// --- kv ----------------------------------------------------------------------

pub fn kv_get(key: &str, default: &str) -> String {
    let conn = CONN.lock().unwrap();
    conn.query_row("SELECT v FROM kv WHERE k=?1", params![key], |r| {
        r.get::<_, String>(0)
    })
    .unwrap_or_else(|_| default.to_string())
}

pub fn kv_set(key: &str, value: &str) {
    let conn = CONN.lock().unwrap();
    let _ = conn.execute(
        "INSERT INTO kv(k, v) VALUES(?1,?2) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
        params![key, value],
    );
}

// --- Sessions ----------------------------------------------------------------

/// Create-or-update the IP-keyed session row and return it.
///
/// Self IPs (`CB_SELF_IPS`: the operator's own box) never become sessions —
/// the honeypot must not record its own verification traffic as an attacker.
pub fn touch_session(ip: &str) -> Session {
    if CONFIG.is_self_ip(ip) {
        let conn = CONN.lock().unwrap();
        return conn
            .query_row(
                "SELECT id, ip, request_count, fingerprints_json, mode FROM sessions WHERE id=?1",
                params![ip],
                |r| {
                    Ok(Session {
                        id: r.get(0)?,
                        ip: r.get(1)?,
                        request_count: r.get(2)?,
                        fingerprints_json: r.get(3)?,
                        mode: r.get(4)?,
                    })
                },
            )
            .unwrap_or_else(|_| Session {
                id: ip.to_string(),
                ip: ip.to_string(),
                request_count: 0,
                fingerprints_json: "{}".to_string(),
                mode: "self".to_string(),
            });
    }
    let now = now();
    let conn = CONN.lock().unwrap();
    let _ = conn.execute(
        "INSERT INTO sessions(id, ip, first_seen, last_seen, request_count) \
         VALUES(?1,?2,?3,?3,1) ON CONFLICT(id) DO UPDATE SET \
         last_seen=excluded.last_seen, request_count=request_count+1",
        params![ip, ip, now],
    );
    conn.query_row(
        "SELECT id, ip, request_count, fingerprints_json, mode FROM sessions WHERE id=?1",
        params![ip],
        |r| {
            Ok(Session {
                id: r.get(0)?,
                ip: r.get(1)?,
                request_count: r.get(2)?,
                fingerprints_json: r.get(3)?,
                mode: r.get(4)?,
            })
        },
    )
    .expect("session row exists after upsert")
}

pub fn session_mode(ip: &str) -> String {
    let conn = CONN.lock().unwrap();
    conn.query_row("SELECT mode FROM sessions WHERE id=?1", params![ip], |r| {
        r.get::<_, String>(0)
    })
    .unwrap_or_else(|_| "bait".to_string())
}

pub fn set_session_mode(ip: &str, mode: &str) {
    let conn = CONN.lock().unwrap();
    let _ = conn.execute(
        "UPDATE sessions SET mode=?1 WHERE id=?2",
        params![mode, ip],
    );
}

/// Merge `{fpname: {weight, detail, count}}` into the session's fingerprint set.
/// Nested dicts are updated key-by-key, matching the Python merge.
pub fn merge_fingerprints(ip: &str, new_fps: &Map<String, Value>) {
    let conn = CONN.lock().unwrap();
    let cur_raw: String = conn
        .query_row(
            "SELECT fingerprints_json FROM sessions WHERE id=?1",
            params![ip],
            |r| r.get(0),
        )
        .unwrap_or_else(|_| "{}".to_string());
    let mut cur: Map<String, Value> = serde_json::from_str(&cur_raw).unwrap_or_default();
    for (k, v) in new_fps {
        match (cur.get_mut(k), v) {
            (Some(Value::Object(existing)), Value::Object(incoming)) => {
                for (ik, iv) in incoming {
                    existing.insert(ik.clone(), iv.clone());
                }
            }
            _ => {
                cur.insert(k.clone(), v.clone());
            }
        }
    }
    let _ = conn.execute(
        "UPDATE sessions SET fingerprints_json=?1 WHERE id=?2",
        params![Value::Object(cur).to_string(), ip],
    );
}

// --- Events / captures -------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub fn log_event(
    ip: &str,
    session_id: &str,
    method: &str,
    path: &str,
    query: &str,
    user_agent: &str,
    headers: &Value,
    body: &str,
    fingerprints: &Value,
    status: u16,
) {
    if CONFIG.is_self_ip(session_id) || CONFIG.is_self_ip(ip) {
        return;
    }
    let body_trunc: String = body.chars().take(20000).collect();
    let conn = CONN.lock().unwrap();
    let _ = conn.execute(
        "INSERT INTO events(ts, ip, session_id, method, path, query, user_agent, \
         headers_json, body, fingerprints_json, status) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
        params![
            now(),
            ip,
            session_id,
            method,
            path,
            query,
            user_agent,
            headers.to_string(),
            body_trunc,
            fingerprints.to_string(),
            status as i64
        ],
    );
}

pub fn add_capture(session_id: &str, ip: &str, kind: &str, data: Value) {
    if CONFIG.is_self_ip(session_id) || CONFIG.is_self_ip(ip) {
        return;
    }
    let conn = CONN.lock().unwrap();
    let _ = conn.execute(
        "INSERT INTO captures(ts, session_id, ip, kind, data_json) VALUES(?1,?2,?3,?4,?5)",
        params![now(), session_id, ip, kind, data.to_string()],
    );
}

// --- Commands ----------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct Command {
    pub mode: String,
    pub payload_id: String,
    pub custom_text: String,
}

/// Deactivate previous commands for the target and push a new one. Mirrors
/// Python `db.push_command`; returns the new command id. When `session_id` is
/// non-empty, the session's live mode is updated too.
pub fn push_command(session_id: &str, mode: &str, payload_id: &str, custom_text: &str) -> i64 {
    let id = {
        let conn = CONN.lock().unwrap();
        let _ = conn.execute("UPDATE commands SET active=0 WHERE session_id=?1", params![session_id]);
        let _ = conn.execute(
            "INSERT INTO commands(ts, session_id, mode, payload_id, custom_text) VALUES(?1,?2,?3,?4,?5)",
            params![now(), session_id, mode, payload_id, custom_text],
        );
        conn.last_insert_rowid()
    };
    if !session_id.is_empty() {
        set_session_mode(session_id, mode);
    }
    id
}

/// Run a read-only query and return each row as a JSON object keyed by column
/// name — the analog of the Python console's dict-row `db.query`. SQLite types
/// map to JSON (NULL→null, int→number, real→number, text→string, blob→lossy
/// string). Used throughout the defender console, which is almost all
/// SELECT→JSON passthrough.
pub fn query_json(sql: &str, params: &[&dyn rusqlite::ToSql]) -> Vec<Value> {
    let conn = CONN.lock().unwrap();
    let mut stmt = match conn.prepare(sql) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[db] prepare failed: {e}");
            return Vec::new();
        }
    };
    let cols: Vec<String> = stmt.column_names().iter().map(|c| c.to_string()).collect();
    let rows = stmt.query_map(params, |row| {
        let mut obj = serde_json::Map::with_capacity(cols.len());
        for (i, name) in cols.iter().enumerate() {
            let v = match row.get_ref(i) {
                Ok(rusqlite::types::ValueRef::Null) | Err(_) => Value::Null,
                Ok(rusqlite::types::ValueRef::Integer(n)) => Value::from(n),
                Ok(rusqlite::types::ValueRef::Real(f)) => Value::from(f),
                Ok(rusqlite::types::ValueRef::Text(t)) => {
                    Value::from(String::from_utf8_lossy(t).into_owned())
                }
                Ok(rusqlite::types::ValueRef::Blob(b)) => {
                    Value::from(String::from_utf8_lossy(b).into_owned())
                }
            };
            obj.insert(name.clone(), v);
        }
        Ok(Value::Object(obj))
    });
    match rows {
        Ok(it) => it.filter_map(|r| r.ok()).collect(),
        Err(e) => {
            eprintln!("[db] query failed: {e}");
            Vec::new()
        }
    }
}

/// Run a read-only query with owned String parameters (handy for dynamic
/// `IN (...)` chunks in the harvest endpoint).
pub fn query_json_strings(sql: &str, params: &[String]) -> Vec<Value> {
    let refs: Vec<&dyn rusqlite::ToSql> = params.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
    query_json(sql, refs.as_slice())
}

/// Most recent active command for this session, else the global one.
pub fn active_command(session_id: &str) -> Option<Command> {
    let conn = CONN.lock().unwrap();
    let read = |sid: &str| -> Option<Command> {
        conn.query_row(
            "SELECT mode, payload_id, custom_text FROM commands \
             WHERE active=1 AND session_id=?1 ORDER BY id DESC LIMIT 1",
            params![sid],
            |r| {
                Ok(Command {
                    mode: r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                    payload_id: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                    custom_text: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                })
            },
        )
        .ok()
    };
    read(session_id).or_else(|| read(""))
}

/// Count captures of a given kind for a session (used by the staged-delivery
/// ladder and the console).
pub fn capture_count(session_id: &str, kind: &str) -> i64 {
    let conn = CONN.lock().unwrap();
    conn.query_row(
        "SELECT COUNT(*) FROM captures WHERE session_id=?1 AND kind=?2",
        params![session_id, kind],
        |r| r.get(0),
    )
    .unwrap_or(0)
}

/// Highest capture id (O(1) via primary key; cache key for campaign
/// correlation and noise aggregation). Replaces `COUNT(*)` which slows down
/// once SSH background noise pushes captures into the millions.
pub fn captures_total() -> i64 {
    let conn = CONN.lock().unwrap();
    conn.query_row("SELECT COALESCE(MAX(id), 0) FROM captures", [], |r| r.get(0))
        .unwrap_or(0)
}

/// One identity-bearing capture row: (ts, session_id, ip, kind, data_json).
pub struct CaptureRow {
    pub ts: f64,
    pub session_id: String,
    pub ip: String,
    pub kind: String,
    pub data_json: String,
}

/// The most recent identity-bearing captures (newest first), for the campaign
/// correlator. `kinds` is substituted into an `IN (...)` list.
pub fn identity_captures(kinds: &[&str], limit: i64) -> Vec<CaptureRow> {
    let conn = CONN.lock().unwrap();
    let placeholders = kinds.iter().map(|_| "?").collect::<Vec<_>>().join(",");
    let sql = format!(
        "SELECT ts, session_id, ip, kind, data_json FROM captures WHERE kind IN ({placeholders}) ORDER BY id DESC LIMIT ?"
    );
    let mut stmt = match conn.prepare(&sql) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    let params: Vec<&dyn rusqlite::ToSql> = kinds
        .iter()
        .map(|k| k as &dyn rusqlite::ToSql)
        .chain(std::iter::once(&limit as &dyn rusqlite::ToSql))
        .collect();
    let rows = stmt.query_map(params.as_slice(), |r| {
        Ok(CaptureRow {
            ts: r.get::<_, Option<f64>>(0)?.unwrap_or(0.0),
            session_id: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
            ip: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
            kind: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
            data_json: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
        })
    });
    match rows {
        Ok(it) => it.filter_map(|r| r.ok()).collect(),
        Err(_) => Vec::new(),
    }
}

/// Count captures of a kind whose data_json matches a SQL LIKE pattern.
pub fn capture_count_like(session_id: &str, kind: &str, like: &str) -> i64 {
    let conn = CONN.lock().unwrap();
    conn.query_row(
        "SELECT COUNT(*) FROM captures WHERE session_id=?1 AND kind=?2 AND data_json LIKE ?3",
        params![session_id, kind, like],
        |r| r.get(0),
    )
    .unwrap_or(0)
}

/// Most recent capture data_json of a kind for a session.
#[allow(dead_code)]
pub fn latest_capture(session_id: &str, kind: &str) -> Option<String> {
    let conn = CONN.lock().unwrap();
    conn.query_row(
        "SELECT data_json FROM captures WHERE session_id=?1 AND kind=?2 ORDER BY id DESC LIMIT 1",
        params![session_id, kind],
        |r| r.get::<_, String>(0),
    )
    .ok()
}

/// Captures of a kind (newest first), optionally filtered by a LIKE pattern
/// on data_json. Returns `(ts, data_json)` rows.
pub fn captures(session_id: &str, kind: &str, like: Option<&str>, limit: i64) -> Vec<(f64, String)> {
    let pat = like.unwrap_or("%");
    let conn = CONN.lock().unwrap();
    let mut stmt = match conn.prepare(
        "SELECT ts, data_json FROM captures WHERE session_id=?1 AND kind=?2 \
         AND data_json LIKE ?3 ORDER BY id DESC LIMIT ?4",
    ) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    let rows = stmt.query_map(params![session_id, kind, pat, limit], |r| {
        Ok((r.get::<_, f64>(0)?, r.get::<_, String>(1)?))
    });
    match rows {
        Ok(it) => it.filter_map(Result::ok).collect(),
        Err(_) => Vec::new(),
    }
}

/// Ensure an ipintel row exists for this IP, so the console has a row to show
/// even before the background enrichment (`ipintel::ensure_enriched`) lands.
pub fn ensure_ipintel_row(ip: &str) {
    let conn = CONN.lock().unwrap();
    let _ = conn.execute(
        "INSERT INTO ipintel(ip, updated) VALUES(?1, ?2) ON CONFLICT(ip) DO NOTHING",
        params![ip, now()],
    );
}

/// One ipintel row: (rdns, geo_json, ports_json, updated). Any text column may
/// be NULL (hence `Option`). Used by the enrichment pipeline and the console.
pub struct IpIntel {
    pub rdns: Option<String>,
    pub geo_json: Option<String>,
    pub ports_json: Option<String>,
    pub updated: f64,
}

pub fn ipintel_get(ip: &str) -> Option<IpIntel> {
    let conn = CONN.lock().unwrap();
    conn.query_row(
        "SELECT rdns, geo_json, ports_json, updated FROM ipintel WHERE ip=?1",
        params![ip],
        |r| {
            Ok(IpIntel {
                rdns: r.get(0)?,
                geo_json: r.get(1)?,
                ports_json: r.get(2)?,
                updated: r.get::<_, Option<f64>>(3)?.unwrap_or(0.0),
            })
        },
    )
    .optional()
    .unwrap_or(None)
}

/// Upsert the passive-enrichment columns (rDNS + geo).
pub fn ipintel_set_geo(ip: &str, rdns: Option<&str>, geo_json: Option<&str>) {
    let conn = CONN.lock().unwrap();
    let _ = conn.execute(
        "INSERT INTO ipintel(ip, rdns, geo_json, updated) VALUES(?1,?2,?3,?4) \
         ON CONFLICT(ip) DO UPDATE SET rdns=excluded.rdns, geo_json=excluded.geo_json, \
         updated=excluded.updated",
        params![ip, rdns, geo_json, now()],
    );
}

/// Upsert the active-probe column (open ports + grabs).
pub fn ipintel_set_ports(ip: &str, ports_json: &str) {
    let conn = CONN.lock().unwrap();
    let _ = conn.execute(
        "INSERT INTO ipintel(ip, ports_json, updated) VALUES(?1,?2,?3) \
         ON CONFLICT(ip) DO UPDATE SET ports_json=excluded.ports_json, updated=excluded.updated",
        params![ip, ports_json, now()],
    );
}

/// Recent `(headers_json, path)` pairs for an IP's events (newest first).
pub fn events_headers_paths(ip: &str, limit: i64) -> Vec<(String, String)> {
    let conn = CONN.lock().unwrap();
    let mut stmt = match conn
        .prepare("SELECT headers_json, path FROM events WHERE ip=?1 ORDER BY id DESC LIMIT ?2")
    {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    let rows = stmt.query_map(params![ip, limit], |r| {
        Ok((r.get::<_, Option<String>>(0)?.unwrap_or_default(), r.get::<_, String>(1)?))
    });
    match rows {
        Ok(it) => it.filter_map(|r| r.ok()).collect(),
        Err(_) => Vec::new(),
    }
}

/// Build the `session`-dict-equivalent JSON the payload engine consumes.
pub fn session_json(s: &Session) -> Value {
    json!({
        "id": s.id,
        "ip": s.ip,
        "request_count": s.request_count,
        "fingerprints_json": s.fingerprints_json,
        "mode": s.mode,
    })
}

// --- Program tokens ----------------------------------------------------------

pub fn program_token_insert(token: &str, session_id: &str, issued_at: f64, data: &Value) {
    let conn = CONN.lock().unwrap();
    let _ = conn.execute(
        "INSERT OR REPLACE INTO program_tokens(token, session_id, issued_at, data_json) \
         VALUES(?1,?2,?3,?4)",
        params![token, session_id, issued_at, data.to_string()],
    );
}

pub fn program_token_get(token: &str) -> Option<Value> {
    if token.is_empty() {
        return None;
    }
    let conn = CONN.lock().unwrap();
    let raw: String = conn
        .query_row(
            "SELECT data_json FROM program_tokens WHERE token=?1",
            params![token],
            |r| r.get(0),
        )
        .ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn program_token_latest_for_session(session_id: &str) -> Option<Value> {
    let conn = CONN.lock().unwrap();
    let raw: String = conn
        .query_row(
            "SELECT data_json FROM program_tokens WHERE session_id=?1 \
             ORDER BY issued_at DESC LIMIT 1",
            params![session_id],
            |r| r.get(0),
        )
        .ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn program_token_update(token: &str, patch: Map<String, Value>) {
    let conn = CONN.lock().unwrap();
    let Ok(raw) = conn.query_row(
        "SELECT data_json FROM program_tokens WHERE token=?1",
        params![token],
        |r| r.get::<_, String>(0),
    ) else {
        return;
    };
    let mut rec = match serde_json::from_str::<Value>(&raw) {
        Ok(Value::Object(m)) => m,
        _ => return,
    };
    for (k, v) in patch {
        rec.insert(k, v);
    }
    let _ = conn.execute(
        "UPDATE program_tokens SET data_json=?1 WHERE token=?2",
        params![Value::Object(rec).to_string(), token],
    );
}

/// Total size of the SQLite DB on disk (main file + `-wal` + `-shm`).
pub fn db_size_bytes() -> u64 {
    let base = CONFIG.db_path.to_string_lossy();
    let candidates = [
        CONFIG.db_path.clone(),
        std::path::PathBuf::from(format!("{base}-wal")),
        std::path::PathBuf::from(format!("{base}-shm")),
    ];
    candidates
        .iter()
        .filter_map(|p| std::fs::metadata(p).ok().map(|m| m.len()))
        .sum()
}

/// Checkpoint WAL and vacuum the database to reclaim freed disk pages.
pub fn vacuum_db() -> Result<u64, String> {
    let conn = CONN.lock().unwrap();
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")
        .map_err(|e| format!("vacuum failed: {e}"))?;
    drop(conn);
    Ok(db_size_bytes())
}

/// Count rows that *would* be deleted by `prune_data(days, targets)` without
/// modifying the database.
pub fn retention_preview(days: i64, targets: &[String]) -> RetentionResult {
    let all_time = days == 0;
    let cutoff = if all_time {
        0.0
    } else {
        now() - (days.max(1) as f64) * 86400.0
    };
    let mut res = RetentionResult {
        days,
        cutoff_ts: cutoff,
        targets: targets.to_vec(),
        ..Default::default()
    };
    if targets.is_empty() {
        return res;
    }
    let has = |name: &str| targets.iter().any(|t| t == name);
    let conn = CONN.lock().unwrap();
    let count = |sql: &str, p: &[&dyn rusqlite::ToSql]| -> usize {
        conn.query_row(sql, p, |r| r.get::<_, i64>(0))
            .unwrap_or(0)
            .max(0) as usize
    };
    if has("events") {
        res.deleted_events = if all_time {
            count("SELECT COUNT(*) FROM events", &[])
        } else {
            count("SELECT COUNT(*) FROM events WHERE ts < ?1", &[&cutoff])
        };
    }
    if has("ssh_noise") {
        res.deleted_ssh_noise = if all_time {
            count(
                "SELECT COUNT(*) FROM captures WHERE kind IN ('ssh_auth','ssh_pubkey','ssh_connect','ssh_probe')",
                &[],
            )
        } else {
            count(
                "SELECT COUNT(*) FROM captures WHERE ts < ?1 AND kind IN ('ssh_auth','ssh_pubkey','ssh_connect','ssh_probe')",
                &[&cutoff],
            )
        };
    }
    if has("captures_other") {
        res.deleted_captures_other = if all_time {
            count(
                "SELECT COUNT(*) FROM captures WHERE kind NOT IN ('ssh_auth','ssh_pubkey','ssh_connect','ssh_probe')",
                &[],
            )
        } else {
            count(
                "SELECT COUNT(*) FROM captures WHERE ts < ?1 AND kind NOT IN ('ssh_auth','ssh_pubkey','ssh_connect','ssh_probe')",
                &[&cutoff],
            )
        };
    }
    if has("sessions") {
        res.deleted_sessions = if all_time {
            count(
                "SELECT COUNT(*) FROM sessions \
                 WHERE NOT EXISTS (SELECT 1 FROM events e WHERE e.session_id = sessions.id) \
                 AND NOT EXISTS (SELECT 1 FROM captures c WHERE c.session_id = sessions.id)",
                &[],
            )
        } else {
            count(
                "SELECT COUNT(*) FROM sessions WHERE last_seen < ?1 \
                 AND NOT EXISTS (SELECT 1 FROM events e WHERE e.session_id = sessions.id) \
                 AND NOT EXISTS (SELECT 1 FROM captures c WHERE c.session_id = sessions.id)",
                &[&cutoff],
            )
        };
    }
    if has("ipintel") {
        res.deleted_ipintel = if all_time {
            count(
                "SELECT COUNT(*) FROM ipintel \
                 WHERE NOT EXISTS (SELECT 1 FROM sessions s WHERE s.ip = ipintel.ip)",
                &[],
            )
        } else {
            count(
                "SELECT COUNT(*) FROM ipintel WHERE updated < ?1 \
                 AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.ip = ipintel.ip)",
                &[&cutoff],
            )
        };
    }
    res
}

// --- Data retention / auto-cleanup -------------------------------------------

pub const RETENTION_DAYS_OPTIONS: &[i64] = &[7, 30, 90, 365];
pub const RETENTION_TARGETS_ALL: &[&str] = &[
    "ssh_noise",
    "events",
    "captures_other",
    "sessions",
    "ipintel",
];
pub const DEFAULT_RETENTION_TARGETS: &str = "ssh_noise,events";

pub fn is_valid_retention_days(days: i64) -> bool {
    RETENTION_DAYS_OPTIONS.contains(&days)
}

pub fn validate_retention_targets(targets: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for t in targets {
        let k = t.trim().to_ascii_lowercase();
        if k.is_empty() {
            continue;
        }
        if !RETENTION_TARGETS_ALL.contains(&k.as_str()) {
            return Err(format!(
                "unknown retention target '{k}' (valid: {})",
                RETENTION_TARGETS_ALL.join(", ")
            ));
        }
        if !out.contains(&k) {
            out.push(k);
        }
    }
    Ok(out)
}

pub fn retention_config() -> (bool, i64, Vec<String>) {
    let enabled = kv_get("retention_enabled", "0") == "1";
    let days = kv_get("retention_days", "30")
        .parse::<i64>()
        .ok()
        .filter(|d| is_valid_retention_days(*d))
        .unwrap_or(30);
    let raw_targets = kv_get("retention_targets", DEFAULT_RETENTION_TARGETS);
    let targets: Vec<String> = raw_targets
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && RETENTION_TARGETS_ALL.contains(&s.as_str()))
        .collect();
    (enabled, days, targets)
}

#[derive(Debug, Clone, Default)]
pub struct RetentionResult {
    pub days: i64,
    pub cutoff_ts: f64,
    pub targets: Vec<String>,
    pub deleted_events: usize,
    pub deleted_ssh_noise: usize,
    pub deleted_captures_other: usize,
    pub deleted_sessions: usize,
    pub deleted_ipintel: usize,
}

impl RetentionResult {
    pub fn total_deleted(&self) -> usize {
        self.deleted_events
            + self.deleted_ssh_noise
            + self.deleted_captures_other
            + self.deleted_sessions
            + self.deleted_ipintel
    }

    pub fn to_json(&self) -> Value {
        json!({
            "days": self.days,
            "cutoff_ts": self.cutoff_ts,
            "targets": self.targets,
            "deleted": {
                "events": self.deleted_events,
                "ssh_noise": self.deleted_ssh_noise,
                "captures_other": self.deleted_captures_other,
                "sessions": self.deleted_sessions,
                "ipintel": self.deleted_ipintel,
                "total": self.total_deleted(),
            }
        })
    }
}

/// Delete rows older than `days` for the selected categories. When `days == 0`,
/// deletes ALL rows for the selected categories regardless of age (manual wipe).
/// Sessions and ipintel rows are only removed if no remaining events/captures
/// reference them.
pub fn prune_data(days: i64, targets: &[String]) -> RetentionResult {
    let all_time = days == 0;
    let cutoff = if all_time {
        0.0
    } else {
        now() - (days.max(1) as f64) * 86400.0
    };
    let mut res = RetentionResult {
        days,
        cutoff_ts: cutoff,
        targets: targets.to_vec(),
        ..Default::default()
    };
    if targets.is_empty() {
        return res;
    }
    let has = |name: &str| targets.iter().any(|t| t == name);
    let conn = CONN.lock().unwrap();
    if has("events") {
        res.deleted_events = if all_time {
            conn.execute("DELETE FROM events", []).unwrap_or(0)
        } else {
            conn.execute("DELETE FROM events WHERE ts < ?1", params![cutoff])
                .unwrap_or(0)
        };
    }
    if has("ssh_noise") {
        res.deleted_ssh_noise = if all_time {
            conn.execute(
                "DELETE FROM captures WHERE kind IN ('ssh_auth','ssh_pubkey','ssh_connect','ssh_probe')",
                [],
            )
            .unwrap_or(0)
        } else {
            conn.execute(
                "DELETE FROM captures WHERE ts < ?1 AND kind IN ('ssh_auth','ssh_pubkey','ssh_connect','ssh_probe')",
                params![cutoff],
            )
            .unwrap_or(0)
        };
    }
    if has("captures_other") {
        res.deleted_captures_other = if all_time {
            conn.execute(
                "DELETE FROM captures WHERE kind NOT IN ('ssh_auth','ssh_pubkey','ssh_connect','ssh_probe')",
                [],
            )
            .unwrap_or(0)
        } else {
            conn.execute(
                "DELETE FROM captures WHERE ts < ?1 AND kind NOT IN ('ssh_auth','ssh_pubkey','ssh_connect','ssh_probe')",
                params![cutoff],
            )
            .unwrap_or(0)
        };
    }
    if has("sessions") {
        res.deleted_sessions = if all_time {
            conn.execute(
                "DELETE FROM sessions \
                 WHERE NOT EXISTS (SELECT 1 FROM events e WHERE e.session_id = sessions.id) \
                 AND NOT EXISTS (SELECT 1 FROM captures c WHERE c.session_id = sessions.id)",
                [],
            )
            .unwrap_or(0)
        } else {
            conn.execute(
                "DELETE FROM sessions WHERE last_seen < ?1 \
                 AND NOT EXISTS (SELECT 1 FROM events e WHERE e.session_id = sessions.id) \
                 AND NOT EXISTS (SELECT 1 FROM captures c WHERE c.session_id = sessions.id)",
                params![cutoff],
            )
            .unwrap_or(0)
        };
    }
    if has("ipintel") {
        res.deleted_ipintel = if all_time {
            conn.execute(
                "DELETE FROM ipintel \
                 WHERE NOT EXISTS (SELECT 1 FROM sessions s WHERE s.ip = ipintel.ip)",
                [],
            )
            .unwrap_or(0)
        } else {
            conn.execute(
                "DELETE FROM ipintel WHERE updated < ?1 \
                 AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.ip = ipintel.ip)",
                params![cutoff],
            )
            .unwrap_or(0)
        };
    }
    res
}

pub fn record_retention_run(res: &RetentionResult) {
    kv_set("retention_last_run", &format!("{:.3}", now()));
    kv_set("retention_last_result", &res.to_json().to_string());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_retention_options() {
        assert!(is_valid_retention_days(7));
        assert!(is_valid_retention_days(30));
        assert!(is_valid_retention_days(90));
        assert!(is_valid_retention_days(365));
        assert!(!is_valid_retention_days(1));
        assert!(!is_valid_retention_days(14));

        assert_eq!(
            validate_retention_targets(&["ssh_noise".into(), "events".into(), "ssh_noise".into()]).unwrap(),
            vec!["ssh_noise".to_string(), "events".to_string()]
        );
        assert!(validate_retention_targets(&["bogus".into()]).is_err());
    }

    #[test]
    fn prune_data_respects_cutoff_and_targets() {
        init();
        let old_ts = now() - 40.0 * 86400.0;
        let fresh_ts = now() - 2.0 * 86400.0;
        let tag = "retention-unit-test";
        {
            let conn = CONN.lock().unwrap();
            let _ = conn.execute("DELETE FROM captures WHERE session_id=?1", params![tag]);
            let _ = conn.execute(
                "INSERT INTO captures(ts, session_id, ip, kind, data_json) VALUES(?1,?2,?2,'ssh_auth','{}')",
                params![old_ts, tag],
            );
            let _ = conn.execute(
                "INSERT INTO captures(ts, session_id, ip, kind, data_json) VALUES(?1,?2,?2,'ssh_auth','{}')",
                params![fresh_ts, tag],
            );
            let _ = conn.execute(
                "INSERT INTO captures(ts, session_id, ip, kind, data_json) VALUES(?1,?2,?2,'secret','{}')",
                params![old_ts, tag],
            );
        }
        let res = prune_data(30, &["ssh_noise".to_string()]);
        assert!(res.deleted_ssh_noise >= 1);
        assert_eq!(res.deleted_captures_other, 0);
        // Fresh ssh_auth and old secret must remain untouched.
        let conn = CONN.lock().unwrap();
        let rem_ssh: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM captures WHERE session_id=?1 AND kind='ssh_auth'",
                params![tag],
                |r| r.get(0),
            )
            .unwrap();
        let rem_sec: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM captures WHERE session_id=?1 AND kind='secret'",
                params![tag],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(rem_ssh, 1);
        assert_eq!(rem_sec, 1);
        drop(conn);

        // Manual all-period prune (days=0) deletes remaining fresh ssh_auth too,
        // while leaving secret captures untouched.
        let res_all = prune_data(0, &["ssh_noise".to_string()]);
        assert!(res_all.deleted_ssh_noise >= 1);
        let conn = CONN.lock().unwrap();
        let rem_ssh_after: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM captures WHERE session_id=?1 AND kind='ssh_auth'",
                params![tag],
                |r| r.get(0),
            )
            .unwrap();
        let rem_sec_after: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM captures WHERE session_id=?1 AND kind='secret'",
                params![tag],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(rem_ssh_after, 0);
        assert_eq!(rem_sec_after, 1);
        let _ = conn.execute("DELETE FROM captures WHERE session_id=?1", params![tag]);
    }

    #[test]
    fn program_tokens_crud_and_preview() {
        init();
        let tok = "scope-unit-test-token";
        let sid = "pt-test-session";
        let info = json!({"token": tok, "session": sid, "handle": "tester"});
        program_token_insert(tok, sid, 12345.0, &info);
        assert_eq!(
            program_token_get(tok).unwrap()["handle"],
            json!("tester")
        );
        assert_eq!(
            program_token_latest_for_session(sid).unwrap()["token"],
            json!(tok)
        );
        let mut patch = Map::new();
        patch.insert("verified".into(), json!(true));
        program_token_update(tok, patch);
        assert_eq!(program_token_get(tok).unwrap()["verified"], json!(true));
        let conn = CONN.lock().unwrap();
        let _ = conn.execute("DELETE FROM program_tokens WHERE token=?1", params![tok]);
        drop(conn);

        let prev = retention_preview(30, &["ssh_noise".to_string()]);
        assert_eq!(prev.days, 30);
    }
}
