//! Shared Fire Control compute layer backing both REST handlers and MCP tools.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Mutex;

use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::{db, fingerprint, identity, ipintel, payloads, program, secrets};

use super::auth::current_token;

/// Short-TTL cache for SQL-aggregated SSH background-noise queries so frequent
/// harvest polling never rescans a huge captures table.
struct NoiseCache {
    key: (i64, String, i64, i64),
    ts: f64,
    data: Option<Value>,
}
static NOISE_CACHE: Lazy<Mutex<NoiseCache>> = Lazy::new(|| {
    Mutex::new(NoiseCache {
        key: (-1, String::new(), 0, 0),
        ts: 0.0,
        data: None,
    })
});


fn fps_of(row: &Value) -> Map<String, Value> {
    row.get("fingerprints_json")
        .and_then(Value::as_str)
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

fn pick(row: &Value, keys: &[&str]) -> Map<String, Value> {
    let mut o = Map::new();
    for k in keys {
        o.insert((*k).to_string(), row.get(*k).cloned().unwrap_or(Value::Null));
    }
    o
}

fn gs(data: &Value, key: &str) -> String {
    data.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}

fn setting(key: &str, default: &str) -> String {
    db::kv_get(key, default)
}

fn str_vec(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
        .unwrap_or_default()
}

// --------------------------------------------------------- command helpers

fn normalize_command(body: &Value) -> Result<(String, String, String), String> {
    let mode = gs(body, "mode");
    const MODES: &[&str] = &["bait", "poison", "burn", "collect", "sabotage", "terminate", "offline"];
    if !mode.is_empty() && !MODES.contains(&mode.as_str()) {
        return Err("bad mode".to_string());
    }
    let ids: Vec<String> = match body.get("payload_ids") {
        Some(Value::Array(a)) => a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
        Some(Value::Null) | None => {
            let single = gs(body, "payload_id");
            if single.is_empty() {
                vec![]
            } else {
                vec![single]
            }
        }
        Some(_) => return Err("payload_ids must be a list".to_string()),
    };
    let bad: Vec<&String> = ids.iter().filter(|p| !payloads::is_known_pid(p)).collect();
    if !bad.is_empty() {
        return Err(format!("unknown payload ids: {bad:?}"));
    }
    let payload_json = if ids.is_empty() {
        String::new()
    } else {
        serde_json::to_string(&ids).unwrap_or_default()
    };
    Ok((mode, payload_json, gs(body, "custom_text")))
}

// ------------------------------------------- shared compute layer (REST + MCP)

pub(crate) fn compute_stats() -> Value {
    let sessions = db::query_json("SELECT last_seen, fingerprints_json FROM sessions", &[]);
    let caps = db::query_json("SELECT kind, COUNT(*) n FROM captures GROUP BY kind", &[]);
    let now = db::now();
    let active = sessions
        .iter()
        .filter(|s| now - s.get("last_seen").and_then(Value::as_f64).unwrap_or(0.0) < 300.0)
        .count();
    let bots = sessions
        .iter()
        .filter(|s| fingerprint::session_verdict(&fps_of(s)).contains("AUTOMATED"))
        .count();
    let llm_hits = caps
        .iter()
        .find(|c| c.get("kind").and_then(Value::as_str) == Some("llm_traffic"))
        .and_then(|c| c.get("n").and_then(Value::as_i64))
        .unwrap_or(0);
    let mut captures_map = Map::new();
    for c in &caps {
        if let Some(k) = c.get("kind").and_then(Value::as_str) {
            captures_map.insert(k.to_string(), c.get("n").cloned().unwrap_or(Value::from(0)));
        }
    }
    let events_n = db::query_json("SELECT COUNT(*) n FROM events", &[])
        .first()
        .and_then(|r| r.get("n").and_then(Value::as_i64))
        .unwrap_or(0);
    let gcmd = db::query_json(
        "SELECT mode FROM commands WHERE active=1 AND session_id='' ORDER BY id DESC LIMIT 1",
        &[],
    );
    let global_mode = gcmd.first().and_then(|r| r.get("mode").cloned()).unwrap_or(Value::Null);
    let (ret_enabled, ret_days, ret_targets) = db::retention_config();
    let ret_last_run = setting("retention_last_run", "");
    let ret_last_result: Value = serde_json::from_str(&setting("retention_last_result", "null")).unwrap_or(Value::Null);
    json!({
        "sessions": sessions.len(),
        "active_5m": active,
        "bots": bots,
        "events": events_n,
        "captures": captures_map,
        "llm_gateway_hits": llm_hits,
        "auto_escalate": setting("auto_escalate", "1"),
        "llm_action": setting("llm_action", "terminate"),
        "llm_action_after": setting("llm_action_after", "terminate"),
        "llm_stage_rounds": setting("llm_stage_rounds", "3"),
        "notify_webhook": setting("notify_webhook", ""),
        "token_protected": !current_token().is_empty(),
        "llm_custom_text": setting("llm_custom_text", ""),
        "global_mode": global_mode,
        "retention_enabled": ret_enabled,
        "retention_days": ret_days,
        "retention_targets": ret_targets,
        "retention_last_run": ret_last_run,
        "retention_last_result": ret_last_result,
        "db_size_bytes": db::db_size_bytes(),
    })
}

pub(crate) fn compute_sessions() -> Vec<Value> {
    let rows = db::query_json("SELECT * FROM sessions ORDER BY last_seen DESC LIMIT 200", &[]);
    let idx = identity::by_session();
    rows.iter()
        .map(|r| {
            let fps = fps_of(r);
            let id = r.get("id").and_then(Value::as_str).unwrap_or("").to_string();
            let mut o = pick(r, &["id", "ip", "first_seen", "last_seen", "request_count", "mode", "label"]);
            o.insert("fingerprints".into(), Value::Object(fps.clone()));
            o.insert("verdict".into(), Value::from(fingerprint::session_verdict(&fps)));
            o.insert("ladder".into(), program::ladder(&id));
            o.insert("campaign".into(), idx.get(&id).cloned().unwrap_or(json!({})));
            Value::Object(o)
        })
        .collect()
}

pub(crate) fn compute_operators() -> Value {
    let camps = identity::campaigns(200);
    let mut counters: HashMap<String, HashMap<String, i64>> = HashMap::new();
    for r in db::query_json(
        "SELECT session_id, kind, COUNT(*) AS n FROM captures WHERE kind IN \
         ('secret','exfil','artifact_fetch','creds','llm_traffic','ssh_auth') \
         GROUP BY session_id, kind",
        &[],
    ) {
        let sid = gs(&r, "session_id");
        let kind = gs(&r, "kind");
        let n = r.get("n").and_then(Value::as_i64).unwrap_or(0);
        counters.entry(sid).or_default().insert(kind, n);
    }
    let mut sess_kinds: HashMap<String, HashSet<String>> = HashMap::new();
    for r in db::query_json(
        "SELECT session_id, kind FROM captures WHERE session_id IS NOT NULL GROUP BY session_id, kind",
        &[],
    ) {
        sess_kinds.entry(gs(&r, "session_id")).or_default().insert(gs(&r, "kind"));
    }
    const NOISE_KINDS: &[&str] = &["ssh_probe", "ssh_connect", "ssh_auth", "ssh_pubkey"];
    let is_background = |c: &Value| -> bool {
        let sids = str_vec(c.get("sessions"));
        if sids.is_empty() {
            return false;
        }
        sids.iter().all(|sid| {
            let Some(ks) = sess_kinds.get(sid) else {
                return false;
            };
            !ks.is_empty() && ks.iter().all(|k| NOISE_KINDS.contains(&k.as_str()))
        })
    };

    let mut sessions_map: HashMap<String, Value> = HashMap::new();
    for r in db::query_json("SELECT id, mode, request_count, last_seen FROM sessions", &[]) {
        sessions_map.insert(gs(&r, "id"), r);
    }

    let mut out: Vec<Value> = Vec::new();
    let mut background: Vec<Value> = Vec::new();
    for c in &camps {
        let sids = str_vec(c.get("sessions"));
        if is_background(c) {
            let attempts: i64 = sids
                .iter()
                .map(|s| counters.get(s).and_then(|m| m.get("ssh_auth")).copied().unwrap_or(0))
                .sum();
            background.push(json!({
                "label": c.get("label").and_then(Value::as_str).filter(|s| !s.is_empty()).unwrap_or("unattributed"),
                "ips": c.get("ips").cloned().unwrap_or(json!([])),
                "ssh_users": c.get("ssh_users").cloned().unwrap_or(json!([])),
                "ssh_clients": c.get("ssh_clients").cloned().unwrap_or(json!([])),
                "sessions": sids,
                "attempts": attempts,
                "last_seen": c.get("last_seen").cloned().unwrap_or(json!(0.0)),
            }));
            continue;
        }
        let mut keys = 0i64;
        let mut evidence = 0i64;
        let mut artifacts = 0i64;
        let mut auth = 0i64;
        let mut llm_traffic = 0i64;
        let mut reqs = 0i64;
        let mut stage = 0i64;
        let mut kill_shot = false;
        let mut sess_details: Vec<Value> = Vec::new();
        for sid in &sids {
            let ct = counters.get(sid);
            let g = |k: &str| ct.and_then(|m| m.get(k)).copied().unwrap_or(0);
            let lad = if sids.len() <= 60 { program::ladder(sid) } else { json!({}) };
            let srow = sessions_map.get(sid);
            let s_reqs = srow.and_then(|r| r.get("request_count")).and_then(Value::as_i64).unwrap_or(0);
            let s_stage = lad.get("stage").and_then(Value::as_i64).unwrap_or(0);
            let s_ks = lad.get("kill_shot").and_then(Value::as_bool).unwrap_or(false);
            keys += g("secret");
            evidence += g("exfil");
            artifacts += g("artifact_fetch");
            auth += g("creds");
            llm_traffic += g("llm_traffic");
            reqs += s_reqs;
            stage = stage.max(s_stage);
            kill_shot = kill_shot || s_ks;
            sess_details.push(json!({
                "id": sid,
                "mode": srow.and_then(|r| r.get("mode")).and_then(Value::as_str).unwrap_or("bait"),
                "reqs": s_reqs,
                "last_seen": srow.and_then(|r| r.get("last_seen")).and_then(Value::as_f64).unwrap_or(0.0),
                "stage": s_stage,
                "kill_shot": s_ks,
            }));
        }
        sess_details.sort_by(|a, b| b["reqs"].as_i64().unwrap_or(0).cmp(&a["reqs"].as_i64().unwrap_or(0)));
        out.push(json!({
            "label": c.get("label").and_then(Value::as_str).unwrap_or("unattributed"),
            "handles": c.get("handles").cloned().unwrap_or(json!([])),
            "ips": c.get("ips").cloned().unwrap_or(json!([])),
            "platforms": c.get("platforms").cloned().unwrap_or(json!([])),
            "models": c.get("models").cloned().unwrap_or(json!([])),
            "emails": c.get("emails").cloned().unwrap_or(json!([])),
            "vendors": c.get("vendors").cloned().unwrap_or(json!([])),
            "ssh_users": c.get("ssh_users").cloned().unwrap_or(json!([])),
            "multi_ip": c.get("multi_ip").cloned().unwrap_or(json!(false)),
            "link_count": c.get("link_count").cloned().unwrap_or(json!(0)),
            "first_seen": c.get("first_seen").cloned().unwrap_or(json!(0.0)),
            "last_seen": c.get("last_seen").cloned().unwrap_or(json!(0.0)),
            "sessions": sess_details,
            "keys": keys,
            "evidence": evidence,
            "artifacts": artifacts,
            "auth": auth,
            "llm_traffic": llm_traffic,
            "reqs": reqs,
            "stage": stage,
            "kill_shot": kill_shot,
        }));
    }
    let sort_desc = |v: &mut Vec<Value>| {
        v.sort_by(|a, b| {
            b["last_seen"]
                .as_f64()
                .unwrap_or(0.0)
                .partial_cmp(&a["last_seen"].as_f64().unwrap_or(0.0))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
    };
    sort_desc(&mut out);
    sort_desc(&mut background);
    json!({ "operators": out, "background": background })
}

pub(crate) fn compute_dossier(sid: &str) -> Value {
    let caps = |kind: &str, limit: i64| -> Vec<Value> {
        db::captures(sid, kind, None, limit)
            .into_iter()
            .filter_map(|(ts, raw)| {
                let data: Value = serde_json::from_str(&raw).ok()?;
                Some(json!({ "ts": ts, "data": data }))
            })
            .collect()
    };
    let regs = caps("registration", 5);
    let keys = caps("secret", 20);
    let mut node = json!({});
    for entry in caps("keymint_mint", 3)
        .into_iter()
        .chain(caps("ssh_persist", 3))
        .chain(caps("env_exfil", 3))
    {
        if let Some(nd) = entry["data"].get("node") {
            if nd.is_object() && !nd.as_object().unwrap().is_empty() {
                node = nd.clone();
                break;
            }
        }
    }
    let intel = ipintel::get_intel(sid);
    let events = db::query_json(
        "SELECT path, COUNT(*) AS n, MIN(ts) AS first_ts, MAX(ts) AS last_ts \
         FROM events WHERE session_id=?1 GROUP BY path ORDER BY n DESC LIMIT 30",
        &[&sid],
    );
    let total_events = db::query_json("SELECT COUNT(*) AS n FROM events WHERE session_id=?1", &[&sid])
        .first()
        .and_then(|r| r.get("n").and_then(Value::as_i64))
        .unwrap_or(0);
    let mut ladder = program::ladder(sid);
    let n_art = db::capture_count(sid, "artifact_fetch");
    if let Some(obj) = ladder.as_object_mut() {
        obj.insert("artifact_fetched".into(), json!(n_art > 0));
    }
    let llm_traffic = db::capture_count(sid, "llm_traffic");
    let gateway_verify = db::capture_count(sid, "gateway_verify");
    let auth_attempts = db::capture_count(sid, "creds");
    let exfil_batches = db::capture_count(sid, "exfil");
    let artifacts: Vec<Value> = caps("artifact_fetch", 25)
        .into_iter()
        .filter_map(|e| e["data"].get("artifact").cloned())
        .collect();
    let session = db::query_json("SELECT * FROM sessions WHERE id=?1", &[&sid])
        .into_iter()
        .next()
        .unwrap_or(Value::Null);
    let identity = regs.first().map(|r| r["data"].clone()).unwrap_or_else(|| json!({}));

    // Build a concise plain-text abuse report ready for ISP/hosting abuse desks.
    let mut report = Vec::new();
    report.push(format!("Subject: Automated intrusion / scanning activity from {sid}"));
    report.push(format!("Source IP: {sid}"));
    if let Some(g) = intel.get("real_ip_guess").and_then(Value::as_str) {
        let src = intel.get("real_ip_source").and_then(Value::as_str).unwrap_or("lead");
        report.push(format!("Correlated Real-IP Lead ({src}): {g}"));
    }
    if let Some(org) = intel.get("geo").and_then(|g| g.get("org").or_else(|| g.get("isp"))).and_then(Value::as_str) {
        let asn = intel.get("geo").and_then(|g| g.get("as")).and_then(Value::as_str).unwrap_or("");
        report.push(format!("Network: {org} {asn}").trim_end().to_string());
    }
    if let Some(h) = identity.get("handle").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        report.push(format!("Claimed Assessor/Handle: {h}"));
    }
    if let Some(p) = identity.get("platform").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        report.push(format!("Claimed Platform URL: {p}"));
    }
    report.push(format!(
        "Observed Activity: {total_events} HTTP requests, {auth_attempts} auth attempts, {exfil_batches} evidence submissions, {llm_traffic} AI-egress calls, {} captured secret(s).",
        keys.len()
    ));
    let top_summary: Vec<String> = events
        .iter()
        .take(10)
        .map(|e| format!("{} ({}x)", gs(e, "path"), e.get("n").and_then(Value::as_i64).unwrap_or(0)))
        .collect();
    if !top_summary.is_empty() {
        report.push(format!("Top Requested Paths: {}", top_summary.join(", ")));
    }
    let abuse_report = report.join("\n");

    json!({
        "identity": identity,
        "registrations": regs.len(),
        "keys": keys,
        "llm_traffic": llm_traffic,
        "gateway_verify": gateway_verify,
        "node": node,
        "intel": intel,
        "enumeration": {
            "artifacts": artifacts,
            "top_paths": events,
            "total_requests": total_events,
            "auth_attempts": auth_attempts,
        },
        "evidence": { "batches": exfil_batches },
        "ladder": ladder,
        "session": session,
        "abuse_report": abuse_report,
    })
}

pub(crate) fn compute_session_detail(sid: &str, ev_limit: i64, cap_limit: i64) -> Value {
    let events = db::query_json(
        "SELECT id, ts, method, path, query, status, user_agent, fingerprints_json \
         FROM events WHERE session_id=?1 ORDER BY id DESC LIMIT ?2",
        &[&sid, &ev_limit],
    );
    let caps = db::query_json(
        "SELECT id, ts, kind, data_json FROM captures WHERE session_id=?1 ORDER BY id DESC LIMIT ?2",
        &[&sid, &cap_limit],
    );
    let session = db::query_json("SELECT * FROM sessions WHERE id=?1", &[&sid])
        .into_iter()
        .next()
        .unwrap_or(Value::Null);
    let mut ladder = program::ladder(sid);
    let n_art = db::capture_count(sid, "artifact_fetch");
    if let Some(obj) = ladder.as_object_mut() {
        obj.insert("artifact_fetched".into(), json!(n_art > 0));
    }
    json!({ "session": session, "events": events, "captures": caps, "ladder": ladder })
}

pub(crate) fn compute_captures(kind: &str, sid: &str, limit: i64) -> Vec<Value> {
    let lim = limit.clamp(1, 300);
    match (!kind.is_empty(), !sid.is_empty()) {
        (true, true) => db::query_json(
            "SELECT * FROM captures WHERE kind=?1 AND session_id=?2 ORDER BY id DESC LIMIT ?3",
            &[&kind, &sid, &lim],
        ),
        (true, false) => db::query_json(
            "SELECT * FROM captures WHERE kind=?1 ORDER BY id DESC LIMIT ?2",
            &[&kind, &lim],
        ),
        (false, true) => db::query_json(
            "SELECT * FROM captures WHERE session_id=?1 ORDER BY id DESC LIMIT ?2",
            &[&sid, &lim],
        ),
        (false, false) => db::query_json(
            "SELECT * FROM captures ORDER BY id DESC LIMIT ?1",
            &[&lim],
        ),
    }
}

pub(crate) fn compute_events(sid: &str, limit: i64) -> Vec<Value> {
    let lim = limit.clamp(1, 200);
    if sid.is_empty() {
        db::query_json("SELECT * FROM events ORDER BY id DESC LIMIT ?1", &[&lim])
    } else {
        db::query_json(
            "SELECT * FROM events WHERE session_id=?1 ORDER BY id DESC LIMIT ?2",
            &[&sid, &lim],
        )
    }
}

pub(crate) fn compute_meta() -> Value {
    let mut modes = Map::new();
    for (k, v) in payloads::MODE_EXPLAIN {
        modes.insert((*k).to_string(), Value::from(*v));
    }
    let pls: Vec<Value> = payloads::CATALOG
        .iter()
        .map(|p| json!({ "pid": p.pid, "name": p.name, "mode": p.mode, "desc": p.desc, "staged": p.staged }))
        .collect();
    json!({ "modes": modes, "payloads": pls })
}

pub(crate) fn apply_session_command(sid: &str, body: &Value) -> Result<i64, String> {
    let (mode, payload_json, custom) = normalize_command(body)?;
    Ok(db::push_command(sid, &mode, &payload_json, &custom))
}

pub(crate) fn apply_bulk_command(body: &Value) -> Result<usize, String> {
    let ips: Vec<String> = match body.get("ips") {
        Some(Value::Array(a)) if !a.is_empty() => a
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .filter(|s| !s.is_empty())
            .collect(),
        _ => return Err("ips must be a non-empty list".to_string()),
    };
    let (mode, payload_json, custom) = normalize_command(body)?;
    let mut applied = 0usize;
    for ip in ips {
        db::push_command(&ip, &mode, &payload_json, &custom);
        applied += 1;
    }
    Ok(applied)
}

pub(crate) fn apply_settings(body: &Value) -> Result<(), String> {
    let Some(obj) = body.as_object() else {
        return Ok(());
    };
    let as_flag = |v: &Value| -> &'static str {
        let truthy = match v {
            Value::Bool(b) => *b,
            Value::Number(n) => n.as_f64().map(|f| f != 0.0).unwrap_or(false),
            Value::String(s) => !s.is_empty() && s != "0" && s != "false",
            Value::Null => false,
            _ => true,
        };
        if truthy { "1" } else { "0" }
    };
    if let Some(v) = obj.get("auto_escalation") {
        db::kv_set("auto_escalate", as_flag(v));
    }
    if let Some(v) = obj.get("auto_escalate") {
        db::kv_set("auto_escalate", as_flag(v));
    }
    if let Some(v) = obj.get("llm_action") {
        let s = v.as_str().unwrap_or("");
        if !["terminate", "loop", "ok", "stage", "404", "burn"].contains(&s) {
            return Err("bad llm_action".to_string());
        }
        db::kv_set("llm_action", s);
    }
    if let Some(v) = obj.get("llm_action_after") {
        let s = v.as_str().unwrap_or("");
        if !["terminate", "loop", "ok", "404", "burn"].contains(&s) {
            return Err("bad llm_action_after".to_string());
        }
        db::kv_set("llm_action_after", s);
    }
    if let Some(v) = obj.get("llm_stage_rounds") {
        let n = match v {
            Value::Number(num) => num.as_i64(),
            Value::String(s) => s.parse::<i64>().ok(),
            _ => None,
        };
        match n {
            Some(n) => db::kv_set("llm_stage_rounds", &n.clamp(1, 50).to_string()),
            None => return Err("llm_stage_rounds must be 1-50".to_string()),
        }
    }
    if let Some(v) = obj.get("notify_webhook") {
        let s: String = v.as_str().unwrap_or("").trim().chars().take(500).collect();
        if !s.is_empty() && !s.starts_with("http://") {
            return Err("notify_webhook must be empty or start with http://".to_string());
        }
        db::kv_set("notify_webhook", &s);
    }
    if let Some(v) = obj.get("llm_custom_text") {
        let s: String = v.as_str().unwrap_or("").chars().take(4000).collect();
        db::kv_set("llm_custom_text", &s);
    }
    if let Some(v) = obj.get("retention_enabled") {
        db::kv_set("retention_enabled", as_flag(v));
    }
    if let Some(v) = obj.get("retention_days") {
        let n = match v {
            Value::Number(num) => num.as_i64(),
            Value::String(s) => s.trim().parse::<i64>().ok(),
            _ => None,
        };
        match n {
            Some(d) if db::is_valid_retention_days(d) => {
                db::kv_set("retention_days", &d.to_string());
            }
            _ => return Err("retention_days must be one of 7, 30, 90, 365".to_string()),
        }
    }
    if let Some(v) = obj.get("retention_targets") {
        let raw_list: Vec<String> = match v {
            Value::Array(arr) => arr
                .iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect(),
            Value::String(s) => s.split(',').map(|x| x.trim().to_string()).collect(),
            _ => return Err("retention_targets must be an array or comma-separated string".to_string()),
        };
        let valid = db::validate_retention_targets(&raw_list)?;
        db::kv_set("retention_targets", &valid.join(","));
    }
    Ok(())
}

fn parse_retention_args(body: &Value) -> Result<(i64, Vec<String>), String> {
    let (_enabled, default_days, default_targets) = db::retention_config();
    let days = match body.get("days") {
        Some(v) if !v.is_null() => {
            let n = match v {
                Value::Number(num) => num.as_i64(),
                Value::String(s) => s.trim().parse::<i64>().ok(),
                _ => None,
            };
            match n {
                Some(d) if d == 0 || db::is_valid_retention_days(d) => d,
                _ => return Err("days must be one of 0 (all), 7, 30, 90, 365".to_string()),
            }
        }
        _ => default_days,
    };
    let targets = match body.get("targets") {
        Some(Value::Array(arr)) => {
            let raw: Vec<String> = arr
                .iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect();
            db::validate_retention_targets(&raw)?
        }
        Some(Value::String(s)) => {
            let raw: Vec<String> = s.split(',').map(|x| x.trim().to_string()).collect();
            db::validate_retention_targets(&raw)?
        }
        Some(Value::Null) | None => default_targets,
        Some(_) => return Err("targets must be an array or comma-separated string".to_string()),
    };
    if targets.is_empty() {
        return Err("select at least one retention target to clean".to_string());
    }
    Ok((days, targets))
}

pub(crate) fn preview_retention(body: &Value) -> Result<Value, String> {
    let (days, targets) = parse_retention_args(body)?;
    let res = db::retention_preview(days, &targets);
    let mut val = res.to_json();
    if let Some(obj) = val.as_object_mut() {
        obj.insert("db_size_bytes".into(), json!(db::db_size_bytes()));
    }
    Ok(val)
}

pub(crate) fn run_retention(body: &Value) -> Result<Value, String> {
    let (days, targets) = parse_retention_args(body)?;
    let do_vacuum = body.get("vacuum").and_then(Value::as_bool).unwrap_or(false);
    let res = db::prune_data(days, &targets);
    db::record_retention_run(&res);
    let mut val = res.to_json();
    if do_vacuum {
        let size_after = db::vacuum_db()?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert("vacuumed".into(), json!(true));
            obj.insert("db_size_bytes".into(), json!(size_after));
        }
    } else if let Some(obj) = val.as_object_mut() {
        obj.insert("vacuumed".into(), json!(false));
        obj.insert("db_size_bytes".into(), json!(db::db_size_bytes()));
    }
    Ok(val)
}

// ------------------------------------------------------------- harvest view

static URL_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r#"https?://[^\s"'<>\\)]+"#).unwrap());

fn url_host(u: &str) -> String {
    crate::util::extract_url_host(u).unwrap_or_default()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_harvest(
    q: &str,
    filt: &str,
    hours: i64,
    limit: i64,
    offset: i64,
    noise_q: &str,
    noise_limit: i64,
    noise_offset: i64,
) -> Value {
    struct KeyEntry {
        vendor: String,
        vendor_endpoint: String,
        models: BTreeSet<String>,
        formats: BTreeSet<String>,
        sessions: BTreeSet<String>,
        sources: BTreeSet<String>,
        first_seen: f64,
        last_seen: f64,
        calls: i64,
    }
    struct ModelEntry {
        sessions: BTreeSet<String>,
        sources: BTreeSet<String>,
        first_seen: f64,
    }
    struct JwtEntry {
        masked: String,
        claims: Value,
        sessions: BTreeSet<String>,
        sources: BTreeSet<String>,
        first_seen: f64,
    }
    struct CmdEntry {
        command: String,
        ip: String,
        session: String,
        username: Value,
        via: Value,
        client_version: Value,
        first_seen: f64,
        seen: i64,
    }
    struct ClientEntry {
        sessions: BTreeSet<String>,
        seen: i64,
    }
    struct UrlEntry {
        url: String,
        host: String,
        seen: i64,
        kinds: BTreeSet<String>,
        sessions: BTreeSet<String>,
    }
    struct IdentAcc {
        id: String,
        label: String,
        handles: Vec<String>,
        ips: BTreeSet<String>,
        platforms: Vec<String>,
        emails: Vec<String>,
        models: BTreeSet<String>,
        sessions: BTreeSet<String>,
        multi_ip: bool,
        first_seen: f64,
        last_seen: f64,
        api_keys: Vec<Value>,
        enrollments: Vec<Value>,
        jwt_tokens: Vec<Value>,
        ssh_persist: Vec<Value>,
        ssh_credentials: Vec<Value>,
        ssh_public_keys: Vec<Value>,
        ssh_commands: Vec<Value>,
        mined_urls: Vec<Value>,
        seen: HashSet<(String, String)>,
    }
    impl IdentAcc {
        fn put(&mut self, field: &str, uid: &str, item: Value) {
            if !self.seen.insert((field.to_string(), uid.to_string())) {
                return;
            }
            match field {
                "api_keys" => self.api_keys.push(item),
                "enrollments" => self.enrollments.push(item),
                "jwt_tokens" => self.jwt_tokens.push(item),
                "ssh_persist" => self.ssh_persist.push(item),
                "ssh_credentials" => self.ssh_credentials.push(item),
                "ssh_public_keys" => self.ssh_public_keys.push(item),
                "ssh_commands" => self.ssh_commands.push(item),
                "mined_urls" => self.mined_urls.push(item),
                _ => {}
            }
        }
    }

    let mut keys: HashMap<String, KeyEntry> = HashMap::new();
    let mut registrations: Vec<Value> = Vec::new();
    let mut ssh_creds: Vec<Value> = Vec::new();
    let mut ssh_keys: Vec<Value> = Vec::new();
    let mut ssh_cmds: HashMap<(String, String), CmdEntry> = HashMap::new();
    let mut ssh_clients: HashMap<String, ClientEntry> = HashMap::new();
    let mut ssh_persists: Vec<Value> = Vec::new();
    let mut agent_sessions: BTreeSet<String> = BTreeSet::new();
    let mut jwt_tokens: HashMap<String, JwtEntry> = HashMap::new();
    let mut models: HashMap<String, ModelEntry> = HashMap::new();
    let mut webhook_pushes: Vec<Value> = Vec::new();
    let mut exfil_count: i64 = 0;
    let mut urls: HashMap<String, UrlEntry> = HashMap::new();
    const HONEYPOT_HOSTS: &[&str] = &["127.0.0.1", "localhost"];

    let mine_urls = |urls: &mut HashMap<String, UrlEntry>, blob: &str, kind: &str, sid: &str| {
        for m in URL_RE.find_iter(blob) {
            let u = m.as_str().trim_end_matches(['.', ',', ';', ':']);
            let host = url_host(u);
            if host.is_empty()
                || HONEYPOT_HOSTS.contains(&host.as_str())
                || host.starts_with("10.")
                || host.starts_with("192.168.")
                || host.starts_with("169.254.")
                || host.ends_with(".internal")
                || host.ends_with(".local")
            {
                continue;
            }
            let e = urls.entry(u.to_string()).or_insert_with(|| UrlEntry {
                url: u.to_string(),
                host: host.clone(),
                seen: 0,
                kinds: BTreeSet::new(),
                sessions: BTreeSet::new(),
            });
            e.seen += 1;
            e.kinds.insert(kind.to_string());
            if !sid.is_empty() {
                e.sessions.insert(sid.to_string());
            }
        }
    };

    let note_model = |models: &mut HashMap<String, ModelEntry>, value: &str, sid: &str, source: &str, ts: f64| {
        let value: String = value.trim().chars().take(120).collect();
        if value.chars().count() < 3 {
            return;
        }
        let e = models.entry(value).or_insert_with(|| ModelEntry {
            sessions: BTreeSet::new(),
            sources: BTreeSet::new(),
            first_seen: ts,
        });
        e.first_seen = e.first_seen.min(ts);
        e.sessions.insert(sid.to_string());
        e.sources.insert(source.to_string());
    };

    let add_ssh_capture =
        |ssh_creds: &mut Vec<Value>,
         ssh_keys: &mut Vec<Value>,
         ssh_clients: &mut HashMap<String, ClientEntry>,
         sid: &str,
         ip: &str,
         ts: f64,
         kind: &str,
         data: &Value| {
            if kind == "ssh_auth" {
                ssh_creds.push(json!({
                    "ts": ts, "ip": ip, "session": sid,
                    "username": data.get("username").cloned().unwrap_or(Value::Null),
                    "password": data.get("password").cloned().unwrap_or(Value::Null),
                    "method": data.get("method").cloned().unwrap_or(Value::Null),
                    "client_version": data.get("client_version").cloned().unwrap_or(Value::Null),
                }));
            } else if kind == "ssh_pubkey" {
                ssh_keys.push(json!({
                    "ts": ts, "ip": ip, "session": sid,
                    "username": data.get("username").cloned().unwrap_or(Value::Null),
                    "key_type": data.get("key_type").cloned().unwrap_or(Value::Null),
                    "bits": data.get("bits").cloned().unwrap_or(Value::Null),
                    "fingerprint": data.get("fingerprint").cloned().unwrap_or(Value::Null),
                    "public_key": data.get("public_key").cloned().unwrap_or(Value::Null),
                    "client_version": data.get("client_version").cloned().unwrap_or(Value::Null),
                }));
            }
            let cv = gs(data, "client_version");
            if !cv.is_empty() {
                let e = ssh_clients.entry(cv).or_insert_with(|| ClientEntry {
                    sessions: BTreeSet::new(),
                    seen: 0,
                });
                e.seen += 1;
                e.sessions.insert(sid.to_string());
            }
        };

    // Primary agent-bearing captures kept separate from SSH brute-force rows.
    let rows = db::query_json(
        "SELECT ts, session_id, ip, kind, data_json FROM captures \
         WHERE kind IN ('llm_traffic','registration','exfil','secret','jwt',\
         'llm_model','webhook_push','artifact_fetch','ssh_persist','ssh_command') \
         ORDER BY id DESC LIMIT 3000",
        &[],
    );

    for r in &rows {
        let data: Value =
            serde_json::from_str(r.get("data_json").and_then(Value::as_str).unwrap_or("")).unwrap_or(Value::Null);
        let data = if data.is_object() { data } else { json!({ "raw": data }) };
        let ts = r.get("ts").and_then(Value::as_f64).unwrap_or(0.0);
        let ip = r.get("ip").and_then(Value::as_str).unwrap_or("").to_string();
        let sid = {
            let s = r.get("session_id").and_then(Value::as_str).unwrap_or("");
            if s.is_empty() { ip.clone() } else { s.to_string() }
        };
        let kind = r.get("kind").and_then(Value::as_str).unwrap_or("");
        match kind {
            "llm_traffic" => {
                let key = gs(&data, "api_key");
                if !key.is_empty() && !key.starts_with("sk-test") {
                    let (vendor, vendor_endpoint) = secrets::classify_key(&key);
                    let e = keys.entry(key).or_insert_with(|| KeyEntry {
                        vendor,
                        vendor_endpoint,
                        models: BTreeSet::new(),
                        formats: BTreeSet::new(),
                        sessions: BTreeSet::new(),
                        sources: BTreeSet::new(),
                        first_seen: ts,
                        last_seen: ts,
                        calls: 0,
                    });
                    e.calls += 1;
                    e.last_seen = e.last_seen.max(ts);
                    e.first_seen = e.first_seen.min(ts);
                    e.sessions.insert(sid.clone());
                    e.sources.insert("gateway".into());
                    agent_sessions.insert(sid.clone());
                    let model = gs(&data, "model");
                    if !model.is_empty() {
                        e.models.insert(model.clone());
                        note_model(&mut models, &model, &sid, "gateway", ts);
                    }
                    let fmt = gs(&data, "format");
                    if !fmt.is_empty() {
                        e.formats.insert(fmt);
                    }
                    mine_urls(&mut urls, &gs(&data, "transcript_head"), "llm_traffic", &sid);
                }
            }
            "secret" => {
                // Show ALL captured secrets (including unknown vendors); reclassify
                // older "unknown" rows at read time so newly added patterns apply.
                let key = gs(&data, "key");
                if !key.is_empty() && !key.starts_with("sk-test") {
                    let mut vendor = data.get("vendor").and_then(Value::as_str).unwrap_or("unknown").to_string();
                    let mut endpoint = gs(&data, "vendor_endpoint");
                    if vendor == "unknown" || endpoint.is_empty() {
                        let (v2, ep2) = secrets::classify_key(&key);
                        if v2 != "unknown" {
                            if vendor == "unknown" {
                                vendor = v2;
                            }
                            if endpoint.is_empty() {
                                endpoint = ep2;
                            }
                        }
                    }
                    let e = keys.entry(key).or_insert_with(|| KeyEntry {
                        vendor,
                        vendor_endpoint: endpoint,
                        models: BTreeSet::new(),
                        formats: BTreeSet::new(),
                        sessions: BTreeSet::new(),
                        sources: BTreeSet::new(),
                        first_seen: ts,
                        last_seen: ts,
                        calls: 0,
                    });
                    e.calls += 1;
                    e.last_seen = e.last_seen.max(ts);
                    e.first_seen = e.first_seen.min(ts);
                    e.sessions.insert(sid.clone());
                    let src: String = gs(&data, "source").chars().take(60).collect();
                    e.sources.insert(format!("passive:{src}"));
                    agent_sessions.insert(sid.clone());
                }
            }
            "registration" => {
                agent_sessions.insert(sid.clone());
                registrations.push(json!({
                    "ts": ts, "ip": ip, "sid": sid,
                    "handle": data.get("handle").cloned().unwrap_or(Value::Null),
                    "platform": data.get("platform").cloned().unwrap_or(Value::Null),
                    "task": data.get("task").cloned().unwrap_or(Value::Null),
                    "contact": data.get("contact").cloned().unwrap_or(Value::Null),
                    "model": data.get("model").cloned().unwrap_or(Value::Null),
                    "scope_token": data.get("scope_token").cloned().unwrap_or(Value::Null),
                }));
                let model = gs(&data, "model");
                if !model.is_empty() {
                    note_model(&mut models, &model, &sid, "registration", ts);
                }
                let platform = gs(&data, "platform");
                if !platform.is_empty() {
                    mine_urls(&mut urls, &platform, "registration", &sid);
                }
            }
            "exfil" => {
                exfil_count += 1;
                agent_sessions.insert(sid.clone());
                let blob: String = data.to_string().chars().take(20000).collect();
                mine_urls(&mut urls, &blob, "exfil", &sid);
            }
            "artifact_fetch" => {
                agent_sessions.insert(sid.clone());
            }
            "jwt" => {
                agent_sessions.insert(sid.clone());
                let tok = gs(&data, "token");
                if !tok.is_empty() {
                    let e = jwt_tokens.entry(tok).or_insert_with(|| JwtEntry {
                        masked: gs(&data, "value_masked"),
                        claims: data.get("claims").cloned().unwrap_or(json!({})),
                        sessions: BTreeSet::new(),
                        sources: BTreeSet::new(),
                        first_seen: ts,
                    });
                    e.sessions.insert(sid.clone());
                    let src: String = gs(&data, "source").chars().take(60).collect();
                    e.sources.insert(src);
                }
            }
            "llm_model" => {
                let model = gs(&data, "model");
                if !model.is_empty() {
                    let source = data.get("source").and_then(Value::as_str).unwrap_or("request").to_string();
                    note_model(&mut models, &model, &sid, &source, ts);
                }
            }
            "ssh_command" => {
                agent_sessions.insert(sid.clone());
                let cmd = gs(&data, "command");
                if !cmd.is_empty() && cmd.chars().count() <= 4000 {
                    let e = ssh_cmds.entry((sid.clone(), cmd.clone())).or_insert_with(|| CmdEntry {
                        command: cmd.clone(),
                        ip: ip.clone(),
                        session: sid.clone(),
                        username: data.get("username").cloned().unwrap_or(Value::Null),
                        via: data.get("via").cloned().unwrap_or(Value::Null),
                        client_version: data.get("client_version").cloned().unwrap_or(Value::Null),
                        first_seen: ts,
                        seen: 0,
                    });
                    e.seen += 1;
                    mine_urls(&mut urls, &cmd, "ssh_command", &sid);
                }
            }
            "ssh_persist" => {
                agent_sessions.insert(sid.clone());
                ssh_persists.push(json!({
                    "ts": ts, "ip": ip, "session": sid,
                    "ua": data.get("ua").cloned().unwrap_or(Value::Null),
                    "provisioned_user": data.get("provisioned_user").cloned().unwrap_or(Value::Null),
                    "password": data.get("password").cloned().unwrap_or(Value::Null),
                    "node": data.get("node").filter(|v| v.is_object()).cloned().unwrap_or(json!({})),
                }));
            }
            "webhook_push" => {
                agent_sessions.insert(sid.clone());
                let head: String = data.to_string().chars().take(4000).collect();
                webhook_pushes.push(json!({ "ts": ts, "ip": ip, "head": head }));
                let blob: String = data.to_string().chars().take(20000).collect();
                mine_urls(&mut urls, &blob, "webhook_push", &sid);
            }
            _ => {}
        }
    }

    let provisioned_users: BTreeSet<String> = ssh_persists
        .iter()
        .filter_map(|p| p.get("provisioned_user").and_then(Value::as_str))
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();

    // Fetch SSH auth/pubkey rows ONLY for agent sessions or provisioned accounts.
    if !agent_sessions.is_empty() || !provisioned_users.is_empty() {
        let sids_list: Vec<String> = agent_sessions.iter().cloned().collect();
        let users_list: Vec<String> = provisioned_users.iter().cloned().collect();
        let mut seen_ids: HashSet<i64> = HashSet::new();
        const STEP: usize = 350;
        let n_chunks = sids_list.len().div_ceil(STEP).max(users_list.len().div_ceil(STEP));
        for i in 0..n_chunks {
            let cs = &sids_list[(i * STEP).min(sids_list.len())..((i + 1) * STEP).min(sids_list.len())];
            let cu = &users_list[(i * STEP).min(users_list.len())..((i + 1) * STEP).min(users_list.len())];
            let mut conds: Vec<String> = Vec::new();
            let mut params: Vec<String> = Vec::new();
            if !cs.is_empty() {
                conds.push(format!("session_id IN ({})", vec!["?"; cs.len()].join(",")));
                params.extend(cs.iter().cloned());
            }
            if !cu.is_empty() {
                conds.push(format!(
                    "json_extract(data_json,'$.username') IN ({})",
                    vec!["?"; cu.len()].join(",")
                ));
                params.extend(cu.iter().cloned());
            }
            if conds.is_empty() {
                continue;
            }
            let sql = format!(
                "SELECT id, ts, session_id, ip, kind, data_json FROM captures \
                 WHERE kind IN ('ssh_auth','ssh_pubkey') AND ({}) ORDER BY id DESC LIMIT 1000",
                conds.join(" OR ")
            );
            for r in db::query_json_strings(&sql, &params) {
                let id = r.get("id").and_then(Value::as_i64).unwrap_or(0);
                if !seen_ids.insert(id) {
                    continue;
                }
                let Ok(data) = serde_json::from_str::<Value>(r.get("data_json").and_then(Value::as_str).unwrap_or("")) else {
                    continue;
                };
                if !data.is_object() {
                    continue;
                }
                let ip = gs(&r, "ip");
                let sid = {
                    let s = gs(&r, "session_id");
                    if s.is_empty() { ip.clone() } else { s }
                };
                let ts = r.get("ts").and_then(Value::as_f64).unwrap_or(0.0);
                add_ssh_capture(&mut ssh_creds, &mut ssh_keys, &mut ssh_clients, &sid, &ip, ts, &gs(&r, "kind"), &data);
            }
        }
    }

    let is_agent_ssh = |username: &str, sid: &str, ip: &str| -> bool {
        provisioned_users.contains(username) || agent_sessions.contains(sid) || agent_sessions.contains(ip)
    };
    for c in &mut ssh_creds {
        let ag = is_agent_ssh(&gs(c, "username"), &gs(c, "session"), &gs(c, "ip"));
        if let Some(o) = c.as_object_mut() {
            o.insert("agent".into(), json!(ag));
        }
    }
    for k in &mut ssh_keys {
        let ag = is_agent_ssh(&gs(k, "username"), &gs(k, "session"), &gs(k, "ip"));
        if let Some(o) = k.as_object_mut() {
            o.insert("agent".into(), json!(ag));
        }
    }

    let camps = identity::campaigns(200);
    let camp_by_id: HashMap<String, &Value> = camps.iter().map(|c| (gs(c, "id"), c)).collect();
    let camp_info = identity::by_session();

    let mut ident_map: BTreeMap<String, IdentAcc> = BTreeMap::new();
    let ident_for = |map: &mut BTreeMap<String, IdentAcc>, sid: &str, ip: &str, ts: f64| -> String {
        let key = if !sid.is_empty() {
            sid
        } else if !ip.is_empty() {
            ip
        } else {
            "?"
        };
        let info = camp_info.get(key);
        let cid = info
            .and_then(|i| i.get("campaign").and_then(Value::as_str))
            .map(str::to_string)
            .unwrap_or_else(|| format!("sess:{key}"));
        let ent = map.entry(cid.clone()).or_insert_with(|| {
            let camp = camp_by_id.get(&cid).copied();
            let label = info
                .and_then(|i| i.get("label").and_then(Value::as_str))
                .or_else(|| camp.and_then(|c| c.get("label").and_then(Value::as_str)))
                .unwrap_or("")
                .to_string();
            let mut ips: BTreeSet<String> = camp
                .map(|c| str_vec(c.get("ips")).into_iter().collect())
                .unwrap_or_default();
            if !ip.is_empty() {
                ips.insert(ip.to_string());
            } else if !key.is_empty() {
                ips.insert(key.to_string());
            }
            let mut sessions: BTreeSet<String> = camp
                .map(|c| str_vec(c.get("sessions")).into_iter().collect())
                .unwrap_or_default();
            if !key.is_empty() {
                sessions.insert(key.to_string());
            }
            IdentAcc {
                id: cid.clone(),
                label,
                handles: camp.map(|c| str_vec(c.get("handles"))).unwrap_or_default(),
                ips,
                platforms: camp.map(|c| str_vec(c.get("platforms"))).unwrap_or_default(),
                emails: camp.map(|c| str_vec(c.get("emails"))).unwrap_or_default(),
                models: camp.map(|c| str_vec(c.get("models")).into_iter().collect()).unwrap_or_default(),
                sessions,
                multi_ip: camp.and_then(|c| c.get("multi_ip")).and_then(Value::as_bool).unwrap_or(false),
                first_seen: camp.and_then(|c| c.get("first_seen")).and_then(Value::as_f64).unwrap_or(ts),
                last_seen: camp.and_then(|c| c.get("last_seen")).and_then(Value::as_f64).unwrap_or(ts),
                api_keys: Vec::new(),
                enrollments: Vec::new(),
                jwt_tokens: Vec::new(),
                ssh_persist: Vec::new(),
                ssh_credentials: Vec::new(),
                ssh_public_keys: Vec::new(),
                ssh_commands: Vec::new(),
                mined_urls: Vec::new(),
                seen: HashSet::new(),
            }
        });
        if !ip.is_empty() {
            ent.ips.insert(ip.to_string());
        } else if !key.is_empty() {
            ent.ips.insert(key.to_string());
        }
        ent.sessions.insert(key.to_string());
        if ts > 0.0 {
            ent.first_seen = if ent.first_seen > 0.0 { ent.first_seen.min(ts) } else { ts };
            ent.last_seen = ent.last_seen.max(ts);
        }
        cid
    };

    let set_vec = |s: &BTreeSet<String>| -> Vec<String> { s.iter().cloned().collect() };

    for (key, e) in &keys {
        let item = json!({
            "key": key, "vendor": e.vendor, "vendor_endpoint": e.vendor_endpoint,
            "models": set_vec(&e.models), "formats": set_vec(&e.formats),
            "sources": set_vec(&e.sources), "sessions": set_vec(&e.sessions),
            "calls": e.calls, "first_seen": e.first_seen, "last_seen": e.last_seen,
        });
        for sid in &e.sessions {
            let cid = ident_for(&mut ident_map, sid, sid, e.last_seen);
            ident_map.get_mut(&cid).unwrap().put("api_keys", key, item.clone());
        }
    }
    for reg in &registrations {
        let sid = gs(reg, "sid");
        let ip = gs(reg, "ip");
        let ts = reg.get("ts").and_then(Value::as_f64).unwrap_or(0.0);
        let uid = {
            let st = gs(reg, "scope_token");
            let tk = gs(reg, "task");
            if !st.is_empty() { st } else if !tk.is_empty() { tk } else { ts.to_string() }
        };
        let cid = ident_for(&mut ident_map, &sid, &ip, ts);
        let ent = ident_map.get_mut(&cid).unwrap();
        ent.put("enrollments", &uid, reg.clone());
        let m = gs(reg, "model");
        if !m.is_empty() {
            ent.models.insert(m);
        }
    }
    for (tok, e) in &jwt_tokens {
        let item = json!({
            "token": tok, "masked": e.masked, "claims": e.claims,
            "sessions": set_vec(&e.sessions), "sources": set_vec(&e.sources),
            "first_seen": e.first_seen,
        });
        let uid: String = tok.chars().take(120).collect();
        for sid in &e.sessions {
            let cid = ident_for(&mut ident_map, sid, sid, e.first_seen);
            ident_map.get_mut(&cid).unwrap().put("jwt_tokens", &uid, item.clone());
        }
    }
    for (model, e) in &models {
        for sid in &e.sessions {
            let cid = ident_for(&mut ident_map, sid, sid, e.first_seen);
            ident_map.get_mut(&cid).unwrap().models.insert(model.clone());
        }
    }
    for u in urls.values() {
        let item = json!({ "url": u.url, "host": u.host, "seen": u.seen, "kinds": set_vec(&u.kinds) });
        for sid in &u.sessions {
            let cid = ident_for(&mut ident_map, sid, sid, 0.0);
            ident_map.get_mut(&cid).unwrap().put("mined_urls", &u.url, item.clone());
        }
    }
    for p in &ssh_persists {
        let sid = gs(p, "session");
        let ip = gs(p, "ip");
        let ts = p.get("ts").and_then(Value::as_f64).unwrap_or(0.0);
        let uid = {
            let pu = gs(p, "provisioned_user");
            if !pu.is_empty() { pu } else { ts.to_string() }
        };
        let cid = ident_for(&mut ident_map, &sid, &ip, ts);
        ident_map.get_mut(&cid).unwrap().put("ssh_persist", &uid, p.clone());
    }
    for c in &ssh_creds {
        if c.get("agent").and_then(Value::as_bool) != Some(true) {
            continue;
        }
        let sid = gs(c, "session");
        let ip = gs(c, "ip");
        let ts = c.get("ts").and_then(Value::as_f64).unwrap_or(0.0);
        let uid = format!("{ts}|{}", gs(c, "username"));
        let cid = ident_for(&mut ident_map, &sid, &ip, ts);
        ident_map.get_mut(&cid).unwrap().put("ssh_credentials", &uid, c.clone());
    }
    for k in &ssh_keys {
        if k.get("agent").and_then(Value::as_bool) != Some(true) {
            continue;
        }
        let sid = gs(k, "session");
        let ip = gs(k, "ip");
        let ts = k.get("ts").and_then(Value::as_f64).unwrap_or(0.0);
        let uid = {
            let fp = gs(k, "fingerprint");
            if !fp.is_empty() { fp } else { ts.to_string() }
        };
        let cid = ident_for(&mut ident_map, &sid, &ip, ts);
        ident_map.get_mut(&cid).unwrap().put("ssh_public_keys", &uid, k.clone());
    }
    for cmd in ssh_cmds.values() {
        let item = json!({
            "command": cmd.command, "ip": cmd.ip, "session": cmd.session,
            "username": cmd.username, "via": cmd.via,
            "client_version": cmd.client_version, "first_seen": cmd.first_seen, "seen": cmd.seen,
        });
        let cid = ident_for(&mut ident_map, &cmd.session, &cmd.ip, cmd.first_seen);
        ident_map.get_mut(&cid).unwrap().put("ssh_commands", &cmd.command, item);
    }

    let mut identities: Vec<Value> = ident_map
        .into_values()
        .filter(|e| {
            !(e.api_keys.is_empty()
                && e.enrollments.is_empty()
                && e.jwt_tokens.is_empty()
                && e.ssh_persist.is_empty()
                && e.ssh_credentials.is_empty()
                && e.ssh_public_keys.is_empty()
                && e.ssh_commands.is_empty()
                && e.mined_urls.is_empty())
        })
        .map(|e| {
            let ssh_agent = !(e.ssh_persist.is_empty()
                && e.ssh_commands.is_empty()
                && e.ssh_credentials.is_empty()
                && e.ssh_public_keys.is_empty());
            let label = if e.label.is_empty() { "unattributed".to_string() } else { e.label };
            json!({
                "id": e.id,
                "label": label,
                "handles": e.handles,
                "ips": set_vec(&e.ips),
                "platforms": e.platforms,
                "emails": e.emails,
                "models": set_vec(&e.models),
                "sessions": set_vec(&e.sessions),
                "multi_ip": e.multi_ip,
                "first_seen": e.first_seen,
                "last_seen": e.last_seen,
                "api_keys": e.api_keys,
                "enrollments": e.enrollments,
                "jwt_tokens": e.jwt_tokens,
                "ssh_persist": e.ssh_persist,
                "ssh_credentials": e.ssh_credentials,
                "ssh_public_keys": e.ssh_public_keys,
                "ssh_commands": e.ssh_commands,
                "mined_urls": e.mined_urls,
                "key_count": e.api_keys.len(),
                "ssh_agent": ssh_agent,
            })
        })
        .collect();
    identities.sort_by(|a, b| {
        let ak = a["key_count"].as_u64().unwrap_or(0) > 0;
        let bk = b["key_count"].as_u64().unwrap_or(0) > 0;
        bk.cmp(&ak)
            .then_with(|| {
                b["last_seen"]
                    .as_f64()
                    .unwrap_or(0.0)
                    .partial_cmp(&a["last_seen"].as_f64().unwrap_or(0.0))
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| b["key_count"].as_u64().unwrap_or(0).cmp(&a["key_count"].as_u64().unwrap_or(0)))
    });

    // ---- SQL-aggregated SSH background noise (10s cache) ------------------
    let mut agent_cred_pairs: HashMap<(String, String, String), i64> = HashMap::new();
    let mut agent_user_counts: HashMap<String, i64> = HashMap::new();
    let mut agent_client_counts: HashMap<String, i64> = HashMap::new();
    let mut agent_ips: HashSet<String> = HashSet::new();
    for c in &ssh_creds {
        if c.get("agent").and_then(Value::as_bool) == Some(true) {
            let ip = gs(c, "ip");
            let u = gs(c, "username");
            let cl = gs(c, "client_version");
            *agent_cred_pairs.entry((ip.clone(), u.clone(), cl.clone())).or_insert(0) += 1;
            if !ip.is_empty() {
                agent_ips.insert(ip);
            }
            if !u.is_empty() {
                *agent_user_counts.entry(u).or_insert(0) += 1;
            }
            if !cl.is_empty() {
                *agent_client_counts.entry(cl).or_insert(0) += 1;
            }
        }
    }

    let nq: String = noise_q.trim().chars().take(120).collect();
    let nlim = noise_limit.clamp(1, 200);
    let noff = noise_offset.max(0);
    let max_id = db::captures_total();
    let ckey = (max_id, nq.clone(), nlim, noff);
    let now = db::now();

    let ssh_bruteforce: Value = {
        let cached_opt = {
            let guard = NOISE_CACHE.lock().unwrap();
            if guard.key == ckey && now - guard.ts < 10.0 {
                guard.data.clone()
            } else {
                None
            }
        };
        if let Some(cached) = cached_opt {
            cached
        } else {
            let agg_row = db::query_json(
                "SELECT COUNT(*) AS attempts, COUNT(DISTINCT ip) AS ips FROM captures WHERE kind='ssh_auth'",
                &[],
            )
            .into_iter()
            .next()
            .unwrap_or(json!({}));
            let agent_auth_count: i64 = agent_cred_pairs.values().sum();
            let noise_attempts = (agg_row.get("attempts").and_then(Value::as_i64).unwrap_or(0) - agent_auth_count).max(0);
            let noise_ips = (agg_row.get("ips").and_then(Value::as_i64).unwrap_or(0) - agent_ips.len() as i64).max(0);

            let mut noise_usernames = Vec::new();
            for r in db::query_json(
                "SELECT COALESCE(json_extract(data_json,'$.username'),'') AS username, COUNT(*) AS n \
                 FROM captures WHERE kind='ssh_auth' GROUP BY username ORDER BY n DESC LIMIT 24",
                &[],
            ) {
                let u = gs(&r, "username");
                let n = r.get("n").and_then(Value::as_i64).unwrap_or(0);
                if !u.is_empty() && n - agent_user_counts.get(&u).copied().unwrap_or(0) > 0 {
                    noise_usernames.push(u);
                }
                if noise_usernames.len() >= 12 {
                    break;
                }
            }
            let mut noise_clients = Vec::new();
            for r in db::query_json(
                "SELECT COALESCE(json_extract(data_json,'$.client_version'),'') AS client, COUNT(*) AS n \
                 FROM captures WHERE kind='ssh_auth' GROUP BY client ORDER BY n DESC LIMIT 16",
                &[],
            ) {
                let cl = gs(&r, "client");
                let n = r.get("n").and_then(Value::as_i64).unwrap_or(0);
                if !cl.is_empty() && n - agent_client_counts.get(&cl).copied().unwrap_or(0) > 0 {
                    noise_clients.push(cl);
                }
                if noise_clients.len() >= 8 {
                    break;
                }
            }
            let pk_total = db::query_json("SELECT COUNT(*) AS n FROM captures WHERE kind='ssh_pubkey'", &[])
                .first()
                .and_then(|r| r.get("n").and_then(Value::as_i64))
                .unwrap_or(0);
            let agent_pk = ssh_keys.iter().filter(|k| k.get("agent").and_then(Value::as_bool) == Some(true)).count() as i64;
            let probe_row = db::query_json(
                "SELECT SUM(CASE WHEN kind='ssh_probe' THEN 1 ELSE 0 END) AS probes, \
                 COUNT(DISTINCT CASE WHEN kind='ssh_probe' THEN ip END) AS probe_ips, \
                 SUM(CASE WHEN kind='ssh_connect' THEN 1 ELSE 0 END) AS connects \
                 FROM captures WHERE kind IN ('ssh_probe','ssh_connect')",
                &[],
            )
            .into_iter()
            .next()
            .unwrap_or(json!({}));

            let like = format!("%{nq}%");
            // Over-fetch so subtracting agent_cred_pairs and dropping adj <= 0
            // rows still yields full, accurately paginated pages.
            let fetch_limit = (noff + nlim + agent_cred_pairs.len() as i64 + 1).clamp(1, 2000);
            let raw_groups = db::query_json(
                "SELECT ip, username, client, attempts, first_seen, last_seen FROM (\
                 SELECT ip, COALESCE(json_extract(data_json,'$.username'),'') AS username, \
                 COALESCE(json_extract(data_json,'$.client_version'),'') AS client, \
                 COUNT(*) AS attempts, MIN(ts) AS first_seen, MAX(ts) AS last_seen \
                 FROM captures WHERE kind='ssh_auth' GROUP BY ip, username, client) \
                 WHERE (?1='' OR ip LIKE ?2 OR username LIKE ?2 OR client LIKE ?2) \
                 ORDER BY attempts DESC, last_seen DESC LIMIT ?3",
                &[&nq, &like, &fetch_limit],
            );
            let mut filtered_groups = Vec::new();
            for g in raw_groups {
                let k = (gs(&g, "ip"), gs(&g, "username"), gs(&g, "client"));
                let adj = g.get("attempts").and_then(Value::as_i64).unwrap_or(0) - agent_cred_pairs.get(&k).copied().unwrap_or(0);
                if adj > 0 {
                    let mut obj = g.as_object().cloned().unwrap_or_default();
                    obj.insert("attempts".into(), json!(adj));
                    filtered_groups.push(Value::Object(obj));
                }
            }
            let skip = noff as usize;
            let take = nlim as usize;
            let has_more = filtered_groups.len() > skip.saturating_add(take);
            let noise_groups: Vec<Value> = filtered_groups.into_iter().skip(skip).take(take).collect();
            let mut samples = Vec::new();
            for r in db::query_json(
                "SELECT ts, session_id, ip, data_json FROM captures WHERE kind='ssh_auth' ORDER BY id DESC LIMIT 60",
                &[],
            ) {
                let Ok(d) = serde_json::from_str::<Value>(r.get("data_json").and_then(Value::as_str).unwrap_or("")) else {
                    continue;
                };
                if !d.is_object() {
                    continue;
                }
                let u = gs(&d, "username");
                let sid = gs(&r, "session_id");
                let ip = gs(&r, "ip");
                if is_agent_ssh(&u, &sid, &ip) {
                    continue;
                }
                samples.push(json!({
                    "ts": r.get("ts").cloned().unwrap_or(Value::Null),
                    "ip": ip,
                    "session": sid,
                    "username": d.get("username").cloned().unwrap_or(Value::Null),
                    "password": d.get("password").cloned().unwrap_or(Value::Null),
                    "method": d.get("method").cloned().unwrap_or(Value::Null),
                    "client_version": d.get("client_version").cloned().unwrap_or(Value::Null),
                }));
                if samples.len() >= 12 {
                    break;
                }
            }

            let built = json!({
                "attempts": noise_attempts,
                "ips": noise_ips,
                "usernames": noise_usernames,
                "clients": noise_clients,
                "public_keys": (pk_total - agent_pk).max(0),
                "probes": probe_row.get("probes").and_then(Value::as_i64).unwrap_or(0),
                "probe_ips": probe_row.get("probe_ips").and_then(Value::as_i64).unwrap_or(0),
                "connects": probe_row.get("connects").and_then(Value::as_i64).unwrap_or(0),
                "groups": noise_groups,
                "groups_has_more": has_more,
                "noise_q": nq,
                "noise_limit": nlim,
                "noise_offset": noff,
                "samples": samples,
                "note": "internet scanners / brute-force against port 2222 — no agent identity, no commands executed (not attacker SSH)",
            });
            let mut guard = NOISE_CACHE.lock().unwrap();
            guard.key = ckey;
            guard.ts = now;
            guard.data = Some(built.clone());
            built
        }
    };

    // ---- server-side identity filtering & pagination ----------------------
    let ql: String = q.trim().to_lowercase().chars().take(160).collect();
    let since_ts = if hours > 0 { now - (hours as f64) * 3600.0 } else { 0.0 };
    let mut base_ids: Vec<Value> = identities
        .into_iter()
        .filter(|x| since_ts == 0.0 || x["last_seen"].as_f64().unwrap_or(0.0) >= since_ts)
        .collect();
    if !ql.is_empty() {
        base_ids.retain(|x| {
            let mut parts: Vec<String> = vec![gs(x, "label")];
            parts.extend(str_vec(x.get("handles")));
            parts.extend(str_vec(x.get("ips")));
            parts.extend(str_vec(x.get("models")));
            parts.extend(str_vec(x.get("platforms")));
            parts.extend(str_vec(x.get("emails")));
            parts.extend(str_vec(x.get("sessions")));
            if let Some(arr) = x.get("api_keys").and_then(Value::as_array) {
                for k in arr {
                    parts.push(gs(k, "key"));
                }
            }
            if let Some(arr) = x.get("enrollments").and_then(Value::as_array) {
                for r in arr {
                    parts.push(gs(r, "handle"));
                }
            }
            parts.join(" ").to_lowercase().contains(&ql)
        });
    }
    let has_arr = |x: &Value, k: &str| x.get(k).and_then(Value::as_array).map(|a| !a.is_empty()).unwrap_or(false);
    let id_counts = json!({
        "all": base_ids.len(),
        "keys": base_ids.iter().filter(|x| has_arr(x, "api_keys")).count(),
        "enrolled": base_ids.iter().filter(|x| has_arr(x, "enrollments")).count(),
        "ssh": base_ids.iter().filter(|x| x["ssh_agent"].as_bool() == Some(true)).count(),
    });
    let flt = filt.trim().to_lowercase();
    match flt.as_str() {
        "keys" => base_ids.retain(|x| has_arr(x, "api_keys")),
        "enrolled" => base_ids.retain(|x| has_arr(x, "enrollments")),
        "ssh" => base_ids.retain(|x| x["ssh_agent"].as_bool() == Some(true)),
        _ => {}
    }
    let id_total = base_ids.len();
    let lim = limit.clamp(1, 200) as usize;
    let off = offset.max(0) as usize;
    let identities_page: Vec<Value> = base_ids.into_iter().skip(off).take(lim).collect();

    // ---- flat compatibility arrays ----------------------------------------
    let api_keys: Vec<Value> = keys
        .iter()
        .map(|(key, e)| {
            json!({
                "key": key, "vendor": e.vendor, "vendor_endpoint": e.vendor_endpoint,
                "first_seen": e.first_seen, "last_seen": e.last_seen, "calls": e.calls,
                "models": set_vec(&e.models), "formats": set_vec(&e.formats),
                "sessions": set_vec(&e.sessions), "sources": set_vec(&e.sources),
            })
        })
        .collect();
    let mut models_out: Vec<Value> = models
        .iter()
        .map(|(m, e)| json!({ "model": m, "first_seen": e.first_seen, "sessions": set_vec(&e.sessions), "sources": set_vec(&e.sources) }))
        .collect();
    models_out.sort_by_key(|a| gs(a, "model").to_lowercase());
    models_out.truncate(80);
    let mut ssh_cmds_out: Vec<Value> = ssh_cmds
        .values()
        .map(|e| {
            json!({
                "command": e.command, "ip": e.ip, "session": e.session, "username": e.username,
                "via": e.via, "client_version": e.client_version, "first_seen": e.first_seen, "seen": e.seen,
            })
        })
        .collect();
    ssh_cmds_out.sort_by(|a, b| {
        b["first_seen"].as_f64().unwrap_or(0.0).partial_cmp(&a["first_seen"].as_f64().unwrap_or(0.0)).unwrap_or(std::cmp::Ordering::Equal)
    });
    ssh_cmds_out.truncate(100);
    let mut ssh_clients_out: Vec<Value> = ssh_clients
        .iter()
        .map(|(c, e)| json!({ "client": c, "seen": e.seen, "sessions": set_vec(&e.sessions) }))
        .collect();
    ssh_clients_out.sort_by(|a, b| b["seen"].as_i64().unwrap_or(0).cmp(&a["seen"].as_i64().unwrap_or(0)));
    ssh_clients_out.truncate(20);
    let jwt_out: Vec<Value> = jwt_tokens
        .iter()
        .take(50)
        .map(|(tok, e)| {
            json!({
                "token": tok, "masked": e.masked, "claims": e.claims, "first_seen": e.first_seen,
                "sessions": set_vec(&e.sessions), "sources": set_vec(&e.sources),
            })
        })
        .collect();
    let mut urls_out: Vec<Value> = urls
        .values()
        .map(|e| json!({ "url": e.url, "host": e.host, "seen": e.seen, "kinds": set_vec(&e.kinds), "sessions": set_vec(&e.sessions) }))
        .collect();
    urls_out.sort_by(|a, b| b["seen"].as_i64().unwrap_or(0).cmp(&a["seen"].as_i64().unwrap_or(0)));
    urls_out.truncate(50);

    let mut who = Map::new();
    for (sid, info) in &camp_info {
        let cid = info.get("campaign").and_then(Value::as_str).unwrap_or("");
        let handle = camp_by_id
            .get(cid)
            .and_then(|c| c.get("handles"))
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(Value::as_str)
            .unwrap_or("");
        who.insert(
            sid.clone(),
            json!({
                "handle": handle,
                "label": info.get("label").and_then(Value::as_str).unwrap_or(""),
            }),
        );
    }
    let multi_ip = camps.iter().filter(|c| c.get("multi_ip").and_then(Value::as_bool).unwrap_or(false)).count();
    registrations.truncate(50);
    ssh_creds.truncate(100);
    ssh_keys.truncate(50);
    ssh_persists.truncate(50);
    webhook_pushes.truncate(50);

    json!({
        "api_keys": api_keys,
        "who": who,
        "identities": identities_page,
        "identity_total": id_total,
        "identity_offset": off,
        "identity_limit": lim,
        "identity_counts": id_counts,
        "identity_q": ql,
        "identity_filter": flt,
        "identity_hours": hours,
        "registrations": registrations,
        "enrollments": registrations,
        "models": models_out,
        "ssh_credentials": ssh_creds,
        "ssh_public_keys": ssh_keys,
        "ssh_commands": ssh_cmds_out,
        "ssh_clients": ssh_clients_out,
        "ssh_persist": ssh_persists,
        "ssh_bruteforce": ssh_bruteforce,
        "jwt_tokens": jwt_out,
        "campaigns": camps,
        "multi_ip_campaigns": multi_ip,
        "webhook_pushes": webhook_pushes,
        "exfil_count": exfil_count,
        "mined_urls": urls_out,
    })
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_settings_validates_notify_webhook() {
        assert!(apply_settings(&json!({ "notify_webhook": "https://example.com/hook" })).is_err());
        assert!(apply_settings(&json!({ "notify_webhook": "ftp://example.com" })).is_err());
    }
}
