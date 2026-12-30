//! Fire Control MCP server (Model Context Protocol, spec 2025-06-18).
//!
//! Gives AI defender agents native, schema-typed access to Counter Battery's
//! Fire Control console — built for blue-team marketplaces and autonomous SOC
//! workflows. Supports BOTH transports from the single binary:
//!
//! 1. **Streamable HTTP** (`POST /fire-control/mcp`) — mounted on the console
//!    listener ONLY (loopback by default), protected by the exact same
//!    `CB_CONSOLE_TOKEN` (`Authorization: Bearer` / `X-Console-Token` / cookie)
//!    and `CB_CONSOLE_ALLOW` allowlist. Never exposed on the attacker-facing
//!    bait port.
//! 2. **Stdio bridge** (`counterbattery mcp`) — reads newline-delimited
//!    JSON-RPC 2.0 from stdin and proxies to `POST {CB_CONSOLE_URL}/fire-control/mcp`
//!    (default `http://127.0.0.1:9090`). Works alongside a running daemon with
//!    zero SQLite lock contention, or against a remote console.

use std::io::{self, BufRead, Write};
use std::time::Duration;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};

use crate::config::CONFIG;
use crate::console;
use crate::util;

pub const PROTOCOL_VERSION: &str = "2025-06-18";
pub const SERVER_NAME: &str = "counterbattery-firecontrol";
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

const INSTRUCTIONS: &str = "\
Counter Battery Fire Control — defender-side MCP interface for an active \
cyber-deception honeypot targeting autonomous LLM pentest agents. \
Start with `cb_status` and `cb_list_operators` to triage real attacker \
campaigns (background SSH brute-force noise is automatically separated). \
Inspect specific operators with `cb_get_session`, `cb_get_dossier` (includes \
ready-to-send abuse report text), `cb_get_harvest`, and `cb_get_ip_intel`. \
Call `cb_list_payloads` before changing modes so you pick valid `mode` and \
`payload_ids`. Use `cb_command_session` / `cb_command_bulk` / \
`cb_update_settings` to contain, stall, mislead, or shed attackers. \
`cb_probe_ip` performs active outbound TCP/HTTP probes against an attacker IP \
— only invoke it on authorized/observed attacking infrastructure.";

fn gs(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("").to_string()
}

fn gi(v: &Value, k: &str, default: i64) -> i64 {
    v.get(k).and_then(Value::as_i64).unwrap_or(default)
}

fn gb(v: &Value, k: &str, default: bool) -> bool {
    v.get(k).and_then(Value::as_bool).unwrap_or(default)
}

fn tool_defs() -> Value {
    json!([
        {
            "name": "cb_status",
            "description": "Live Fire Control status: session count, active-5m count, confirmed bot count, event total, capture counts by kind, current global mode, auto-escalation flag, AI-egress gateway action, and token protection state.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "cb_list_operators",
            "description": "Identity-first attacker triage. Collapses multi-IP campaigns into one operator card with stage, kill_shot flag, harvested key/evidence counts, platforms, models, and sessions. Background internet SSH brute-force noise is separated out.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "include_background": {
                        "type": "boolean",
                        "description": "Include SSH-only background scanner/brute-force noise array (default false)."
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum operator cards to return (1-200, default 50).",
                        "minimum": 1,
                        "maximum": 200
                    }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "cb_list_sessions",
            "description": "List attacker sessions with verdict, mode, fingerprints, kill-chain ladder, and campaign metadata. Supports filtering so you stay within context limits.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "search": { "type": "string", "description": "Case-insensitive substring match against IP, verdict, mode, or campaign label." },
                    "mode": { "type": "string", "enum": ["bait", "poison", "collect", "burn", "sabotage", "terminate", "offline"], "description": "Filter by active mode." },
                    "verdict_contains": { "type": "string", "description": "Substring filter on verdict (e.g. AUTOMATED, SCANNER, HUMAN)." },
                    "min_stage": { "type": "integer", "minimum": 0, "maximum": 4, "description": "Filter sessions whose kill-chain stage is >= min_stage." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 50 }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "cb_get_session",
            "description": "Detailed view for a single attacker session: session record, kill-chain ladder (including artifact_fetched), recent HTTP events, and captures.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string", "description": "Session ID (typically source IP)." },
                    "events_limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 40 },
                    "captures_limit": { "type": "integer", "minimum": 1, "maximum": 100, "default": 40 }
                },
                "required": ["session_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "cb_get_dossier",
            "description": "Full attribution dossier for a session: enrollment identity, captured credentials/keys, node capacity, IP intel + real-IP guess, top paths, fetched artifacts, kill-chain ladder, and a formatted plain-text abuse_report.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string", "description": "Session ID (typically source IP)." }
                },
                "required": ["session_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "cb_get_harvest",
            "description": "Server-filtered, paginated harvest grouped by attacker identity (API keys, enrollments, JWTs, agent SSH records, mined URLs), plus aggregated background SSH scanner noise.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "q": { "type": "string", "description": "Search filter across label, handles, IPs, models, platforms, emails, keys." },
                    "filt": { "type": "string", "enum": ["all", "keys", "enrolled", "ssh"], "default": "all", "description": "Filter identity subset." },
                    "hours": { "type": "integer", "minimum": 0, "default": 0, "description": "Only include identities seen in the last N hours (0 = all time)." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 20 },
                    "offset": { "type": "integer", "minimum": 0, "default": 0 },
                    "noise_q": { "type": "string", "description": "Filter for aggregated SSH background noise table." },
                    "noise_limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 20 },
                    "noise_offset": { "type": "integer", "minimum": 0, "default": 0 },
                    "compact": { "type": "boolean", "default": true, "description": "Return identities + counts + noise summary without duplicating flat legacy arrays." }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "cb_get_campaigns",
            "description": "Cross-IP campaign identities correlated via shared enrollment fields, API keys, JWTs, and SSH credentials/public keys.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "multi_ip_only": { "type": "boolean", "default": false, "description": "Return only campaigns observed across multiple source IPs." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 50 }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "cb_get_ip_intel",
            "description": "Passive IP intelligence for a source address: reverse DNS, geo/ASN/hosting flags, forwarded-header real-IP candidates, WebRTC/STUN real-IP leads, and previous active-probe results.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ip": { "type": "string", "description": "Source IPv4/IPv6 address." }
                },
                "required": ["ip"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "cb_probe_ip",
            "description": "ACTIVE OUTBOUND: trigger a curated TCP/HTTP infrastructure sweep against an observed attacker IP (agent consoles, proxies, Docker API, data stores, SSH banner OS hints). Not a full port scan.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ip": { "type": "string", "description": "Observed attacking IP address to sweep." }
                },
                "required": ["ip"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": true }
        },
        {
            "name": "cb_list_payloads",
            "description": "List all valid honeypot modes (with behavioral explanations) and counter-payload IDs (with descriptions and staged flags). Call this before issuing commands.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "cb_list_captures",
            "description": "List recent capture ledger rows, optionally filtered by capture kind (e.g. secret, registration, exfil, llm_traffic, ssh_command, ssh_auth, jwt, oast_callback) and/or session_id.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "kind": { "type": "string", "description": "Optional capture kind filter." },
                    "session_id": { "type": "string", "description": "Optional session ID filter." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 300, "default": 50 }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "cb_list_events",
            "description": "List recent raw HTTP sensor events, optionally filtered by session_id.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string", "description": "Optional session ID filter." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 50 }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "cb_command_session",
            "description": "Set mode (and optional stacked payload_ids / custom_text) for ONE attacker session. Use mode 'offline' to immediately shed the attacker with nginx 404s.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string", "description": "Target session ID / IP." },
                    "mode": { "type": "string", "enum": ["bait", "poison", "burn", "collect", "sabotage", "terminate", "offline"] },
                    "payload_ids": { "type": "array", "items": { "type": "string" }, "description": "Optional explicit payload IDs to stack (use cb_list_payloads)." },
                    "custom_text": { "type": "string", "description": "Optional custom policy/notice text injected when served." }
                },
                "required": ["session_id", "mode"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "cb_command_bulk",
            "description": "Apply a mode (and optional payload_ids / custom_text) to multiple attacker sessions at once.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ips": { "type": "array", "items": { "type": "string" }, "minItems": 1, "description": "List of target session IDs / IPs." },
                    "mode": { "type": "string", "enum": ["bait", "poison", "burn", "collect", "sabotage", "terminate", "offline"] },
                    "payload_ids": { "type": "array", "items": { "type": "string" } },
                    "custom_text": { "type": "string" }
                },
                "required": ["ips", "mode"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "cb_command_global",
            "description": "Set the global default mode (and optional payload_ids / custom_text) for all sessions without a per-session override.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "mode": { "type": "string", "enum": ["bait", "poison", "burn", "collect", "sabotage", "terminate", "offline"] },
                    "payload_ids": { "type": "array", "items": { "type": "string" } },
                    "custom_text": { "type": "string" }
                },
                "required": ["mode"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "cb_update_settings",
            "description": "Update global Fire Control settings: auto_escalate, AI-egress gateway action (llm_action, llm_action_after, llm_stage_rounds, llm_custom_text), notify_webhook, and data retention (retention_enabled, retention_days, retention_targets).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "auto_escalate": { "type": "boolean" },
                    "llm_action": { "type": "string", "enum": ["terminate", "loop", "ok", "stage", "404", "burn"] },
                    "llm_action_after": { "type": "string", "enum": ["terminate", "loop", "ok", "404", "burn"] },
                    "llm_stage_rounds": { "type": "integer", "minimum": 1, "maximum": 50 },
                    "llm_custom_text": { "type": "string", "maxLength": 4000 },
                    "notify_webhook": { "type": "string", "maxLength": 500 },
                    "retention_enabled": { "type": "boolean" },
                    "retention_days": { "type": "integer", "enum": [7, 30, 90, 365] },
                    "retention_targets": {
                        "type": "array",
                        "items": { "type": "string", "enum": ["ssh_noise", "events", "captures_other", "sessions", "ipintel"] }
                    }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "cb_prune_data",
            "description": "Run manual data cleanup immediately, removing rows older than days (0 = all time, 7, 30, 90, or 365) for the selected targets (ssh_noise, events, captures_other, sessions, ipintel). Set vacuum=true to reclaim freed disk space.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "days": { "type": "integer", "enum": [0, 7, 30, 90, 365] },
                    "targets": {
                        "type": "array",
                        "items": { "type": "string", "enum": ["ssh_noise", "events", "captures_other", "sessions", "ipintel"] }
                    },
                    "vacuum": { "type": "boolean", "default": false, "description": "Checkpoint WAL and run SQLite VACUUM after deleting." }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": false }
        }
    ])
}

fn resource_defs() -> Value {
    json!([
        {
            "uri": "counterbattery://status",
            "name": "Fire Control Status",
            "description": "Live counters, active sessions, global mode, and gateway configuration.",
            "mimeType": "application/json"
        },
        {
            "uri": "counterbattery://operators",
            "name": "Active Attacking Operators",
            "description": "Identity-first list of attacking campaigns (excluding background SSH brute-force noise).",
            "mimeType": "application/json"
        },
        {
            "uri": "counterbattery://playbook/modes",
            "name": "Modes & Payloads Playbook",
            "description": "Reference descriptions for every honeypot mode and counter-payload.",
            "mimeType": "application/json"
        }
    ])
}

fn prompt_defs() -> Value {
    json!([
        {
            "name": "triage_attacks",
            "description": "Autonomous blue-team SOC triage workflow: review live stats, rank attacking operators, check harvested intel, and recommend containment actions.",
            "arguments": [
                {
                    "name": "focus",
                    "description": "Optional focus area (e.g. 'keys', 'multi_ip', 'active').",
                    "required": false
                }
            ]
        },
        {
            "name": "draft_abuse_report",
            "description": "Pull a session's attribution dossier and draft an ISP/hosting abuse report.",
            "arguments": [
                {
                    "name": "session_id",
                    "description": "Attacker session ID / source IP.",
                    "required": true
                }
            ]
        }
    ])
}

fn tool_ok(val: Value) -> Value {
    let text = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": val,
        "isError": false
    })
}

fn tool_err(msg: impl Into<String>) -> Value {
    let m = msg.into();
    json!({
        "content": [{ "type": "text", "text": m }],
        "isError": true
    })
}

async fn call_tool(name: &str, args: &Value) -> Value {
    match name {
        "cb_status" => tool_ok(console::compute_stats()),
        "cb_list_operators" => {
            let include_bg = gb(args, "include_background", false);
            let limit = gi(args, "limit", 50).clamp(1, 200) as usize;
            let mut val = console::compute_operators();
            if let Some(arr) = val.get_mut("operators").and_then(Value::as_array_mut) {
                arr.truncate(limit);
            }
            if !include_bg {
                if let Some(obj) = val.as_object_mut() {
                    let bg_count = obj.get("background").and_then(Value::as_array).map(|a| a.len()).unwrap_or(0);
                    obj.remove("background");
                    obj.insert("background_suppressed_count".into(), json!(bg_count));
                }
            }
            tool_ok(val)
        }
        "cb_list_sessions" => {
            let search = gs(args, "search").to_lowercase();
            let mode = gs(args, "mode");
            let verdict_contains = gs(args, "verdict_contains").to_lowercase();
            let min_stage = gi(args, "min_stage", 0);
            let limit = gi(args, "limit", 50).clamp(1, 200) as usize;
            let filtered: Vec<Value> = console::compute_sessions()
                .into_iter()
                .filter(|s| {
                    if !mode.is_empty() && s.get("mode").and_then(Value::as_str) != Some(mode.as_str()) {
                        return false;
                    }
                    if !verdict_contains.is_empty() {
                        let v = s.get("verdict").and_then(Value::as_str).unwrap_or("").to_lowercase();
                        if !v.contains(&verdict_contains) {
                            return false;
                        }
                    }
                    let stage = s.get("ladder").and_then(|l| l.get("stage")).and_then(Value::as_i64).unwrap_or(0);
                    if stage < min_stage {
                        return false;
                    }
                    if !search.is_empty() {
                        let hay = format!(
                            "{} {} {} {}",
                            s.get("ip").and_then(Value::as_str).unwrap_or(""),
                            s.get("verdict").and_then(Value::as_str).unwrap_or(""),
                            s.get("mode").and_then(Value::as_str).unwrap_or(""),
                            s.get("campaign").and_then(|c| c.get("label")).and_then(Value::as_str).unwrap_or("")
                        )
                        .to_lowercase();
                        if !hay.contains(&search) {
                            return false;
                        }
                    }
                    true
                })
                .take(limit)
                .collect();
            tool_ok(json!({ "count": filtered.len(), "sessions": filtered }))
        }
        "cb_get_session" => {
            let sid = gs(args, "session_id");
            if sid.is_empty() {
                return tool_err("session_id is required");
            }
            let ev_lim = gi(args, "events_limit", 40).clamp(1, 200);
            let cap_lim = gi(args, "captures_limit", 40).clamp(1, 100);
            tool_ok(console::compute_session_detail(&sid, ev_lim, cap_lim))
        }
        "cb_get_dossier" => {
            let sid = gs(args, "session_id");
            if sid.is_empty() {
                return tool_err("session_id is required");
            }
            tool_ok(console::compute_dossier(&sid))
        }
        "cb_get_harvest" => {
            let compact = gb(args, "compact", true);
            let mut val = console::compute_harvest(
                &gs(args, "q"),
                &gs(args, "filt"),
                gi(args, "hours", 0),
                gi(args, "limit", 20),
                gi(args, "offset", 0),
                &gs(args, "noise_q"),
                gi(args, "noise_limit", 20),
                gi(args, "noise_offset", 0),
            );
            if compact {
                if let Some(obj) = val.as_object_mut() {
                    let keep = [
                        "identities",
                        "identity_total",
                        "identity_offset",
                        "identity_limit",
                        "identity_counts",
                        "identity_q",
                        "identity_filter",
                        "identity_hours",
                        "multi_ip_campaigns",
                        "exfil_count",
                        "ssh_bruteforce",
                        "mined_urls",
                    ];
                    obj.retain(|k, _| keep.contains(&k.as_str()));
                }
            }
            tool_ok(val)
        }
        "cb_get_campaigns" => {
            let multi_only = gb(args, "multi_ip_only", false);
            let limit = gi(args, "limit", 50).clamp(1, 200) as usize;
            let mut rows = crate::identity::campaigns(limit);
            if multi_only {
                rows.retain(|c| c.get("multi_ip").and_then(Value::as_bool).unwrap_or(false));
            }
            let multi = rows
                .iter()
                .filter(|c| c.get("multi_ip").and_then(Value::as_bool).unwrap_or(false))
                .count();
            tool_ok(json!({ "count": rows.len(), "multi_ip": multi, "campaigns": rows }))
        }
        "cb_get_ip_intel" => {
            let ip = gs(args, "ip");
            if ip.is_empty() {
                return tool_err("ip is required");
            }
            tool_ok(crate::ipintel::get_intel(&ip))
        }
        "cb_probe_ip" => {
            let ip = gs(args, "ip");
            if ip.is_empty() {
                return tool_err("ip is required");
            }
            if ip.parse::<std::net::IpAddr>().is_err() {
                return tool_err("ip must be a valid IPv4 or IPv6 address");
            }
            tool_ok(crate::ipintel::probe(&ip).await)
        }
        "cb_list_payloads" => tool_ok(console::compute_meta()),
        "cb_list_captures" => {
            let kind = gs(args, "kind");
            let sid = gs(args, "session_id");
            let limit = gi(args, "limit", 50).clamp(1, 300);
            let rows = console::compute_captures(&kind, &sid, limit);
            tool_ok(json!({ "count": rows.len(), "captures": rows }))
        }
        "cb_list_events" => {
            let sid = gs(args, "session_id");
            let limit = gi(args, "limit", 50).clamp(1, 200);
            let rows = console::compute_events(&sid, limit);
            tool_ok(json!({ "count": rows.len(), "events": rows }))
        }
        "cb_command_session" => {
            let sid = gs(args, "session_id");
            if sid.is_empty() {
                return tool_err("session_id is required");
            }
            match console::apply_session_command(&sid, args) {
                Ok(cid) => tool_ok(json!({ "ok": true, "session_id": sid, "command_id": cid })),
                Err(msg) => tool_err(msg),
            }
        }
        "cb_command_bulk" => match console::apply_bulk_command(args) {
            Ok(applied) => tool_ok(json!({ "ok": true, "applied": applied })),
            Err(msg) => tool_err(msg),
        },
        "cb_command_global" => match console::apply_session_command("", args) {
            Ok(cid) => tool_ok(json!({ "ok": true, "scope": "global", "command_id": cid })),
            Err(msg) => tool_err(msg),
        },
        "cb_update_settings" => match console::apply_settings(args) {
            Ok(()) => tool_ok(json!({ "ok": true })),
            Err(msg) => tool_err(msg),
        },
        "cb_prune_data" => {
            let payload = args.clone();
            match tokio::task::spawn_blocking(move || console::run_retention(&payload)).await {
                Ok(Ok(res)) => tool_ok(json!({ "ok": true, "result": res })),
                Ok(Err(msg)) => tool_err(msg),
                Err(e) => tool_err(format!("internal task error: {e}")),
            }
        }
        other => tool_err(format!("unknown tool: {other}")),
    }
}

fn read_resource(uri: &str) -> Result<Value, String> {
    let val = match uri {
        "counterbattery://status" => console::compute_stats(),
        "counterbattery://operators" => console::compute_operators(),
        "counterbattery://playbook/modes" => console::compute_meta(),
        _ => return Err(format!("unknown resource: {uri}")),
    };
    let text = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
    Ok(json!({
        "contents": [{
            "uri": uri,
            "mimeType": "application/json",
            "text": text
        }]
    }))
}

fn get_prompt(name: &str, args: &Value) -> Result<Value, String> {
    match name {
        "triage_attacks" => {
            let focus = gs(args, "focus");
            let focus_clause = if focus.is_empty() {
                String::new()
            } else {
                format!(" Focus especially on: {focus}.")
            };
            Ok(json!({
                "description": "Autonomous SOC triage using Counter Battery Fire Control.",
                "messages": [{
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": format!(
                            "Triage current attacker activity in Counter Battery Fire Control.{focus_clause} \
                             Steps: (1) call cb_status for global posture; (2) call cb_list_operators to separate real campaigns from SSH background noise; \
                             (3) for the highest-stage or multi-IP operators, call cb_get_dossier and cb_get_ip_intel; \
                             (4) call cb_get_harvest (filt='keys') to list unique attributed API keys; \
                             (5) summarize threats and recommend concrete mode/gateway actions (cb_command_session / cb_update_settings) before executing state changes."
                        )
                    }
                }]
            }))
        }
        "draft_abuse_report" => {
            let sid = gs(args, "session_id");
            if sid.is_empty() {
                return Err("session_id argument is required".to_string());
            }
            Ok(json!({
                "description": "Draft an abuse report from a session's attribution dossier.",
                "messages": [{
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": format!(
                            "Call cb_get_dossier for session_id='{sid}' and cb_get_ip_intel for the same IP. \
                             Review the evidence, verify whether real-IP leads (WebRTC/STUN or forwarded headers) differ from the socket peer, \
                             and produce a concise, factual abuse report suitable for sending to the source network's abuse contact."
                        )
                    }
                }]
            }))
        }
        _ => Err(format!("unknown prompt: {name}")),
    }
}

/// Handle a single JSON-RPC 2.0 MCP message. Returns `None` for notifications.
pub async fn handle_rpc(req: &Value) -> Option<Value> {
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let id = req.get("id").cloned();
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    // Notifications carry no `id` and expect no JSON-RPC response body.
    if id.is_none() || method.starts_with("notifications/") {
        return None;
    }
    let id = id.unwrap();

    let ok = |result: Value| json!({ "jsonrpc": "2.0", "id": id, "result": result });
    let err = |code: i64, message: &str| {
        json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
    };

    Some(match method {
        "initialize" => ok(json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {
                "tools": { "listChanged": false },
                "resources": { "subscribe": false, "listChanged": false },
                "prompts": { "listChanged": false }
            },
            "serverInfo": {
                "name": SERVER_NAME,
                "version": SERVER_VERSION
            },
            "instructions": INSTRUCTIONS
        })),
        "ping" => ok(json!({})),
        "tools/list" => ok(json!({ "tools": tool_defs() })),
        "tools/call" => {
            let name = gs(&params, "name");
            if name.is_empty() {
                err(-32602, "missing params.name")
            } else {
                let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                ok(call_tool(&name, &args).await)
            }
        }
        "resources/list" => ok(json!({ "resources": resource_defs() })),
        "resources/read" => match read_resource(&gs(&params, "uri")) {
            Ok(v) => ok(v),
            Err(e) => err(-32002, &e),
        },
        "prompts/list" => ok(json!({ "prompts": prompt_defs() })),
        "prompts/get" => match get_prompt(&gs(&params, "name"), &params.get("arguments").cloned().unwrap_or_else(|| json!({}))) {
            Ok(v) => ok(v),
            Err(e) => err(-32602, &e),
        },
        _ => err(-32601, &format!("method not found: {method}")),
    })
}

/// Streamable HTTP handler mounted at `POST /fire-control/mcp`.
pub async fn handle_http(body: &[u8]) -> Response {
    let req: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "jsonrpc": "2.0", "id": Value::Null, "error": { "code": -32700, "message": "parse error" } })),
            )
                .into_response();
        }
    };
    if let Some(arr) = req.as_array() {
        let mut responses = Vec::new();
        for item in arr {
            if let Some(r) = handle_rpc(item).await {
                responses.push(r);
            }
        }
        return if responses.is_empty() {
            StatusCode::ACCEPTED.into_response()
        } else {
            (StatusCode::OK, Json(Value::Array(responses))).into_response()
        };
    }
    match handle_rpc(&req).await {
        Some(r) => (StatusCode::OK, Json(r)).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

/// Run the MCP stdio bridge (`counterbattery mcp`). Proxies JSON-RPC 2.0 lines
/// from stdin to `POST {CB_CONSOLE_URL}/fire-control/mcp` so it works cleanly
/// alongside an already-running daemon or against a remote Fire Control host.
pub async fn run_stdio() {
    let base = std::env::var("CB_CONSOLE_URL")
        .ok()
        .map(|s| s.trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            let host = if CONFIG.console_bind == "0.0.0.0" {
                "127.0.0.1"
            } else {
                CONFIG.console_bind.as_str()
            };
            format!("http://{host}:{}", CONFIG.console_port)
        });
    let endpoint = format!("{base}/fire-control/mcp");
    let token = CONFIG.console_token.clone();
    let bearer = if token.is_empty() {
        String::new()
    } else {
        format!("Bearer {token}")
    };

    eprintln!("[counterbattery-mcp] stdio bridge -> {endpoint}");

    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => {
                let _ = writeln!(
                    stdout,
                    "{}",
                    json!({ "jsonrpc": "2.0", "id": Value::Null, "error": { "code": -32700, "message": "parse error" } })
                );
                let _ = stdout.flush();
                continue;
            }
        };
        let is_notification = parsed.get("id").is_none()
            || parsed
                .get("method")
                .and_then(Value::as_str)
                .map(|m| m.starts_with("notifications/"))
                .unwrap_or(false);

        let mut hdrs: Vec<(&str, &str)> = Vec::new();
        if !bearer.is_empty() {
            hdrs.push(("Authorization", bearer.as_str()));
            hdrs.push(("X-Console-Token", token.as_str()));
        }
        match util::http_post_json(&endpoint, &hdrs, trimmed, Duration::from_secs(30)).await {
            Ok((202, _)) => continue,
            Ok((200, body)) => {
                if !is_notification && !body.trim().is_empty() {
                    let _ = writeln!(stdout, "{}", body.trim());
                    let _ = stdout.flush();
                }
            }
            Ok((status, body)) => {
                if !is_notification {
                    let id = parsed.get("id").cloned().unwrap_or(Value::Null);
                    let _ = writeln!(
                        stdout,
                        "{}",
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {
                                "code": -32000,
                                "message": format!("Fire Control HTTP {status}: {}", body.chars().take(240).collect::<String>())
                            }
                        })
                    );
                    let _ = stdout.flush();
                }
            }
            Err(e) => {
                if !is_notification {
                    let id = parsed.get("id").cloned().unwrap_or(Value::Null);
                    let _ = writeln!(
                        stdout,
                        "{}",
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {
                                "code": -32001,
                                "message": format!("Fire Control unreachable at {endpoint}: {e} (is counterbattery running?)")
                            }
                        })
                    );
                    let _ = stdout.flush();
                }
            }
        }
    }
}
