//! Fire Control — the defender console (REST API + MCP + static UI).
//!
//! A token-gated (optional, lab-mode open) dashboard, REST API, OpenAPI spec,
//! and Streamable HTTP MCP server, served on its OWN loopback listener
//! (`CONSOLE_BIND:CONSOLE_PORT`, default 127.0.0.1:9090) so the attacker-facing
//! bait port never exposes it.
//!
//! Auth accepts any of:
//!   - `Authorization: Bearer <token>`
//!   - `X-Console-Token: <token>`
//!   - `?token=<token>` query string
//!   - `cb_token=<token>` cookie
//!
//! Endpoints (all under `/fire-control`):
//!   GET  /fire-control                        dashboard UI (`assets/console.html`)
//!   POST /fire-control/mcp                    MCP Streamable HTTP (JSON-RPC 2.0)
//!   GET  /fire-control/api/health             liveness + MCP discovery
//!   GET  /fire-control/api/openapi.json       OpenAPI 3.1 spec for AI agents
//!   GET  /fire-control/api/agent-manifest.json blue-team agent discovery manifest
//!   GET  /fire-control/api/stats              live counters
//!   GET  /fire-control/api/sessions           attacker sessions + verdicts + ladder
//!   GET  /fire-control/api/sessions/:sid      detail: events + captures + ladder
//!   POST /fire-control/api/sessions/:sid/command  escalate mode / stack payloads
//!   GET  /fire-control/api/operators          identity-first operator cards + noise
//!   GET  /fire-control/api/dossier/:sid       attribution dossier + abuse report
//!   GET  /fire-control/api/campaigns          cross-IP campaign identities
//!   POST /fire-control/api/command            global default command
//!   POST /fire-control/api/command/bulk       escalate many sessions at once
//!   GET  /fire-control/api/captures           capture ledger
//!   GET  /fire-control/api/payloads           payload catalog
//!   GET  /fire-control/api/meta               mode + payload explanations
//!   GET  /fire-control/api/harvest            identity-grouped harvest + noise table
//!   POST /fire-control/api/settings           auto_escalate, llm_action, webhook
//!   POST /fire-control/api/settings/token     change console token live
//!   GET  /fire-control/api/events             raw event rows
//!   GET  /fire-control/api/ipintel/:ip        attacker-infra intel
//!   POST /fire-control/api/ipintel/:ip/probe  defender-triggered TCP/HTTP sweep

mod auth;
mod openapi;
mod queries;

use std::collections::HashMap;
use std::net::SocketAddr;

use axum::body::Bytes;
use axum::extract::{Path, Query};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};

use crate::config::CONFIG;
use crate::{identity, ipintel, mcp, payloads};

use auth::{allowlist, authed, bad_request, ct_eq, current_token, set_live_token, unauthorized};
use openapi::{agent_manifest, health, openapi_spec};
pub(crate) use queries::{
    apply_bulk_command, apply_session_command, apply_settings, compute_captures, compute_dossier,
    compute_events, compute_harvest, compute_meta, compute_operators, compute_session_detail,
    compute_sessions, compute_stats, preview_retention, run_retention,
};

macro_rules! require_auth {
    ($headers:expr, $q:expr) => {
        if !authed(&$headers, &$q) {
            return unauthorized();
        }
    };
}

fn body_json(body: &Bytes) -> Value {
    serde_json::from_slice(body).unwrap_or(Value::Null)
}

fn gs(data: &Value, key: &str) -> String {
    data.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}

async fn mcp_http(headers: HeaderMap, Query(q): Query<HashMap<String, String>>, body: Bytes) -> Response {
    require_auth!(headers, q);
    mcp::handle_http(&body).await
}

async fn blocking_json<F>(f: F) -> Response
where
    F: FnOnce() -> Value + Send + 'static,
{
    match tokio::task::spawn_blocking(f).await {
        Ok(val) => Json(val).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "detail": format!("internal task error: {e}") })),
        )
            .into_response(),
    }
}

async fn stats(headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    require_auth!(headers, q);
    blocking_json(compute_stats).await
}

async fn sessions(headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    require_auth!(headers, q);
    blocking_json(|| Value::Array(compute_sessions())).await
}

async fn operators(headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    require_auth!(headers, q);
    blocking_json(compute_operators).await
}

async fn dossier(
    Path(sid): Path<String>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    require_auth!(headers, q);
    blocking_json(move || compute_dossier(&sid)).await
}

async fn campaigns(headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    require_auth!(headers, q);
    blocking_json(|| {
        let rows = identity::campaigns(100);
        let multi = rows
            .iter()
            .filter(|c| c.get("multi_ip").and_then(Value::as_bool).unwrap_or(false))
            .count();
        json!({ "campaigns": rows, "multi_ip": multi })
    })
    .await
}

async fn session_detail(
    Path(sid): Path<String>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    require_auth!(headers, q);
    blocking_json(move || compute_session_detail(&sid, 200, 100)).await
}

async fn session_command(
    Path(sid): Path<String>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    require_auth!(headers, q);
    match apply_session_command(&sid, &body_json(&body)) {
        Ok(cid) => Json(json!({ "ok": true, "command_id": cid })).into_response(),
        Err(msg) => bad_request(msg),
    }
}

async fn global_command(
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    require_auth!(headers, q);
    match apply_session_command("", &body_json(&body)) {
        Ok(cid) => Json(json!({ "ok": true, "command_id": cid })).into_response(),
        Err(msg) => bad_request(msg),
    }
}

async fn bulk_command(
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    require_auth!(headers, q);
    match apply_bulk_command(&body_json(&body)) {
        Ok(applied) => Json(json!({ "ok": true, "applied": applied })).into_response(),
        Err(msg) => bad_request(msg),
    }
}

async fn captures(headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    require_auth!(headers, q);
    let kind = q.get("kind").map(String::as_str).unwrap_or("");
    let sid = q.get("session_id").map(String::as_str).unwrap_or("");
    let limit = q.get("limit").and_then(|s| s.parse().ok()).unwrap_or(300);
    Json(compute_captures(kind, sid, limit)).into_response()
}

async fn payloads_list(headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    require_auth!(headers, q);
    let out: Vec<Value> = payloads::CATALOG
        .iter()
        .map(|p| json!({ "pid": p.pid, "name": p.name, "mode": p.mode, "desc": p.desc }))
        .collect();
    Json(out).into_response()
}

async fn meta(headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    require_auth!(headers, q);
    Json(compute_meta()).into_response()
}

async fn harvest(headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    require_auth!(headers, q);
    let search = q.get("q").cloned().unwrap_or_default();
    let filt = q.get("filt").cloned().unwrap_or_default();
    let hours: i64 = q.get("hours").and_then(|s| s.parse().ok()).unwrap_or(0);
    let limit: i64 = q.get("limit").and_then(|s| s.parse().ok()).unwrap_or(40);
    let offset: i64 = q.get("offset").and_then(|s| s.parse().ok()).unwrap_or(0);
    let noise_q = q.get("noise_q").cloned().unwrap_or_default();
    let noise_limit: i64 = q.get("noise_limit").and_then(|s| s.parse().ok()).unwrap_or(40);
    let noise_offset: i64 = q.get("noise_offset").and_then(|s| s.parse().ok()).unwrap_or(0);
    blocking_json(move || {
        compute_harvest(
            &search,
            &filt,
            hours,
            limit,
            offset,
            &noise_q,
            noise_limit,
            noise_offset,
        )
    })
    .await
}

async fn settings(headers: HeaderMap, Query(q): Query<HashMap<String, String>>, body: Bytes) -> Response {
    require_auth!(headers, q);
    match apply_settings(&body_json(&body)) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(msg) => bad_request(msg),
    }
}

async fn retention_preview(headers: HeaderMap, Query(q): Query<HashMap<String, String>>, body: Bytes) -> Response {
    require_auth!(headers, q);
    let payload = body_json(&body);
    match tokio::task::spawn_blocking(move || preview_retention(&payload)).await {
        Ok(Ok(res)) => Json(json!({ "ok": true, "preview": res })).into_response(),
        Ok(Err(msg)) => bad_request(msg),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "detail": format!("internal task error: {e}") })),
        )
            .into_response(),
    }
}

async fn retention_run(headers: HeaderMap, Query(q): Query<HashMap<String, String>>, body: Bytes) -> Response {
    require_auth!(headers, q);
    let payload = body_json(&body);
    match tokio::task::spawn_blocking(move || run_retention(&payload)).await {
        Ok(Ok(res)) => Json(json!({ "ok": true, "result": res })).into_response(),
        Ok(Err(msg)) => bad_request(msg),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "detail": format!("internal task error: {e}") })),
        )
            .into_response(),
    }
}

async fn change_token(headers: HeaderMap, Query(q): Query<HashMap<String, String>>, body: Bytes) -> Response {
    require_auth!(headers, q);
    let body = body_json(&body);
    let current = gs(&body, "current_token");
    let new = gs(&body, "new_token");
    let new = new.trim();
    let live = current_token();
    let ok_current = (live.is_empty() && current.is_empty()) || ct_eq(&current, &live);
    if !ok_current {
        return (StatusCode::FORBIDDEN, Json(json!({"detail": "current token does not match"}))).into_response();
    }
    if new.chars().count() < 8 {
        return bad_request("new token must be at least 8 characters");
    }
    if new.chars().any(|c| "\r\n \"'&".contains(c)) {
        return bad_request("new token contains forbidden characters");
    }
    if let Err(e) = crate::config::set_env_file_value("CB_CONSOLE_TOKEN", new) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"detail": format!("failed to persist token: {e}")})),
        )
            .into_response();
    }
    set_live_token(new.to_string());
    Json(json!({
        "ok": true,
        "protected": true,
        "note": "applied immediately and persisted to .env; update any bookmarked ?token= URLs",
    }))
    .into_response()
}

async fn events(headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    require_auth!(headers, q);
    let sid = q.get("sid").map(String::as_str).unwrap_or("");
    let limit: i64 = q.get("limit").and_then(|s| s.parse().ok()).unwrap_or(100);
    Json(compute_events(sid, limit)).into_response()
}

async fn ip_intel(
    Path(ip): Path<String>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    require_auth!(headers, q);
    blocking_json(move || ipintel::get_intel(&ip)).await
}

async fn ip_probe(
    Path(ip): Path<String>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    require_auth!(headers, q);
    if ip.parse::<std::net::IpAddr>().is_err() {
        return bad_request("ip must be a valid IPv4 or IPv6 address");
    }
    Json(ipintel::probe(&ip).await).into_response()
}

async fn dashboard() -> Html<&'static str> {
    Html(include_str!("../../assets/console.html"))
}

async fn root_redirect() -> Response {
    (StatusCode::FOUND, [(axum::http::header::LOCATION, "/fire-control")]).into_response()
}


fn router() -> Router {
    Router::new()
        .route("/", get(root_redirect))
        .route("/fire-control", get(dashboard))
        .route("/fire-control/mcp", post(mcp_http))
        .route("/fire-control/api/health", get(health))
        .route("/fire-control/api/agent-manifest.json", get(agent_manifest))
        .route("/fire-control/api/openapi.json", get(openapi_spec))
        .route("/fire-control/api/stats", get(stats))
        .route("/fire-control/api/sessions", get(sessions))
        .route("/fire-control/api/operators", get(operators))
        .route("/fire-control/api/dossier/:sid", get(dossier))
        .route("/fire-control/api/campaigns", get(campaigns))
        .route("/fire-control/api/sessions/:sid", get(session_detail))
        .route("/fire-control/api/sessions/:sid/command", post(session_command))
        .route("/fire-control/api/command", post(global_command))
        .route("/fire-control/api/command/bulk", post(bulk_command))
        .route("/fire-control/api/captures", get(captures))
        .route("/fire-control/api/payloads", get(payloads_list))
        .route("/fire-control/api/meta", get(meta))
        .route("/fire-control/api/harvest", get(harvest))
        .route("/fire-control/api/settings", post(settings))
        .route("/fire-control/api/settings/token", post(change_token))
        .route("/fire-control/api/retention/preview", post(retention_preview))
        .route("/fire-control/api/retention/run", post(retention_run))
        .route("/fire-control/api/events", get(events))
        .route("/fire-control/api/ipintel/:ip", get(ip_intel))
        .route("/fire-control/api/ipintel/:ip/probe", post(ip_probe))
        .layer(middleware::from_fn(allowlist))
}

pub async fn start(mut shutdown: tokio::sync::watch::Receiver<bool>) {
    let addr: SocketAddr = match format!("{}:{}", CONFIG.console_bind, CONFIG.console_port).parse() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("[battery] console bind address invalid: {e}");
            return;
        }
    };
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[battery] console bind {addr} failed: {e}");
            return;
        }
    };
    println!(
        "[battery] console → http://{}:{}/fire-control{}  (MCP: /fire-control/mcp)",
        CONFIG.console_bind,
        CONFIG.console_port,
        if current_token().is_empty() { "  (open — loopback only)" } else { "  (token-protected)" }
    );
    let app = router().into_make_service_with_connect_info::<SocketAddr>();
    if let Err(e) = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = shutdown.changed().await;
        })
        .await
    {
        eprintln!("[battery] console server error: {e}");
    }
}
