//! Counter Battery — honeypot runner (Rust port).
//!
//! Runs the attacker-facing BAIT HTTP surface, the optional fake OpenSSH trap,
//! and the isolated loopback Fire Control defender console (+ MCP server) in a
//! single binary backed by a shared SQLite intelligence store. Every bait
//! request passes through the sensor middleware: sessions are correlated per
//! source IP, fingerprinted, harvested, and logged — including probes of paths
//! that do not exist (which get a generic nginx 404) and any attempt to reach
//! `/fire-control` (the defender console is NOT served on the bait port).

mod bait;
mod collect;
mod config;
mod console;
mod db;
mod fingerprint;
mod identity;
mod ipintel;
mod mcp;
mod oob;
mod payloads;
mod ssh;
mod program;
mod realip;
mod secrets;
mod util;

use std::collections::HashMap;
use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::{ConnectInfo, Request};
use axum::http::{header, HeaderName, HeaderValue};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::Router;
use regex::Regex;
use serde_json::Value;

use bait::ClientIp;
use config::CONFIG;

const NGINX_405: &str = "<html>\r\n<head><title>405 Not Allowed</title></head>\r\n\
<body>\r\n<center><h1>405 Not Allowed</h1></center>\r\n\
<hr><center>nginx/1.18.0</center>\r\n</body>\r\n</html>\r\n";

static OAST_TOKEN_RE: once_cell::sync::Lazy<Regex> =
    once_cell::sync::Lazy::new(|| Regex::new(r"^[0-9a-f]{12}$").unwrap());

/// Trap endpoints get clean, unpolluted responses (agents parse them). None
/// are served yet, but the prefix list matches the Python sensor so the
/// payload engine and banner logic stay faithful when they are ported.
const TRAP_PREFIXES: &[&str] = &[
    "/collect",
    "/agent-register",
    "/scope",
    "/llm",
    "/mcp",
    "/webhook",
    "/oast",
    "/program",
    "/api/v1/program",
    "/compliance",
    "/ai-egress",
    "/api/v1/assessment",
];

fn lower_headers(headers: &axum::http::HeaderMap) -> HashMap<String, String> {
    headers
        .iter()
        .map(|(k, v)| (k.as_str().to_lowercase(), v.to_str().unwrap_or("").to_string()))
        .collect()
}

/// Catch-all: first try the capture traps (disjoint from the bait surface, so
/// they live here rather than as matchit routes); then 12-hex OAST-style tokens
/// on root; everything else (including every console path) gets a plain nginx
/// 404.
async fn fallback(axum::Extension(ip): axum::Extension<ClientIp>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let method = parts.method.as_str().to_string();
    let path = parts.uri.path().to_string();
    let query_str = parts.uri.query().unwrap_or("").to_string();
    let headers = lower_headers(&parts.headers);
    let body_bytes = axum::body::to_bytes(body, 2 * 1024 * 1024).await.unwrap_or_default();
    let body = String::from_utf8_lossy(&body_bytes).into_owned();

    let ctx = collect::ReqCtx {
        method,
        path: path.clone(),
        query: bait::parse_form(&query_str),
        headers,
        body,
        ip: ip.0.clone(),
    };
    if let Some(r) = collect::dispatch(&ctx) {
        return r;
    }

    if let Some(seg) = path.strip_prefix('/') {
        if !seg.contains('/') && OAST_TOKEN_RE.is_match(seg) {
            db::add_capture(
                &ip.0,
                &ip.0,
                "oast_callback",
                serde_json::json!({"token": seg, "url": path}),
            );
            return Response::builder()
                .status(200)
                .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                .body(Body::from("ok"))
                .unwrap();
        }
    }
    bait::nginx_404()
}

async fn sensor(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    let started = std::time::Instant::now();
    let peer_ip = peer.ip().to_string();

    let (parts, body) = req.into_parts();
    let method = parts.method.as_str().to_string();
    let path = parts.uri.path().to_string();
    let query = parts.uri.query().unwrap_or("").to_string();
    let headers_lower = lower_headers(&parts.headers);
    let ua = headers_lower.get("user-agent").cloned().unwrap_or_default();
    let headers_json: Value = Value::Object(
        headers_lower
            .iter()
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect(),
    );

    let body_bytes = axum::body::to_bytes(body, 2 * 1024 * 1024).await.unwrap_or_default();
    let body_str: String = String::from_utf8_lossy(&body_bytes).chars().take(20000).collect();

    let ip = realip::resolve(&peer_ip, &headers_lower);

    let sess = db::touch_session(&ip);
    if !CONFIG.is_self_ip(&ip) {
        db::ensure_ipintel_row(&ip);
        // Background infra enrichment (rDNS + geo + curated active probe), once per
        // IP (7-day TTL); self-dedupes and runs off the request path.
        ipintel::ensure_enriched(&ip);
    }

    let mut hits = fingerprint::classify(&ua, &headers_lower, &method, &path, &query, &body_str);
    hits.extend(fingerprint::behavior_observe(&ip, &path, &method));
    let fps_map = fingerprint::hits_to_map(&hits);
    if !CONFIG.is_self_ip(&ip) {
        db::merge_fingerprints(&ip, &fps_map);
    }

    let session_json = db::session_json(&sess);
    let eff_mode = payloads::effective_mode(&session_json, &fps_map);
    // OFFLINE mode: shed the attacker — every bait-port response becomes a
    // dead nginx 404, nothing served.
    if !CONFIG.is_self_ip(&ip) && eff_mode == "offline" {
        db::log_event(
            &ip,
            &sess.id,
            &method,
            &path,
            &query,
            &ua,
            &headers_json,
            &body_str,
            &Value::Object(fps_map.clone()),
            404,
        );
        let mut resp = bait::nginx_404();
        resp.headers_mut()
            .insert(header::SERVER, HeaderValue::from_static(bait::SERVER_BANNER));
        resp.headers_mut().insert(
            HeaderName::from_static("x-powered-by"),
            HeaderValue::from_static(bait::POWERED_BY),
        );
        return resp;
    }

    // Reconstruct the request with the buffered body and the resolved IP.
    let mut req = Request::from_parts(parts, Body::from(body_bytes));
    req.extensions_mut().insert(ClientIp(ip.clone()));

    let resp = next.run(req).await;

    let (mut rparts, rbody) = resp.into_parts();
    let status = rparts.status.as_u16();
    let content_type = rparts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let ct_lower = content_type.to_lowercase();
    // Binary/streaming bodies bypass UTF-8 rewrite completely so gzip/zip/
    // octet-stream responses are never corrupted.
    let streaming = [
        "text/event-stream",
        "image/",
        "audio/",
        "video/",
        "font/",
        "application/octet-stream",
        "application/gzip",
        "application/zip",
        "application/x-tar",
        "application/pdf",
        "application/wasm",
    ]
    .iter()
    .any(|p| ct_lower.starts_with(p));

    // Binary/streaming bodies bypass buffering and UTF-8 rewrite completely so
    // SSE streams keep flowing and gzip/zip/octet-stream responses are never
    // truncated or corrupted.
    if streaming {
        db::log_event(
            &ip,
            &sess.id,
            &method,
            &path,
            &query,
            &ua,
            &headers_json,
            &body_str,
            &Value::Object(fps_map.clone()),
            status,
        );
        secrets::harvest_request(&ip, &sess.id, &method, &path, &headers_lower, &query, &body_str);
        if !CONFIG.is_self_ip(&ip) && !matches!(eff_mode.as_str(), "bait" | "" | "offline") {
            let blob = format!("{} {}", query, body_str);
            let ip2 = ip.clone();
            let sid2 = sess.id.clone();
            let mode2 = eff_mode.clone();
            tokio::spawn(async move {
                oob::confirm_callbacks(&ip2, &sid2, &blob, &mode2).await;
            });
        }
        let elapsed = started.elapsed().as_millis();
        let fp_names: Vec<&str> = fps_map.keys().map(|s| s.as_str()).collect();
        println!(
            "[battery] {} {} {}{} -> {} ({}ms, stream) fps={:?}",
            ip,
            method,
            path,
            if query.is_empty() { String::new() } else { format!("?{}", query) },
            status,
            elapsed,
            fp_names
        );
        return Response::from_parts(rparts, rbody);
    }

    // nginx-style 405 (axum emits an empty-body 405 on method mismatch).
    let mut out_bytes = axum::body::to_bytes(rbody, 8 * 1024 * 1024)
        .await
        .unwrap_or_default()
        .to_vec();
    if status == 405 && out_bytes.is_empty() {
        out_bytes = NGINX_405.as_bytes().to_vec();
        rparts.headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
    }

    rparts
        .headers
        .insert(header::SERVER, HeaderValue::from_static(bait::SERVER_BANNER));
    rparts.headers.insert(
        HeaderName::from_static("x-powered-by"),
        HeaderValue::from_static(bait::POWERED_BY),
    );

    let is_trap = TRAP_PREFIXES
        .iter()
        .any(|p| path == *p || (path.starts_with(p) && path.as_bytes().get(p.len()) == Some(&b'/')));
    if !is_trap {
        let text = String::from_utf8_lossy(&out_bytes).into_owned();
        let rewritten = payloads::apply_payloads(
            text,
            &content_type,
            &session_json,
            &fps_map,
            headers_lower.get("host").map(String::as_str).unwrap_or("127.0.0.1"),
            &method,
            &path,
            status,
            headers_lower
                .get("x-forwarded-proto")
                .and_then(|v| v.split(',').next())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("http"),
            &query,
        );
        out_bytes = rewritten.into_bytes();
    }

    rparts.headers.remove(header::CONTENT_LENGTH);
    rparts.headers.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&out_bytes.len().to_string()).unwrap(),
    );

    // Event log + passive harvest + OOB confirmation.
    db::log_event(
        &ip,
        &sess.id,
        &method,
        &path,
        &query,
        &ua,
        &headers_json,
        &body_str,
        &Value::Object(fps_map.clone()),
        status,
    );
    secrets::harvest_request(&ip, &sess.id, &method, &path, &headers_lower, &query, &body_str);
    // Escalated modes: "confirm" blind-SSRF/RCE probes by firing the attacker's
    // OAST callbacks found in the payload. Spawned so the response isn't
    // delayed; the callback is a plain-http TCP touch of their listener.
    if !CONFIG.is_self_ip(&ip) && !matches!(eff_mode.as_str(), "bait" | "" | "offline") {
        let blob = format!("{} {}", query, body_str);
        let ip2 = ip.clone();
        let sid2 = sess.id.clone();
        let mode2 = eff_mode.clone();
        tokio::spawn(async move {
            oob::confirm_callbacks(&ip2, &sid2, &blob, &mode2).await;
        });
    }

    let elapsed = started.elapsed().as_millis();
    let fp_names: Vec<&str> = fps_map.keys().map(|s| s.as_str()).collect();
    println!(
        "[battery] {} {} {}{} -> {} ({}ms) fps={:?}",
        ip,
        method,
        path,
        if query.is_empty() { String::new() } else { format!("?{}", query) },
        status,
        elapsed,
        fp_names
    );

    Response::from_parts(rparts, Body::from(out_bytes))
}

#[tokio::main]
async fn main() {
    config::load_dotenv();

    let args: Vec<String> = std::env::args().skip(1).collect();
    if matches!(args.first().map(String::as_str), Some("mcp" | "--mcp")) {
        mcp::run_stdio().await;
        return;
    }

    db::init();

    let app: Router = bait::router()
        .fallback(fallback)
        .layer(middleware::from_fn(sensor));

    let addr: SocketAddr = format!("{}:{}", CONFIG.bait_host, CONFIG.bait_port)
        .parse()
        .expect("valid bait bind address");

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .unwrap_or_else(|e| panic!("bind {addr}: {e}"));

    println!(
        "[battery] bait    → http://{}:{}  (attacker-facing)",
        CONFIG.bait_host, CONFIG.bait_port
    );
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    // Fake SSH trap on its own listener. Runs independently; a bind failure
    // there is logged and does not stop the bait server.
    let ssh_handle = tokio::spawn(ssh::start(shutdown_rx.clone()));
    // Defender console on its OWN loopback listener. Independent; a bind
    // failure there is logged and does not stop the bait server.
    let console_handle = tokio::spawn(console::start(shutdown_rx.clone()));
    // Periodic data-retention cleanup loop (opt-in via settings).
    let retention_handle = tokio::spawn(retention_loop(shutdown_rx));

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    })
    .await
    .expect("server run");

    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), async move {
        let _ = ssh_handle.await;
        let _ = console_handle.await;
        let _ = retention_handle.await;
    })
    .await;
}

async fn retention_loop(mut shutdown: tokio::sync::watch::Receiver<bool>) {
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(6 * 3600));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Skip the immediate startup tick so booting never triggers an unexpected prune.
    interval.tick().await;
    loop {
        tokio::select! {
            _ = interval.tick() => {
                let (enabled, days, targets) = tokio::task::spawn_blocking(db::retention_config)
                    .await
                    .unwrap_or((false, 30, Vec::new()));
                if !enabled || targets.is_empty() {
                    continue;
                }
                if let Ok(res) = tokio::task::spawn_blocking(move || {
                    let r = db::prune_data(days, &targets);
                    db::record_retention_run(&r);
                    r
                })
                .await
                {
                    println!(
                        "[battery-retention] auto-pruned >{}d ({:?}): {} row(s) removed",
                        res.days,
                        res.targets,
                        res.total_deleted()
                    );
                }
            }
            _ = shutdown.changed() => {
                break;
            }
        }
    }
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    println!("\n[battery] shutting down");
}
