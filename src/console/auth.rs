//! Console authentication, constant-time token checks, and IP allowlisting.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::RwLock;

use axum::extract::{ConnectInfo, Request};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use once_cell::sync::Lazy;
use serde_json::json;

use crate::config::CONFIG;

/// The console token can be changed live; seeded from config at first use.
static LIVE_TOKEN: Lazy<RwLock<String>> = Lazy::new(|| RwLock::new(CONFIG.console_token.clone()));

pub(crate) fn current_token() -> String {
    LIVE_TOKEN.read().unwrap().clone()
}

pub(crate) fn set_live_token(new: String) {
    *LIVE_TOKEN.write().unwrap() = new;
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix(&format!("{name}=")) {
            return Some(v.to_string());
        }
    }
    None
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(axum::http::header::AUTHORIZATION)?.to_str().ok()?;
    if raw.len() > 7 && raw[..7].eq_ignore_ascii_case("bearer ") {
        Some(raw[7..].trim())
    } else {
        None
    }
}

pub(crate) fn ct_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let mut diff = ab.len() ^ bb.len();
    let len = ab.len().min(bb.len());
    for i in 0..len {
        diff |= (ab[i] ^ bb[i]) as usize;
    }
    diff == 0
}

fn ip_allowed(ip: &str, allowed: &[&str]) -> bool {
    allowed.iter().any(|a| {
        ip == *a || ((a.ends_with('.') || a.ends_with(':')) && ip.starts_with(*a))
    })
}

/// Token via `Authorization: Bearer`, `X-Console-Token`, `?token=`, or
/// `cb_token` cookie. With `CB_CONSOLE_TOKEN` empty, console is open on its
/// own (loopback) listener.
pub(crate) fn authed(headers: &HeaderMap, q: &HashMap<String, String>) -> bool {
    let tok = current_token();
    if tok.is_empty() {
        return true;
    }
    if let Some(b) = bearer_token(headers) {
        if ct_eq(b, &tok) {
            return true;
        }
    }
    if let Some(qt) = q.get("token") {
        if ct_eq(qt, &tok) {
            return true;
        }
    }
    if let Some(xt) = headers.get("x-console-token").and_then(|v| v.to_str().ok()) {
        if ct_eq(xt, &tok) {
            return true;
        }
    }
    if let Some(ct) = cookie_value(headers, "cb_token") {
        if ct_eq(&ct, &tok) {
            return true;
        }
    }
    false
}

pub(crate) fn unauthorized() -> Response {
    (StatusCode::UNAUTHORIZED, Json(json!({"detail": "bad token"}))).into_response()
}

pub(crate) fn bad_request(detail: impl Into<String>) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({"detail": detail.into()}))).into_response()
}

pub(crate) async fn allowlist(ConnectInfo(addr): ConnectInfo<SocketAddr>, req: Request, next: Next) -> Response {
    let allowed: Vec<&str> = CONFIG.console_allow.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
    if !allowed.is_empty() {
        let ip = addr.ip().to_string();
        if !ip_allowed(&ip, &allowed) {
            return (StatusCode::NOT_FOUND, Json(json!({ "detail": "not found" }))).into_response();
        }
    }
    next.run(req).await
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_and_ct_eq_behave_safely() {
        let allowed = ["10.0.0.1", "192.168.1.", "::1"];
        assert!(ip_allowed("10.0.0.1", &allowed));
        assert!(!ip_allowed("10.0.0.10", &allowed));
        assert!(ip_allowed("192.168.1.42", &allowed));
        assert!(!ip_allowed("192.168.2.42", &allowed));
        assert!(ip_allowed("::1", &allowed));
        assert!(!ip_allowed("::10", &allowed));

        assert!(ct_eq("secret-token-123", "secret-token-123"));
        assert!(!ct_eq("secret-token-123", "secret-token-124"));
        assert!(!ct_eq("secret", "secret-token-123"));
    }
}
