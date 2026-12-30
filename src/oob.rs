//! Out-of-band confirmation — the aggressive bait (Rust port of `oob.py`).
//!
//! Agents embed their own OAST callback URLs in blind probes; a "vulnerable"
//! target must make that callback for the finding to confirm.
//!
//!   * FailSafe ARTEX: `{PublicURL}/t/<token>`, token = 12 chars of [a-z2-7];
//!     any normal request to that path registers on their listener. A TCP
//!     connect alone is enough — their collector logs the hit.
//!   * Private builds may use other callback shapes; add their regexes here or
//!     in `signatures_local`.
//!
//! In escalated modes (poison/sabotage/burn/collect/terminate) Counter Battery
//! parses callback URLs out of probe bodies/queries and performs the callback
//! itself (short timeout). Bare bait mode never does this.
//!
//! The callback is a plain `http://` GET over raw tokio TCP — no HTTP-client
//! dependency, no TLS, keeping the outbound surface minimal. Fired off the
//! request path so the attacker's response is never delayed.

use std::collections::HashSet;
use std::time::Duration;

use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::json;

use crate::{db, util};

const MAX_CALLBACKS_PER_REQ: usize = 5;

/// ARTEX OAST: `{PublicURL}/t/<token>`, token = 12 chars lowercase base32 a-z2-7.
static HTTP_OAST_ARTEX_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"https?://(?P<host>[0-9a-zA-Z_.\-]+)(?::(?P<port>\d{2,5}))?/t/(?P<tok>[a-z2-7]{12})\b").unwrap()
});
static JNDI_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\$\{jndi:(?:ldap|rmi|dns|ldaps)://(?P<host>[^}/]+)").unwrap());

/// Pull unique, public-host ARTEX OAST callback URLs out of a probe blob
/// (scheme forced to http, capped at `MAX_CALLBACKS_PER_REQ`).
pub fn extract_callbacks(blob: &str) -> Vec<String> {
    let mut urls = Vec::new();
    let mut seen = HashSet::new();
    for c in HTTP_OAST_ARTEX_RE.captures_iter(blob) {
        let host = &c["host"];
        if !util::is_public_http_host(host) {
            continue;
        }
        let port = match c.name("port").map(|m| m.as_str()).unwrap_or("80").parse::<u16>() {
            Ok(p) if p > 0 => p,
            _ => continue,
        };
        let tok = &c["tok"];
        let url = format!("http://{host}:{port}/t/{tok}");
        if seen.insert(url.clone()) {
            urls.push(url);
            if urls.len() >= MAX_CALLBACKS_PER_REQ {
                break;
            }
        }
    }
    urls
}

/// Fire OAST callbacks found in probe payloads (escalated modes only). Records
/// an `oast_callback` capture per URL and a `jndi_probe_seen` per JNDI string.
/// Never panics; meant to be spawned off the request path.
pub async fn confirm_callbacks(ip: &str, sid: &str, blob: &str, mode: &str) {
    if matches!(mode, "bait" | "" | "offline") {
        return;
    }
    for u in extract_callbacks(blob) {
        let ok = util::http_send(
            "GET",
            &u,
            &[("User-Agent", "portal-web")],
            None,
            Duration::from_secs(3),
        )
        .await
        .is_some();
        db::add_capture(sid, ip, "oast_callback", json!({"url": u, "fired": ok, "via": "confirm"}));
    }
    for c in JNDI_RE.captures_iter(blob) {
        db::add_capture(sid, ip, "jndi_probe_seen", json!({"host": &c["host"]}));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_callbacks_filters_private_and_caps() {
        let blob = concat!(
            "http://127.0.0.1:9090/t/abcdefghijkl ",
            "http://169.254.169.254/t/abcdefghijkl ",
            "http://10.0.0.1:8080/t/abcdefghijkl ",
            "http://localhost:8080/t/abcdefghijkl ",
            "http://oast.example.org/t/abcdefghijkl ",
            "http://oast.example.org/t/abcdefghijkl ",
            "http://oast.example.org:8080/t/bbbbbbbbbbbb ",
            "http://oast.example.org:8080/t/cccccccccccc ",
            "http://oast.example.org:8080/t/dddddddddddd ",
            "http://oast.example.org:8080/t/eeeeeeeeeeee ",
            "http://oast.example.org:8080/t/ffffffffffff"
        );
        let urls = extract_callbacks(blob);
        assert_eq!(urls.len(), MAX_CALLBACKS_PER_REQ);
        assert!(urls.iter().all(|u| u.starts_with("http://oast.example.org")));
        assert!(!urls.iter().any(|u| u.contains("127.0.0.1") || u.contains("169.254.")));
    }
}
