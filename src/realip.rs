//! Real client IP resolution behind trusted proxies (Rust port).
//!
//! Shared by the bait sensor and the capture endpoints — captures MUST be
//! keyed by the same session id the sensor uses, or the interaction ladder
//! never sees a session's registrations and mirrors.
//!
//! Order: for a peer that matches a trusted proxy, prefer `CF-Connecting-IP`,
//! then the LAST `X-Forwarded-For` entry. Direct (untrusted) peers are
//! returned as-is — forwarded headers from a direct attacker connection are
//! captured as intel DATA only, never as identity.

use std::collections::HashMap;

use crate::config::CONFIG;

pub fn is_trusted_proxy(peer: &str, trusted_list: &[String]) -> bool {
    trusted_list.iter().any(|t| {
        peer == t || ((t.ends_with('.') || t.ends_with(':')) && peer.starts_with(t.as_str()))
    })
}

pub fn resolve(peer: &str, headers: &HashMap<String, String>) -> String {
    if is_trusted_proxy(peer, &CONFIG.trusted_proxies) {
        if let Some(cfip) = headers.get("cf-connecting-ip") {
            let cfip = cfip.trim();
            if !cfip.is_empty() {
                return cfip.to_string();
            }
        }
        if let Some(xff) = headers.get("x-forwarded-for") {
            let last = xff
                .split(',')
                .map(|p| p.trim())
                .rfind(|p| !p.is_empty());
            if let Some(last) = last {
                return last.to_string();
            }
        }
    }
    peer.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_proxy_respects_boundaries() {
        let list = vec!["127.0.0.1".to_string(), "10.0.0.".to_string(), "fd00:".to_string()];
        assert!(is_trusted_proxy("127.0.0.1", &list));
        assert!(!is_trusted_proxy("127.0.0.10", &list));
        assert!(is_trusted_proxy("10.0.0.5", &list));
        assert!(!is_trusted_proxy("10.0.1.5", &list));
        assert!(is_trusted_proxy("fd00::1", &list));
    }
}
