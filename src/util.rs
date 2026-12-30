//! Small shared helpers (token/id generation, minimal outbound HTTP).

use std::time::Duration;

use rand::Rng;
use sha1::{Digest, Sha1};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

pub fn sha1_hex(s: &str) -> String {
    let mut h = Sha1::new();
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

/// Cryptographically random lowercase-hex string of `n` chars (n <= 64).
pub fn rand_hex(n: usize) -> String {
    let len = n.min(64);
    let byte_count = len.div_ceil(2);
    let mut bytes = vec![0u8; byte_count];
    rand::rng().fill_bytes(&mut bytes);
    let mut out = hex::encode(bytes);
    out.truncate(len);
    out
}

/// Parse an HTTP authority (`host`, `host:port`, `[::1]`, or `[::1]:port`) into
/// `(host_without_brackets, port, socket_addr)`.
pub(crate) fn split_authority(authority: &str, default_port: u16) -> Option<(String, u16, String)> {
    if authority.is_empty() || authority.contains(['\r', '\n', ' ', '\t']) {
        return None;
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (h, after) = rest.split_once(']')?;
        if h.is_empty() {
            return None;
        }
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().ok()?
        } else if after.is_empty() {
            default_port
        } else {
            return None;
        };
        (h.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return None;
        }
        (h.to_string(), p.parse::<u16>().ok()?)
    } else {
        (authority.to_string(), default_port)
    };
    let sock = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    Some((host, port, sock))
}

pub(crate) fn has_crlf(s: &str) -> bool {
    s.contains(['\r', '\n'])
}

/// Extract the lowercased hostname from an `http://` or `https://` URL (or bare
/// authority), properly stripping userinfo, path/query/fragment, port, and IPv6
/// brackets.
pub fn extract_url_host(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let rest = if let Some(r) = trimmed.get(..7).filter(|s| s.eq_ignore_ascii_case("http://")) {
        let _ = r;
        &trimmed[7..]
    } else if let Some(r) = trimmed.get(..8).filter(|s| s.eq_ignore_ascii_case("https://")) {
        let _ = r;
        &trimmed[8..]
    } else {
        trimmed
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    let (host, _, _) = split_authority(hostport, 80)?;
    Some(host.to_ascii_lowercase())
}

/// Reject loopback, private, link-local, unspecified, multicast, and local-domain
/// hosts so server-side outbound HTTP requests cannot target internal services.
pub fn is_public_http_host(host: &str) -> bool {
    let h = host
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    if h.is_empty()
        || h == "localhost"
        || h == "host.docker.internal"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
    {
        return false;
    }
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return !crate::ipintel::is_private(&ip.to_string())
            && !ip.is_unspecified()
            && !ip.is_multicast();
    }
    true
}

/// Minimal raw-TCP HTTP/1.1 client — **plain `http://` only, no TLS**, the same
/// outbound style as `oob::fire_one` and `ipintel::http_get`. Returns the
/// response status code, or `None` if the URL is not `http://`, the host is
/// unreachable, or no status line arrives within `dur`. `headers` are extra
/// request headers; `body` (if any) is sent with a matching `Content-Length`.
///
/// Used by the defender `notify` webhook and coordination-token
/// `verify_ownership`. An `https://` target is treated as unreachable (`None`),
/// consistent with the rest of the port's TLS-free outbound surface.
pub async fn http_send(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
    dur: Duration,
) -> Option<u16> {
    let after = url.strip_prefix("http://")?;
    let slash = after.find('/').unwrap_or(after.len());
    let authority = &after[..slash];
    let path = if slash < after.len() { &after[slash..] } else { "/" };
    if has_crlf(method) || has_crlf(path) {
        return None;
    }
    let (host, port, addr) = split_authority(authority, 80)?;
    let host_header = if host.contains(':') {
        if port == 80 { format!("[{host}]") } else { format!("[{host}]:{port}") }
    } else if port == 80 {
        host
    } else {
        format!("{host}:{port}")
    };
    let body = body.unwrap_or("").to_string();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n");
    for (k, v) in headers {
        if has_crlf(k) || has_crlf(v) {
            return None;
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if method != "GET" || !body.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    req.push_str(&body);
    let fut = async move {
        let mut s = TcpStream::connect(&addr).await.ok()?;
        s.write_all(req.as_bytes()).await.ok()?;
        let mut buf = vec![0u8; 256];
        let n = s.read(&mut buf).await.ok()?;
        let text = String::from_utf8_lossy(&buf[..n]);
        // Status line: "HTTP/1.1 200 OK".
        text.lines().next()?.split_whitespace().nth(1)?.parse::<u16>().ok()
    };
    timeout(dur, fut).await.ok().flatten()
}

/// Bounded raw-TCP HTTP/1.0 GET returning raw response bytes (plain `http://`
/// only, no TLS). Shared by `ipintel` for geo, Docker, and fingerprint grabs.
pub(crate) async fn http_get_raw(
    host: &str,
    port: u16,
    path: &str,
    user_agent: &str,
    max_bytes: usize,
    dur: Duration,
) -> Option<Vec<u8>> {
    if has_crlf(host) || has_crlf(path) || has_crlf(user_agent) {
        return None;
    }
    let clean_host = host.trim_matches(|c| c == '[' || c == ']');
    let addr = if clean_host.contains(':') {
        format!("[{clean_host}]:{port}")
    } else {
        format!("{clean_host}:{port}")
    };
    let host_hdr = if clean_host.contains(':') {
        format!("[{clean_host}]")
    } else {
        clean_host.to_string()
    };
    let req = format!(
        "GET {path} HTTP/1.0\r\nHost: {host_hdr}\r\nUser-Agent: {user_agent}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    let fut = async move {
        let mut s = TcpStream::connect(&addr).await.ok()?;
        s.write_all(req.as_bytes()).await.ok()?;
        let mut buf: Vec<u8> = Vec::new();
        let mut tmp = [0u8; 2048];
        loop {
            match s.read(&mut tmp).await {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.len() >= max_bytes {
                        buf.truncate(max_bytes);
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        Some(buf)
    };
    timeout(dur, fut).await.ok().flatten()
}

/// Minimal raw-TCP HTTP/1.1 POST returning `(status, body)`. Handles both
/// `Content-Length` / `Connection: close` bodies and `Transfer-Encoding: chunked`.
/// Plain `http://` only (used by `counterbattery mcp` stdio bridge to talk to
/// the local/remote Fire Control HTTP endpoint without adding a TLS/HTTP crate).
pub async fn http_post_json(
    url: &str,
    headers: &[(&str, &str)],
    body: &str,
    dur: Duration,
) -> Result<(u16, String), String> {
    let after = url
        .strip_prefix("http://")
        .ok_or_else(|| "only http:// URLs are supported by the built-in stdio bridge".to_string())?;
    let slash = after.find('/').unwrap_or(after.len());
    let authority = &after[..slash];
    let path = if slash < after.len() { &after[slash..] } else { "/" };
    if has_crlf(path) {
        return Err("invalid request path".to_string());
    }
    let (host, port, addr) = split_authority(authority, 80)
        .ok_or_else(|| format!("invalid URL authority: {authority}"))?;
    let host_header = if host.contains(':') {
        if port == 80 { format!("[{host}]") } else { format!("[{host}]:{port}") }
    } else if port == 80 {
        host
    } else {
        format!("{host}:{port}")
    };
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/json\r\nConnection: close\r\n"
    );
    for (k, v) in headers {
        if has_crlf(k) || has_crlf(v) {
            return Err("invalid header value".to_string());
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    let fut = async move {
        let mut s = TcpStream::connect(&addr)
            .await
            .map_err(|e| format!("connect {addr}: {e}"))?;
        s.write_all(req.as_bytes())
            .await
            .map_err(|e| format!("write {addr}: {e}"))?;
        let mut raw = Vec::new();
        const MAX_RESPONSE_BYTES: u64 = 8 * 1024 * 1024;
        s.take(MAX_RESPONSE_BYTES + 1)
            .read_to_end(&mut raw)
            .await
            .map_err(|e| format!("read {addr}: {e}"))?;
        if raw.len() as u64 > MAX_RESPONSE_BYTES {
            return Err("HTTP response exceeded 8 MiB limit".to_string());
        }
        let (head_bytes, body_bytes) = split_http_head(&raw)
            .ok_or_else(|| "invalid HTTP response".to_string())?;
        let head = String::from_utf8_lossy(head_bytes);
        let mut lines = head.lines();
        let status = lines
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .ok_or_else(|| "missing HTTP status code".to_string())?;
        let chunked = lines.any(|l| {
            let low = l.to_ascii_lowercase();
            low.contains("transfer-encoding:") && low.contains("chunked")
        });
        let decoded = if chunked {
            String::from_utf8_lossy(&decode_chunked_bytes(body_bytes)).into_owned()
        } else {
            String::from_utf8_lossy(body_bytes).into_owned()
        };
        Ok((status, decoded))
    };
    timeout(dur, fut)
        .await
        .map_err(|_| "request timed out".to_string())?
}

fn split_http_head(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some((&raw[..pos], &raw[pos + 4..]));
    }
    if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        return Some((&raw[..pos], &raw[pos + 2..]));
    }
    None
}

pub(crate) fn decode_chunked_bytes(mut rest: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
        let len_line = std::str::from_utf8(&rest[..pos]).unwrap_or("");
        let hex_len = len_line.split(';').next().unwrap_or("").trim();
        let Ok(n) = usize::from_str_radix(hex_len, 16) else {
            break;
        };
        let after = &rest[pos + 2..];
        if n == 0 || after.len() < n {
            break;
        }
        out.extend_from_slice(&after[..n]);
        rest = after[n..].strip_prefix(b"\r\n").unwrap_or(&after[n..]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_authority_handles_ipv4_and_ipv6() {
        assert_eq!(
            split_authority("127.0.0.1:9090", 80),
            Some(("127.0.0.1".into(), 9090, "127.0.0.1:9090".into()))
        );
        assert_eq!(
            split_authority("example.com", 80),
            Some(("example.com".into(), 80, "example.com:80".into()))
        );
        assert_eq!(
            split_authority("[::1]:9090", 80),
            Some(("::1".into(), 9090, "[::1]:9090".into()))
        );
        assert_eq!(
            split_authority("[::1]", 80),
            Some(("::1".into(), 80, "[::1]:80".into()))
        );
        assert_eq!(split_authority("[::1]junk", 80), None);
        assert_eq!(split_authority("bad\r\nhost", 80), None);
    }

    #[test]
    fn decode_chunked_handles_split_utf8() {
        // "é" is [0xC3, 0xA9], split across two 1-byte chunks.
        let raw = b"1\r\n\xc3\r\n1\r\n\xa9\r\n0\r\n\r\n";
        let decoded = decode_chunked_bytes(raw);
        assert_eq!(std::str::from_utf8(&decoded).unwrap(), "é");
    }

    #[test]
    fn rand_hex_has_requested_length_and_varies() {
        let a = rand_hex(16);
        let b = rand_hex(16);
        assert_eq!(a.len(), 16);
        assert_eq!(b.len(), 16);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn extract_url_host_and_public_check_handle_edge_cases() {
        assert_eq!(extract_url_host("http://[::1]:8080/x"), Some("::1".into()));
        assert_eq!(extract_url_host("https://127.0.0.1@evil.example/a"), Some("evil.example".into()));
        assert_eq!(extract_url_host("http://evil.example?a=b"), Some("evil.example".into()));
        assert!(!is_public_http_host("::1"));
        assert!(!is_public_http_host("127.0.0.1"));
        assert!(!is_public_http_host("169.254.169.254"));
        assert!(!is_public_http_host("localhost"));
        assert!(is_public_http_host("evil.example"));
    }
}
