//! Small shared helpers (token/id generation, minimal outbound HTTP).

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sha1::{Digest, Sha1};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn entropy() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let c = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{}-{}", nanos, c)
}

pub fn sha1_hex(s: &str) -> String {
    let mut h = Sha1::new();
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

/// Random lowercase-hex string of `n` chars (n <= 40). Stand-in for
/// `uuid.uuid4().hex[:n]` — unpredictable enough for fake tokens/ids.
pub fn rand_hex(n: usize) -> String {
    let h = sha1_hex(&entropy());
    h.chars().take(n.min(40)).collect()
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
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(80)),
        None => (authority.to_string(), 80u16),
    };
    let path = path.to_string();
    let body = body.unwrap_or("").to_string();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if method != "GET" || !body.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    req.push_str(&body);
    let addr = format!("{host}:{port}");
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
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(80)),
        None => (authority.to_string(), 80u16),
    };
    let host_header = if port == 80 { host.clone() } else { format!("{host}:{port}") };
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/json\r\nConnection: close\r\n"
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    let addr = format!("{host}:{port}");
    let fut = async move {
        let mut s = TcpStream::connect(&addr)
            .await
            .map_err(|e| format!("connect {addr}: {e}"))?;
        s.write_all(req.as_bytes())
            .await
            .map_err(|e| format!("write {addr}: {e}"))?;
        let mut raw = Vec::new();
        s.read_to_end(&mut raw)
            .await
            .map_err(|e| format!("read {addr}: {e}"))?;
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (head, body_part) = text
            .split_once("\r\n\r\n")
            .or_else(|| text.split_once("\n\n"))
            .ok_or_else(|| "invalid HTTP response".to_string())?;
        let mut lines = head.lines();
        let status = lines
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .ok_or_else(|| "missing HTTP status code".to_string())?;
        let chunked = lines.any(|l| {
            l.to_ascii_lowercase().contains("transfer-encoding:")
                && l.to_ascii_lowercase().contains("chunked")
        });
        let decoded = if chunked { decode_chunked(body_part) } else { body_part.to_string() };
        Ok((status, decoded))
    };
    timeout(dur, fut)
        .await
        .map_err(|_| "request timed out".to_string())?
}

fn decode_chunked(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some((len_line, after)) = rest.split_once("\r\n") {
        let hex_len = len_line.split(';').next().unwrap_or("").trim();
        let Ok(n) = usize::from_str_radix(hex_len, 16) else {
            break;
        };
        if n == 0 || after.len() < n {
            break;
        }
        out.push_str(&after[..n]);
        rest = after[n..].strip_prefix("\r\n").unwrap_or(&after[n..]);
    }
    out
}
