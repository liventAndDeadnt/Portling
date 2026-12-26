use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::Duration;

use crate::model::HttpPeekResult;

const PEEK_TIMEOUT: Duration = Duration::from_millis(150);
const MAX_PEEK_BYTES: usize = 16_384;

/// Performs an on-demand, strictly loopback-only HTTP `GET /` probe against `localhost:<port>`.
/// Never connects to non-loopback addresses. Timeout is 150 ms and response is capped at 16 KB.
pub fn peek_localhost_http(port: u16) -> Result<HttpPeekResult, String> {
    let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));

    let mut stream = TcpStream::connect_timeout(&v4, PEEK_TIMEOUT)
        .or_else(|_| TcpStream::connect_timeout(&v6, PEEK_TIMEOUT))
        .map_err(|e| format!("Connection failed: {}", e))?;

    let _ = stream.set_read_timeout(Some(PEEK_TIMEOUT));
    let _ = stream.set_write_timeout(Some(PEEK_TIMEOUT));

    let req = format!(
        "GET / HTTP/1.1\r\nHost: localhost:{port}\r\nUser-Agent: Portling/0.2\r\nAccept: text/html,*/*;q=0.8\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("Write failed: {}", e))?;

    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    while buf.len() < MAX_PEEK_BYTES {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(MAX_PEEK_BYTES - buf.len());
                buf.extend_from_slice(&chunk[..take]);
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                break;
            }
            Err(_) => break,
        }
    }

    if buf.is_empty() {
        return Err("No HTTP response received".to_string());
    }

    parse_http_response(&buf).ok_or_else(|| "Not an HTTP response".to_string())
}

pub fn parse_http_response(raw: &[u8]) -> Option<HttpPeekResult> {
    let text = String::from_utf8_lossy(raw);
    let first_line = text.lines().next()?.trim();
    if !first_line.starts_with("HTTP/") {
        return None;
    }

    let mut parts = first_line.splitn(3, ' ');
    let _version = parts.next()?;
    let status_code = parts.next()?.parse::<u16>().ok()?;
    let reason = parts.next().unwrap_or("").trim().to_string();

    let title = extract_html_title(&text);

    Some(HttpPeekResult {
        status_code,
        reason,
        title,
    })
}

fn extract_html_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let start_tag = lower.find("<title")?;
    let after_open = lower[start_tag..].find('>')? + start_tag + 1;
    let end_tag = lower[after_open..].find("</title>")? + after_open;
    let raw_title = &html[after_open..end_tag];

    let decoded = raw_title
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'");

    let collapsed = decoded.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        None
    } else if collapsed.len() > 80 {
        Some(format!("{}...", &collapsed[..77]))
    } else {
        Some(collapsed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_status_and_html_title() {
        let sample = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><head><title>  Dashboard &amp; Docs </title></head></html>";
        let parsed = parse_http_response(sample).expect("valid HTTP");
        assert_eq!(parsed.status_code, 200);
        assert_eq!(parsed.reason, "OK");
        assert_eq!(parsed.title.as_deref(), Some("Dashboard & Docs"));
    }

    #[test]
    fn rejects_non_http_banner() {
        assert!(parse_http_response(b"SSH-2.0-OpenSSH_9.6\r\n").is_none());
    }
}
