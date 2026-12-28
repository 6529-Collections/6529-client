//! HTTP agents for content sources and pinners.
//!
//! Remote hosts are HTTPS only. Plain HTTP is allowed for loopback only,
//! written as a literal address (`127.0.0.1` or `[::1]`, never `localhost`,
//! which the resolver could point elsewhere) with a numeric port: a local
//! Kubo node, a local gateway, arlocal. The loopback agent follows no
//! redirects, so a local service cannot send a request elsewhere in clear
//! text.

use crate::ContentError;
use std::time::Duration;

/// Whether `url` is plain HTTP to this machine: `127.0.0.1` or `[::1]`
/// literally, with no port or a numeric one.
pub fn is_loopback_http(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        match v6.split_once(']') {
            Some((h, "")) => (h, None),
            Some((h, p)) => match p.strip_prefix(':') {
                Some(p) => (h, Some(p)),
                None => return false,
            },
            None => return false,
        }
    } else {
        match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    let port_ok = port.is_none_or(|p| {
        !p.is_empty()
            && p.len() <= 5
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u32>().is_ok_and(|n| (1..=65535).contains(&n))
    });
    port_ok && (host == "127.0.0.1" || host == "::1")
}

/// A base URL a source or pinner may use: HTTPS, or HTTP on loopback.
pub fn check_base(url: &str) -> Result<String, ContentError> {
    if url.starts_with("https://") || is_loopback_http(url) {
        Ok(url.trim_end_matches('/').to_string())
    } else {
        Err(ContentError::Unsupported(
            "a base URL is https, or http on loopback (127.0.0.1 or [::1])",
        ))
    }
}

/// The two agents: HTTPS for remote hosts, plain HTTP for loopback.
#[derive(Debug, Clone)]
pub struct Agents {
    remote: ureq::Agent,
    local: ureq::Agent,
}

impl Agents {
    pub fn new(user_agent: &str, timeout: Duration) -> Agents {
        let remote: ureq::Agent = ureq::Agent::config_builder()
            .https_only(true)
            .timeout_connect(Some(Duration::from_secs(10).min(timeout)))
            .timeout_global(Some(timeout))
            .max_redirects(3)
            .user_agent(user_agent)
            .build()
            .into();
        let local: ureq::Agent = ureq::Agent::config_builder()
            .timeout_connect(Some(Duration::from_secs(5).min(timeout)))
            .timeout_global(Some(timeout))
            .max_redirects(0)
            .http_status_as_error(true)
            .user_agent(user_agent)
            .build()
            .into();
        Agents { remote, local }
    }

    /// The agent for `url`: loopback HTTP goes to the local agent, anything
    /// else to the HTTPS-only one (which refuses plain HTTP).
    pub fn for_url(&self, url: &str) -> &ureq::Agent {
        if is_loopback_http(url) {
            &self.local
        } else {
            &self.remote
        }
    }
}

/// A `multipart/form-data` body with one file part (Kubo's RPC).
pub(crate) fn multipart_file(field: &str, filename: &str, bytes: &[u8]) -> (String, Vec<u8>) {
    let mut rnd = [0u8; 16];
    // A fixed boundary would also work (the part is length-delimited by the
    // boundary only); a random one cannot occur in the data by accident.
    let _ = getrandom::fill(&mut rnd);
    let boundary = format!("----c6529{}", crate::hex(&rnd));
    let mut body = Vec::with_capacity(bytes.len() + 256);
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"{field}\"; filename=\"{filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(bytes);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_loopback_may_be_plain_http() {
        for ok in [
            "http://127.0.0.1:5001",
            "http://127.0.0.1",
            "http://127.0.0.1:1984/tx",
            "http://[::1]:8080/ipfs/x",
            "http://[::1]",
        ] {
            assert!(is_loopback_http(ok), "{ok}");
            assert!(check_base(ok).is_ok());
        }
        for bad in [
            "http://example.com",
            "http://127.0.0.1.example.com",
            "http://localhost.evil:80",
            // The resolver decides where localhost goes: literal addresses only.
            "http://localhost:1984",
            "http://[::1]:notaport/",
            "http://127.0.0.1:0",
            "http://127.0.0.1:65536",
            "http://127.0.0.1:",
            "http://[::1]x",
            "http://user@127.0.0.1",
            "http://[::2]:80",
            "http://10.0.0.1",
            "ftp://127.0.0.1",
        ] {
            assert!(!is_loopback_http(bad), "{bad}");
            assert!(check_base(bad).is_err());
        }
        assert!(check_base("https://ipfs.6529.io/").is_ok());
    }

    #[test]
    fn multipart_wraps_the_file() {
        let (ct, body) = multipart_file("file", "f", b"abc");
        let boundary = ct.split("boundary=").nth(1).unwrap();
        let text = String::from_utf8(body).unwrap();
        assert!(text.starts_with(&format!("--{boundary}\r\n")));
        assert!(text.contains("\r\n\r\nabc\r\n"));
        assert!(text.ends_with(&format!("--{boundary}--\r\n")));
    }
}
