//! The accepted subset of HTTP/1.1 (docs/serve.md): a strict, bounded parser
//! for one request head, and the response writer. Everything outside the
//! subset is refused, never interpreted.

use std::io::Write;

/// The whole request head, request line and fields, CRLFs included.
pub const MAX_HEAD: usize = 8 * 1024;
/// Header fields per request.
pub const MAX_HEADERS: usize = 32;
/// Bytes in the request target.
pub const MAX_TARGET: usize = 256;
/// Bytes in a method.
const MAX_METHOD: usize = 16;
/// Bytes in a field name.
const MAX_NAME: usize = 64;
/// Fields that may appear at most once.
const SINGLE: [&str; 5] = [
    "host",
    "authorization",
    "origin",
    "content-length",
    "transfer-encoding",
];

/// One parsed request head. Field names are lower case; values are trimmed
/// of surrounding spaces and tabs. `Debug` hides the `Authorization` value.
#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let headers: Vec<(&str, &str)> = self
            .headers
            .iter()
            .map(|(n, v)| {
                let v = if n == "authorization" {
                    "<redacted>"
                } else {
                    v.as_str()
                };
                (n.as_str(), v)
            })
            .collect();
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("target", &self.target)
            .field("headers", &headers)
            .finish()
    }
}

impl Request {
    /// The value of a field (names are matched in lower case).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// Whether any field's name starts with `prefix` (lower case).
    pub fn has_header_prefix(&self, prefix: &str) -> bool {
        self.headers.iter().any(|(n, _)| n.starts_with(prefix))
    }
}

/// Why a head was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Over a size or count limit.
    TooLarge,
    /// Not in the accepted grammar.
    Malformed,
    /// Not `HTTP/1.1`.
    Version,
    /// The request has, or announces, a body.
    Body,
}

impl ParseError {
    /// The status the server answers with.
    pub fn status(self) -> u16 {
        match self {
            ParseError::Version => 505,
            ParseError::TooLarge | ParseError::Malformed | ParseError::Body => 400,
        }
    }
}

/// The length of the head (through the blank line), once `buf` holds all of
/// it.
pub fn head_len(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

/// RFC 9110 `tchar`.
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Parses a complete head, as `head_len` delimits it.
pub fn parse_head(head: &[u8]) -> Result<Request, ParseError> {
    if head.len() > MAX_HEAD {
        return Err(ParseError::TooLarge);
    }
    let text = head
        .strip_suffix(b"\r\n\r\n")
        .ok_or(ParseError::Malformed)?;
    if !text.is_ascii() {
        return Err(ParseError::Malformed);
    }
    let text = std::str::from_utf8(text).map_err(|_| ParseError::Malformed)?;
    let mut lines = text.split("\r\n");
    let (method, target) = parse_request_line(lines.next().unwrap_or(""))?;
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if headers.len() == MAX_HEADERS {
            return Err(ParseError::TooLarge);
        }
        let (name, value) = parse_field(line)?;
        if SINGLE.contains(&name.as_str()) && headers.iter().any(|(n, _)| *n == name) {
            return Err(ParseError::Malformed);
        }
        headers.push((name, value));
    }
    let request = Request {
        method,
        target,
        headers,
    };
    if request.header("transfer-encoding").is_some() {
        return Err(ParseError::Body);
    }
    match request.header("content-length") {
        None | Some("0") => {}
        Some(v) if v.bytes().all(|b| b.is_ascii_digit()) && !v.is_empty() => {
            return Err(ParseError::Body);
        }
        Some(_) => return Err(ParseError::Malformed),
    }
    Ok(request)
}

fn parse_request_line(line: &str) -> Result<(String, String), ParseError> {
    // Any CR or LF left here was not part of a CRLF pair.
    if line.bytes().any(|b| b == b'\r' || b == b'\n') {
        return Err(ParseError::Malformed);
    }
    let mut parts = line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ParseError::Malformed);
    };
    if method.is_empty()
        || method.len() > MAX_METHOD
        || !method.bytes().all(|b| b.is_ascii_uppercase())
    {
        return Err(ParseError::Malformed);
    }
    if target.len() > MAX_TARGET {
        return Err(ParseError::TooLarge);
    }
    if !target.starts_with('/') || !target.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(ParseError::Malformed);
    }
    if version != "HTTP/1.1" {
        return if version.starts_with("HTTP/") {
            Err(ParseError::Version)
        } else {
            Err(ParseError::Malformed)
        };
    }
    Ok((method.to_string(), target.to_string()))
}

fn parse_field(line: &str) -> Result<(String, String), ParseError> {
    let (name, value) = line.split_once(':').ok_or(ParseError::Malformed)?;
    // Obsolete line folding starts with a space or tab, which is not a tchar;
    // so does whitespace before the colon.
    if name.is_empty() || name.len() > MAX_NAME || !name.bytes().all(is_tchar) {
        return Err(ParseError::Malformed);
    }
    if !value
        .bytes()
        .all(|b| b == b'\t' || (b' '..=b'~').contains(&b))
    {
        return Err(ParseError::Malformed);
    }
    Ok((
        name.to_ascii_lowercase(),
        value.trim_matches([' ', '\t']).to_string(),
    ))
}

/// A response: a status, an optional JSON body, and the few fields a refusal
/// may carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub body: Option<String>,
    /// `Allow`, for a 405.
    pub allow: Option<&'static str>,
}

impl Response {
    /// A refusal: no body.
    pub fn empty(status: u16) -> Response {
        Response {
            status,
            body: None,
            allow: None,
        }
    }

    pub fn json(value: &serde_json::Value) -> Response {
        Response {
            status: 200,
            body: Some(value.to_string()),
            allow: None,
        }
    }

    /// The bytes on the wire. Never a CORS header; always `Connection: close`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let reason = match self.status {
            200 => "OK",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            505 => "HTTP Version Not Supported",
            _ => "Error",
        };
        let body = self.body.as_deref().unwrap_or("");
        let mut out = Vec::with_capacity(256 + body.len());
        // Writes to a Vec cannot fail.
        let _ = write!(out, "HTTP/1.1 {} {reason}\r\n", self.status);
        let _ = write!(out, "Content-Length: {}\r\n", body.len());
        if self.body.is_some() {
            out.extend_from_slice(b"Content-Type: application/json\r\n");
        }
        out.extend_from_slice(b"Cache-Control: no-store\r\n");
        out.extend_from_slice(b"X-Content-Type-Options: nosniff\r\n");
        if self.status == 401 {
            out.extend_from_slice(b"WWW-Authenticate: Bearer\r\n");
        }
        if let Some(allow) = self.allow {
            let _ = write!(out, "Allow: {allow}\r\n");
        }
        out.extend_from_slice(b"Connection: close\r\n\r\n");
        out.extend_from_slice(body.as_bytes());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK: &str =
        "GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1:5000\r\nAuthorization: Bearer x\r\n\r\n";

    fn parse(s: &str) -> Result<Request, ParseError> {
        parse_head(s.as_bytes())
    }

    #[test]
    fn a_plain_get_parses() {
        let r = parse(OK).unwrap();
        assert_eq!(r.method, "GET");
        assert_eq!(r.target, "/v1/health");
        assert_eq!(r.header("host"), Some("127.0.0.1:5000"));
        assert_eq!(r.header("authorization"), Some("Bearer x"));
    }

    #[test]
    fn field_names_are_case_insensitive_and_values_trimmed() {
        let r = parse("GET / HTTP/1.1\r\nHOST:\t 127.0.0.1:1 \t\r\nX-A: a  b\r\n\r\n").unwrap();
        assert_eq!(r.header("host"), Some("127.0.0.1:1"));
        assert_eq!(r.header("x-a"), Some("a  b"));
        let r = parse("GET / HTTP/1.1\r\nEmpty:\r\n\r\n").unwrap();
        assert_eq!(r.header("empty"), Some(""));
    }

    #[test]
    fn debug_hides_the_authorization_value() {
        let r = parse(OK).unwrap();
        let shown = format!("{r:?}");
        assert!(
            shown.contains("authorization") && shown.contains("<redacted>"),
            "{shown}"
        );
        assert!(!shown.contains("Bearer"), "{shown}");
        assert!(shown.contains("127.0.0.1:5000"), "{shown}");
    }

    #[test]
    fn head_len_finds_the_blank_line() {
        assert_eq!(head_len(b"GET / HTTP/1.1\r\n"), None);
        assert_eq!(head_len(b"GET / HTTP/1.1\r\n\r\n"), Some(18));
        assert_eq!(head_len(b"GET / HTTP/1.1\r\n\r\nrest"), Some(18));
        assert_eq!(head_len(b"GET / HTTP/1.1\n\n"), None);
    }

    #[test]
    fn the_head_size_is_bounded() {
        let pad = "a".repeat(MAX_HEAD);
        let big = format!("GET / HTTP/1.1\r\nX: {pad}\r\n\r\n");
        assert_eq!(parse(&big), Err(ParseError::TooLarge));
        // Exactly at the limit is fine.
        let base = "GET / HTTP/1.1\r\nX: \r\n\r\n".len();
        let fit = format!(
            "GET / HTTP/1.1\r\nX: {}\r\n\r\n",
            "a".repeat(MAX_HEAD - base)
        );
        assert_eq!(fit.len(), MAX_HEAD);
        assert!(parse(&fit).is_ok());
    }

    #[test]
    fn the_field_count_is_bounded() {
        let fields = |n: usize| {
            let mut s = String::from("GET / HTTP/1.1\r\n");
            for i in 0..n {
                s.push_str(&format!("X-{i}: v\r\n"));
            }
            s + "\r\n"
        };
        assert!(parse(&fields(MAX_HEADERS)).is_ok());
        assert_eq!(parse(&fields(MAX_HEADERS + 1)), Err(ParseError::TooLarge));
    }

    #[test]
    fn the_target_is_bounded_and_visible_ascii() {
        let long = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(MAX_TARGET));
        assert_eq!(parse(&long), Err(ParseError::TooLarge));
        let fit = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(MAX_TARGET - 1));
        assert!(parse(&fit).is_ok());
        assert_eq!(
            parse("GET http://x/ HTTP/1.1\r\n\r\n"),
            Err(ParseError::Malformed)
        );
        assert_eq!(parse("GET * HTTP/1.1\r\n\r\n"), Err(ParseError::Malformed));
        assert_eq!(
            parse("GET /a\tb HTTP/1.1\r\n\r\n"),
            Err(ParseError::Malformed)
        );
    }

    #[test]
    fn the_request_line_is_exact() {
        for bad in [
            "get / HTTP/1.1\r\n\r\n",
            "GET  / HTTP/1.1\r\n\r\n",
            "GET / HTTP/1.1 \r\n\r\n",
            " GET / HTTP/1.1\r\n\r\n",
            "GET /\r\n\r\n",
            "GET / http/1.1\r\n\r\n",
            "GETGETGETGETGETGE / HTTP/1.1\r\n\r\n",
            "\r\n\r\n",
        ] {
            assert_eq!(parse(bad), Err(ParseError::Malformed), "{bad:?}");
        }
        assert_eq!(parse("GET / HTTP/1.0\r\n\r\n"), Err(ParseError::Version));
        assert_eq!(parse("GET / HTTP/2\r\n\r\n"), Err(ParseError::Version));
    }

    #[test]
    fn bare_cr_or_lf_is_refused() {
        for bad in [
            "GET / HTTP/1.1\nHost: a\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\nX: b\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\rX: b\r\n\r\n",
            "GET /\r HTTP/1.1\r\n\r\n",
        ] {
            assert_eq!(parse(bad), Err(ParseError::Malformed), "{bad:?}");
        }
        assert_eq!(
            parse_head(b"GET / HTTP/1.1\r\n\n"),
            Err(ParseError::Malformed)
        );
    }

    #[test]
    fn fields_follow_the_grammar() {
        for bad in [
            "GET / HTTP/1.1\r\nHost : a\r\n\r\n",
            "GET / HTTP/1.1\r\nHost\r\n\r\n",
            "GET / HTTP/1.1\r\n: a\r\n\r\n",
            "GET / HTTP/1.1\r\nX: a\r\n folded\r\n\r\n",
            "GET / HTTP/1.1\r\nX: a\r\n\tfolded\r\n\r\n",
            "GET / HTTP/1.1\r\nX(y): a\r\n\r\n",
            "GET / HTTP/1.1\r\nX: a\x01b\r\n\r\n",
            "GET / HTTP/1.1\r\nX: a\x7fb\r\n\r\n",
        ] {
            assert_eq!(parse(bad), Err(ParseError::Malformed), "{bad:?}");
        }
        let long_name = format!("GET / HTTP/1.1\r\n{}: a\r\n\r\n", "N".repeat(MAX_NAME + 1));
        assert_eq!(parse(&long_name), Err(ParseError::Malformed));
    }

    #[test]
    fn non_ascii_is_refused() {
        assert_eq!(
            parse_head("GET / HTTP/1.1\r\nX: é\r\n\r\n".as_bytes()),
            Err(ParseError::Malformed)
        );
        assert_eq!(
            parse_head(b"GET / HTTP/1.1\r\nX: \xff\r\n\r\n"),
            Err(ParseError::Malformed)
        );
    }

    #[test]
    fn security_fields_appear_at_most_once() {
        for name in ["Host", "Authorization", "Origin", "Content-Length"] {
            let twice = format!("GET / HTTP/1.1\r\n{name}: 0\r\n{name}: 0\r\n\r\n");
            assert_eq!(parse(&twice), Err(ParseError::Malformed), "{name}");
        }
        let twice = "GET / HTTP/1.1\r\nhost: a\r\nHOST: a\r\n\r\n";
        assert_eq!(parse(twice), Err(ParseError::Malformed));
        // Other fields may repeat.
        assert!(parse("GET / HTTP/1.1\r\nAccept: a\r\nAccept: b\r\n\r\n").is_ok());
    }

    #[test]
    fn bodies_are_refused() {
        assert_eq!(
            parse("POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\n"),
            Err(ParseError::Body)
        );
        assert_eq!(
            parse("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"),
            Err(ParseError::Body)
        );
        assert_eq!(
            parse("GET / HTTP/1.1\r\nContent-Length: -1\r\n\r\n"),
            Err(ParseError::Malformed)
        );
        assert_eq!(
            parse("GET / HTTP/1.1\r\nContent-Length: \r\n\r\n"),
            Err(ParseError::Malformed)
        );
        assert!(parse("GET / HTTP/1.1\r\nContent-Length: 0\r\n\r\n").is_ok());
    }

    #[test]
    fn errors_map_to_statuses() {
        assert_eq!(ParseError::Version.status(), 505);
        assert_eq!(ParseError::TooLarge.status(), 400);
        assert_eq!(ParseError::Malformed.status(), 400);
        assert_eq!(ParseError::Body.status(), 400);
    }

    #[test]
    fn responses_carry_no_cors_and_close_the_connection() {
        let ok =
            String::from_utf8(Response::json(&serde_json::json!({"v": 1})).to_bytes()).unwrap();
        assert_eq!(
            ok,
            "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nContent-Type: application/json\r\n\
             Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\
             Connection: close\r\n\r\n{\"v\":1}"
        );
        for status in [400, 401, 403, 404, 405, 505] {
            let mut r = Response::empty(status);
            if status == 405 {
                r.allow = Some("GET");
            }
            let text = String::from_utf8(r.to_bytes()).unwrap();
            assert!(text.starts_with(&format!("HTTP/1.1 {status} ")));
            assert!(text.ends_with("Connection: close\r\n\r\n"), "{text}");
            assert!(text.contains("Content-Length: 0\r\n"));
            assert!(!text.to_ascii_lowercase().contains("access-control"));
            assert!(!text.contains("\r\nContent-Type:"));
        }
        let unauth = String::from_utf8(Response::empty(401).to_bytes()).unwrap();
        assert!(unauth.contains("WWW-Authenticate: Bearer\r\n"));
        let not_allowed = Response {
            allow: Some("GET"),
            ..Response::empty(405)
        };
        assert!(
            String::from_utf8(not_allowed.to_bytes())
                .unwrap()
                .contains("Allow: GET\r\n")
        );
    }
}
