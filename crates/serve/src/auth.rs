//! The API token and the request gate: Host and Origin first, then the token,
//! compared in constant time.

use crate::http::Request;
use std::fmt;

/// Token bytes: 256 bits.
pub const TOKEN_BYTES: usize = 32;

/// The per-start secret. It is printed once, on the ready line, and nowhere
/// else; `Debug` never shows it.
/// No `PartialEq`: the only comparison is `ct_eq`.
#[derive(Clone)]
pub struct Token([u8; TOKEN_BYTES]);

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(<redacted>)")
    }
}

impl Token {
    /// 32 bytes from the OS generator.
    pub fn generate() -> Result<Token, String> {
        let mut b = [0u8; TOKEN_BYTES];
        getrandom::fill(&mut b).map_err(|e| format!("no OS randomness for the API token: {e}"))?;
        Ok(Token(b))
    }

    #[cfg(test)]
    pub fn from_bytes(b: [u8; TOKEN_BYTES]) -> Token {
        Token(b)
    }

    /// 64 lower-case hex digits: the form on the ready line and in requests.
    pub fn to_hex(&self) -> String {
        let mut s = String::with_capacity(TOKEN_BYTES * 2);
        for b in self.0 {
            s.push(char::from(HEX[usize::from(b >> 4)]));
            s.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
        s
    }

    /// Whether an `Authorization` value is `Bearer <this token>`. The scheme
    /// is case-insensitive (RFC 9110); the token must be its 64 hex digits.
    /// Anything that does not decode is refused before any comparison, and
    /// the comparison itself takes the same time wherever the bytes differ.
    pub fn matches_authorization(&self, value: Option<&str>) -> bool {
        let Some(value) = value else {
            return false;
        };
        let Some((scheme, presented)) = value.split_once(' ') else {
            return false;
        };
        if !scheme.eq_ignore_ascii_case("bearer") {
            return false;
        }
        match decode_hex32(presented) {
            Some(bytes) => ct_eq(&bytes, &self.0),
            None => false,
        }
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

fn hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

/// Exactly 64 lower-case hex digits into 32 bytes.
fn decode_hex32(s: &str) -> Option<[u8; TOKEN_BYTES]> {
    let s = s.as_bytes();
    if s.len() != TOKEN_BYTES * 2 {
        return None;
    }
    let mut out = [0u8; TOKEN_BYTES];
    for (i, pair) in s.chunks_exact(2).enumerate() {
        out[i] = (hex_value(pair[0])? << 4) | hex_value(pair[1])?;
    }
    Some(out)
}

/// Constant-time equality of two tokens: every byte is folded in, whatever
/// the earlier ones were, and `black_box` keeps the optimiser from turning the
/// fold back into an early exit.
pub fn ct_eq(a: &[u8; TOKEN_BYTES], b: &[u8; TOKEN_BYTES]) -> bool {
    let mut diff = 0u8;
    for i in 0..TOKEN_BYTES {
        diff |= std::hint::black_box(a[i] ^ b[i]);
    }
    std::hint::black_box(diff) == 0
}

/// Where the server listens, for the Host check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bound {
    pub port: u16,
    /// Bound on `::1` rather than `127.0.0.1`.
    pub v6: bool,
}

impl Bound {
    /// The `Host` values accepted: the literal address with the port, or
    /// `localhost` with the port (case-insensitive).
    pub fn host_ok(&self, host: &str) -> bool {
        let Some((name, port)) = host.rsplit_once(':') else {
            return false;
        };
        if port != self.port.to_string() {
            return false;
        }
        let literal = if self.v6 { "[::1]" } else { "127.0.0.1" };
        name == literal || name.eq_ignore_ascii_case("localhost")
    }
}

/// Why the gate refused a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// A browser marker (`Origin`, `Sec-Fetch-*`) or a foreign `Host`: 403.
    Forbidden,
    /// No token, or the wrong one: 401.
    Unauthorized,
}

impl Refusal {
    pub fn status(self) -> u16 {
        match self {
            Refusal::Forbidden => 403,
            Refusal::Unauthorized => 401,
        }
    }
}

/// The checks every request passes before routing, in order: no `Origin` and
/// no Fetch Metadata (browsers send one of them on every request), a `Host`
/// naming this server (DNS rebinding), then the token.
pub fn gate(req: &Request, bound: Bound, token: &Token) -> Result<(), Refusal> {
    if req.header("origin").is_some() || req.has_header_prefix("sec-fetch-") {
        return Err(Refusal::Forbidden);
    }
    match req.header("host") {
        Some(h) if bound.host_ok(h) => {}
        _ => return Err(Refusal::Forbidden),
    }
    if token.matches_authorization(req.header("authorization")) {
        Ok(())
    } else {
        Err(Refusal::Unauthorized)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::parse_head;

    const BOUND: Bound = Bound {
        port: 49152,
        v6: false,
    };

    fn token() -> Token {
        let mut b = [0u8; 32];
        for (i, x) in b.iter_mut().enumerate() {
            *x = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        Token::from_bytes(b)
    }

    fn req(fields: &str) -> Request {
        parse_head(format!("GET /v1/health HTTP/1.1\r\n{fields}\r\n").as_bytes()).unwrap()
    }

    fn good_fields(extra: &str) -> String {
        format!(
            "Host: 127.0.0.1:49152\r\nAuthorization: Bearer {}\r\n{extra}",
            token().to_hex()
        )
    }

    #[test]
    fn tokens_are_random_and_redacted() {
        let a = Token::generate().unwrap();
        let b = Token::generate().unwrap();
        assert!(!ct_eq(&a.0, &b.0));
        assert_eq!(a.to_hex().len(), 64);
        assert!(a.to_hex().bytes().all(|c| HEX.contains(&c)));
        assert_eq!(format!("{a:?}"), "Token(<redacted>)");
        assert!(!format!("{a:?}").contains(&a.to_hex()));
    }

    #[test]
    fn hex_round_trips() {
        let t = token();
        assert_eq!(decode_hex32(&t.to_hex()), Some(t.0));
        assert_eq!(decode_hex32(&t.to_hex()[..62]), None);
        assert_eq!(decode_hex32(&format!("{}00", t.to_hex())), None);
        assert_eq!(decode_hex32(&t.to_hex().to_ascii_uppercase()), None);
        assert_eq!(decode_hex32(&"g".repeat(64)), None);
    }

    #[test]
    fn the_right_token_passes() {
        let t = token();
        assert!(t.matches_authorization(Some(&format!("Bearer {}", t.to_hex()))));
        assert!(t.matches_authorization(Some(&format!("bearer {}", t.to_hex()))));
        assert!(t.matches_authorization(Some(&format!("BEARER {}", t.to_hex()))));
    }

    #[test]
    fn a_missing_or_wrong_token_fails() {
        let t = token();
        let hex = t.to_hex();
        assert!(!t.matches_authorization(None));
        assert!(!t.matches_authorization(Some("")));
        assert!(!t.matches_authorization(Some("Bearer")));
        assert!(!t.matches_authorization(Some("Bearer ")));
        assert!(!t.matches_authorization(Some(&hex)));
        assert!(!t.matches_authorization(Some(&format!("Basic {hex}"))));
        assert!(!t.matches_authorization(Some(&format!("Bearer  {hex}"))));
        assert!(!t.matches_authorization(Some(&format!("Bearer {hex} "))));
        assert!(!t.matches_authorization(Some(&format!("Bearer {}", &hex[..63]))));
        assert!(!t.matches_authorization(Some(&format!("Bearer {hex}0"))));
        assert!(!t.matches_authorization(Some(&format!("Bearer {}", "0".repeat(64)))));
        let other = Token::generate().unwrap();
        assert!(!t.matches_authorization(Some(&format!("Bearer {}", other.to_hex()))));
        // One digit off, at every position.
        for i in 0..64 {
            let mut b = hex.clone().into_bytes();
            b[i] = if b[i] == b'0' { b'1' } else { b'0' };
            let off = String::from_utf8(b).unwrap();
            assert!(
                !t.matches_authorization(Some(&format!("Bearer {off}"))),
                "{i}"
            );
        }
    }

    #[test]
    fn ct_eq_compares_every_byte() {
        let a = token().0;
        assert!(ct_eq(&a, &a));
        // A difference anywhere, of any bit, is found: the fold does not stop
        // early, so the first and the last byte count the same.
        for i in 0..TOKEN_BYTES {
            for bit in 0..8 {
                let mut b = a;
                b[i] ^= 1 << bit;
                assert!(!ct_eq(&a, &b), "byte {i} bit {bit}");
            }
        }
        let mut all = a;
        for x in &mut all {
            *x = !*x;
        }
        assert!(!ct_eq(&a, &all));
    }

    #[test]
    fn host_must_name_this_server() {
        assert!(BOUND.host_ok("127.0.0.1:49152"));
        assert!(BOUND.host_ok("localhost:49152"));
        assert!(BOUND.host_ok("LocalHost:49152"));
        for bad in [
            "127.0.0.1",
            "localhost",
            "127.0.0.1:49153",
            "127.0.0.1:049152",
            "127.0.0.1:",
            "127.0.0.2:49152",
            "[::1]:49152",
            "attacker.example:49152",
            "localhost.attacker.example:49152",
            "127.0.0.1.nip.io:49152",
            "0.0.0.0:49152",
            "",
        ] {
            assert!(!BOUND.host_ok(bad), "{bad}");
        }
        let v6 = Bound {
            port: 1234,
            v6: true,
        };
        assert!(v6.host_ok("[::1]:1234"));
        assert!(v6.host_ok("localhost:1234"));
        assert!(!v6.host_ok("127.0.0.1:1234"));
        assert!(!v6.host_ok("::1:1234"));
    }

    #[test]
    fn the_gate_passes_a_good_request() {
        assert_eq!(gate(&req(&good_fields("")), BOUND, &token()), Ok(()));
        let local = format!(
            "Host: localhost:49152\r\nAuthorization: Bearer {}\r\n",
            token().to_hex()
        );
        assert_eq!(gate(&req(&local), BOUND, &token()), Ok(()));
    }

    #[test]
    fn the_gate_refuses_browser_requests_even_with_the_token() {
        for extra in [
            "Origin: http://127.0.0.1:49152\r\n",
            "Origin: null\r\n",
            "Origin: https://attacker.example\r\n",
            "Sec-Fetch-Site: same-origin\r\n",
            "Sec-Fetch-Mode: no-cors\r\n",
            "sec-fetch-dest: image\r\n",
        ] {
            assert_eq!(
                gate(&req(&good_fields(extra)), BOUND, &token()),
                Err(Refusal::Forbidden),
                "{extra}"
            );
        }
    }

    #[test]
    fn the_gate_refuses_a_foreign_or_missing_host_before_the_token() {
        let wrong = format!(
            "Host: attacker.example:49152\r\nAuthorization: Bearer {}\r\n",
            token().to_hex()
        );
        assert_eq!(gate(&req(&wrong), BOUND, &token()), Err(Refusal::Forbidden));
        let none = format!("Authorization: Bearer {}\r\n", token().to_hex());
        assert_eq!(gate(&req(&none), BOUND, &token()), Err(Refusal::Forbidden));
        // A foreign Host without a token is still 403, not 401: the order
        // is fixed.
        assert_eq!(
            gate(&req("Host: attacker.example:49152\r\n"), BOUND, &token()),
            Err(Refusal::Forbidden)
        );
    }

    #[test]
    fn the_gate_refuses_missing_and_wrong_tokens() {
        assert_eq!(
            gate(&req("Host: 127.0.0.1:49152\r\n"), BOUND, &token()),
            Err(Refusal::Unauthorized)
        );
        let wrong = format!(
            "Host: 127.0.0.1:49152\r\nAuthorization: Bearer {}\r\n",
            Token::generate().unwrap().to_hex()
        );
        assert_eq!(
            gate(&req(&wrong), BOUND, &token()),
            Err(Refusal::Unauthorized)
        );
        assert_eq!(Refusal::Unauthorized.status(), 401);
        assert_eq!(Refusal::Forbidden.status(), 403);
    }
}
