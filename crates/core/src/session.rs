//! Keeping a signed-in session fresh, as the web does (`session-readiness.ts`,
//! `socketIdentity.ts`, frontend #4740).
//!
//! - **When.** An access token is refreshed once it is an hour old
//!   ([`MAX_TOKEN_AGE_S`]), well before it expires. A failed refresh is
//!   retried with backoff. A refused refresh token ends the session; the
//!   host signs in again.
//! - **How.** `POST /auth/session-refresh` with the desktop session's
//!   rotating refresh token and a request id, so a lost answer can be
//!   recovered ([`SessionKeeper`]).
//! - **Who a token is.** [`identity_key`] is the web's socket identity: the
//!   JWT's `sub` and `role`. A rotated token with the same identity
//!   re-authenticates an open socket in place (`ws::WsTransport::reauthenticate`);
//!   any other token replaces the socket.
//!
//! Claims are read without checking the signature: they only schedule
//! refreshes and compare identities. The server checks every token it is
//! given. Tokens never reach logs or `Debug` output.

use crate::api::{Api, ApiError, Session};
use std::fmt;

/// The web's `PROACTIVE_SESSION_MAX_AGE_SECONDS`.
pub const MAX_TOKEN_AGE_S: i64 = 60 * 60;
/// Retries of a failed refresh: 30 s, doubling, at most 5 minutes.
const RETRY_BASE_S: i64 = 30;
const RETRY_MAX_S: i64 = 5 * 60;

/// The claims this client reads from an access token.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Claims {
    pub sub: Option<String>,
    pub role: Option<String>,
    /// Issued at, Unix seconds.
    pub iat: Option<i64>,
    /// Expires at, Unix seconds.
    pub exp: Option<i64>,
}

fn base64url(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        } as u32)
    };
    let s = s.trim_end_matches('=');
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &c in s.as_bytes() {
        acc = (acc << 6) | val(c)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// The claims of a JWT, or `None` when it cannot be read.
pub fn claims(token: &str) -> Option<Claims> {
    let mut parts = token.split('.');
    let (_, payload) = (parts.next()?, parts.next()?);
    parts.next()?;
    let v: serde_json::Value = serde_json::from_slice(&base64url(payload)?).ok()?;
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_string);
    let n = |k: &str| v.get(k).and_then(|x| x.as_i64());
    Some(Claims {
        sub: s("sub"),
        role: s("role"),
        iat: n("iat"),
        exp: n("exp"),
    })
}

/// The web's `getAuthTokenFingerprint`: length and a 31-polynomial hash.
fn fingerprint(token: &str) -> String {
    let mut hash: u32 = 0;
    for unit in token.encode_utf16() {
        hash = hash.wrapping_mul(31).wrapping_add(u32::from(unit));
    }
    let mut digits = Vec::new();
    let mut h = hash;
    loop {
        let d = (h % 36) as u8;
        digits.push(if d < 10 { b'0' + d } else { b'a' + d - 10 });
        h /= 36;
        if h == 0 {
            break;
        }
    }
    digits.reverse();
    format!(
        "{}:{}",
        token.encode_utf16().count(),
        String::from_utf8(digits).unwrap_or_default()
    )
}

/// Who a socket authenticates as (the web's `getSocketIdentityKey`): a
/// rotated token for the same wallet and role keeps the key; a profile
/// switch, a sign-out or an unreadable token changes it.
pub fn identity_key(token: Option<&str>) -> String {
    let Some(token) = token.filter(|t| !t.is_empty()) else {
        return "anonymous".into();
    };
    match claims(token) {
        Some(Claims {
            sub: Some(sub),
            role,
            ..
        }) if !sub.is_empty() => format!(
            "wallet:{}|role:{}",
            sub.to_lowercase(),
            role.unwrap_or_default().to_lowercase()
        ),
        _ => format!("token:{}", fingerprint(token)),
    }
}

/// The web's `isAuthJwtUsable`: not expired at `now_s`.
pub fn usable(token: &str, now_s: i64) -> bool {
    claims(token)
        .and_then(|c| c.exp)
        .is_some_and(|exp| exp > now_s)
}

/// A UUID v4 for `refresh_request_id`.
fn request_id() -> String {
    let mut b = [0u8; 16];
    let _ = getrandom::fill(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// What a refresh attempt did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refresh {
    /// A new access token (and a rotated refresh token) are in place.
    Renewed,
    /// It failed for now; it is tried again at [`SessionKeeper::due_at`].
    Retry(String),
    /// The refresh token was refused: the session is over.
    Ended,
}

/// A desktop session that renews its access token before it ages out.
pub struct SessionKeeper {
    address: String,
    access_token: String,
    refresh_token: Option<String>,
    max_age_s: i64,
    /// A refresh in progress keeps its id across retries, so a lost answer
    /// is recovered rather than a second rotation attempted.
    pending_request: Option<String>,
    retry_at_s: Option<i64>,
    failures: u32,
    ended: bool,
    pub refreshes: u32,
}

impl fmt::Debug for SessionKeeper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionKeeper")
            .field("address", &self.address)
            .field("refreshes", &self.refreshes)
            .field("ended", &self.ended)
            .finish_non_exhaustive()
    }
}

impl SessionKeeper {
    pub fn new(session: &Session) -> SessionKeeper {
        SessionKeeper {
            address: session.address.clone(),
            access_token: session.access_token.clone(),
            refresh_token: session.native_refresh_token.clone(),
            max_age_s: MAX_TOKEN_AGE_S,
            pending_request: None,
            retry_at_s: None,
            failures: 0,
            ended: false,
            refreshes: 0,
        }
    }

    /// Refreshes after `max_age_s` instead of an hour (tests).
    pub fn with_max_age(mut self, max_age_s: i64) -> SessionKeeper {
        self.max_age_s = max_age_s.max(1);
        self
    }

    pub fn access_token(&self) -> &str {
        &self.access_token
    }

    /// A local refusal check, never a substitute for the live server receipt.
    /// Keep rotations, retries, sign-out and recovery under the session owner.
    pub(crate) fn permits_reader(&self, address: &str, now_s: i64) -> bool {
        !self.ended
            && self.pending_request.is_none()
            && self.refresh_token.as_ref().is_some_and(|v| !v.is_empty())
            && self.address.eq_ignore_ascii_case(address)
            && self.claims().is_some_and(|claims| {
                claims.exp.is_some_and(|exp| exp > now_s)
                    && claims
                        .sub
                        .as_deref()
                        .is_some_and(|v| v.eq_ignore_ascii_case(address))
                    && claims.role.is_none()
            })
    }

    /// The current token's claims.
    pub fn claims(&self) -> Option<Claims> {
        claims(&self.access_token)
    }

    /// When the next refresh is due (Unix seconds): an hour after the token
    /// was issued (or before it expires, if sooner), or the retry time.
    /// `None` when the session cannot be refreshed.
    pub fn due_at(&self) -> Option<i64> {
        if self.ended || self.refresh_token.is_none() {
            return None;
        }
        if let Some(at) = self.retry_at_s {
            return Some(at);
        }
        let c = self.claims()?;
        let by_age = c.iat.map(|iat| iat + self.max_age_s);
        let by_expiry = c.exp.map(|exp| exp - 60);
        match (by_age, by_expiry) {
            (Some(a), Some(e)) => Some(a.min(e)),
            (a, e) => a.or(e),
        }
    }

    /// Refreshes now (`POST /auth/session-refresh`).
    pub fn refresh(&mut self, api: &dyn Api, now_s: i64) -> Refresh {
        let Some(refresh_token) = self.refresh_token.clone() else {
            return Refresh::Ended;
        };
        if self.ended {
            return Refresh::Ended;
        }
        let id = self.pending_request.get_or_insert_with(request_id).clone();
        match api.session_refresh(&self.address, &refresh_token, &id) {
            Ok(s) => {
                self.access_token = s.access_token;
                if s.native_refresh_token.is_some() {
                    self.refresh_token = s.native_refresh_token;
                }
                self.pending_request = None;
                self.retry_at_s = None;
                self.failures = 0;
                self.refreshes += 1;
                Refresh::Renewed
            }
            Err(ApiError::Http { status, .. }) if status == 401 || status == 403 => {
                self.ended = true;
                Refresh::Ended
            }
            Err(e) => {
                let wait = (RETRY_BASE_S << self.failures.min(4)).min(RETRY_MAX_S);
                self.failures += 1;
                self.retry_at_s = Some(now_s + wait);
                Refresh::Retry(e.to_string())
            }
        }
    }
}

/// An unsigned test token with these claims.
#[cfg(test)]
pub(crate) fn test_token(claims: serde_json::Value) -> String {
    tests::token(claims)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An unsigned test token with these claims.
    pub(crate) fn token(claims: serde_json::Value) -> String {
        let enc = |b: &[u8]| {
            const A: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            let mut s = String::new();
            for c in b.chunks(3) {
                let n = c
                    .iter()
                    .enumerate()
                    .fold(0u32, |a, (i, x)| a | (u32::from(*x) << (16 - 8 * i)));
                for i in 0..=c.len() {
                    s.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
                }
            }
            s
        };
        format!(
            "{}.{}.sig",
            enc(br#"{"alg":"HS256","typ":"JWT"}"#),
            enc(claims.to_string().as_bytes())
        )
    }

    #[test]
    fn posting_scope_survives_rotation_but_changes_with_the_account() {
        use crate::api::{Api, Environment, HttpApi};
        let api = HttpApi::new(Environment::Staging, None, "test");
        let anonymous = api.posting_account();
        let signed_in = |wallet: &str, role: &str, iat: i64| {
            api.set_token(Some(token(
                serde_json::json!({"sub":wallet,"role":role,"iat":iat}),
            )));
            api.posting_account()
        };
        let first = signed_in("alice", "r", 1);
        assert_ne!(anonymous, first);
        assert_eq!(first, signed_in("ALICE", "R", 2));
        assert_ne!(first, signed_in("alice", "other", 2));
        assert_ne!(first, signed_in("bob", "r", 2));
    }

    #[test]
    fn identity_is_the_wallet_and_role_as_on_the_web() {
        let a = token(serde_json::json!({"sub": "0xAbC", "role": "R-1", "iat": 1, "exp": 9}));
        let rotated =
            token(serde_json::json!({"sub": "0xabc", "role": "r-1", "iat": 5, "exp": 99}));
        let other_role =
            token(serde_json::json!({"sub": "0xabc", "role": "r-2", "iat": 5, "exp": 99}));
        assert_eq!(identity_key(Some(&a)), "wallet:0xabc|role:r-1");
        assert_eq!(identity_key(Some(&a)), identity_key(Some(&rotated)));
        assert_ne!(identity_key(Some(&a)), identity_key(Some(&other_role)));
        let no_role = token(serde_json::json!({"sub": "0xabc"}));
        assert_eq!(identity_key(Some(&no_role)), "wallet:0xabc|role:");
        assert_eq!(identity_key(None), "anonymous");
        assert_eq!(identity_key(Some("")), "anonymous");
        // An unreadable token is only ever itself (the web's fingerprint).
        assert_eq!(identity_key(Some("not-a-jwt")), "token:9:2xnwm9");
        // UTF-16 units, as JavaScript counts them.
        assert_eq!(fingerprint("é€😀x"), "5:8l6nxu");
        assert_eq!(
            claims(&a).unwrap(),
            Claims {
                sub: Some("0xAbC".into()),
                role: Some("R-1".into()),
                iat: Some(1),
                exp: Some(9),
            }
        );
        assert!(usable(&a, 8) && !usable(&a, 9) && !usable("x.y.z", 0));
    }

    struct Refresher(std::sync::Mutex<Vec<Result<Session, ApiError>>>);

    impl Api for Refresher {
        fn wave_drops(
            &self,
            _: &str,
            _: crate::api::Page,
        ) -> Result<Vec<crate::api::DropRecord>, ApiError> {
            unreachable!()
        }
        fn create_drop(&self, _: &serde_json::Value) -> Result<crate::api::DropRecord, ApiError> {
            unreachable!()
        }
        fn signed_events(&self, _: &str) -> Result<serde_json::Value, ApiError> {
            unreachable!()
        }
        fn session_nonce(&self, _: &str) -> Result<crate::api::Nonce, ApiError> {
            unreachable!()
        }
        fn session_login(
            &self,
            _: &str,
            _: &crate::api::Nonce,
            _: &str,
        ) -> Result<Session, ApiError> {
            unreachable!()
        }
        fn session_refresh(&self, _: &str, _: &str, id: &str) -> Result<Session, ApiError> {
            assert_eq!((id.len(), &id[14..15]), (36, "4"), "a UUID v4");
            self.0.lock().unwrap().remove(0)
        }
    }

    #[test]
    fn reader_refuses_pending_and_ended_without_erasing_recovery() {
        let t = token(serde_json::json!({"sub": "0xabc", "exp": 2000}));
        let mut keeper = SessionKeeper::new(&session(t.clone()));
        let api = Refresher(std::sync::Mutex::new(vec![
            Err(ApiError::Network("down".into())),
            Err(ApiError::Http {
                status: 401,
                body: String::new(),
            }),
        ]));
        assert!(keeper.permits_reader("0xabc", 1000));
        assert!(!keeper.permits_reader("0xdef", 1000));
        assert!(!keeper.permits_reader("0xabc", 2000));
        assert!(matches!(keeper.refresh(&api, 1001), Refresh::Retry(_)));
        assert!(!keeper.permits_reader("0xabc", 1002));
        assert_eq!(keeper.access_token(), t);
        assert_eq!(keeper.refresh(&api, 1031), Refresh::Ended);
        assert!(!keeper.permits_reader("0xabc", 1032));
        assert_eq!(keeper.access_token(), t);
        let proxy = token(serde_json::json!({"sub":"0xabc","role":"other","exp":2000}));
        assert!(!SessionKeeper::new(&session(proxy)).permits_reader("0xabc", 1000));
        let matching = token(serde_json::json!({"sub":"0xabc","role":"reader","exp":2000}));
        assert!(!SessionKeeper::new(&session(matching)).permits_reader("0xabc", 1000));
    }

    fn session(access: String) -> Session {
        Session {
            address: "0xabc".into(),
            access_token: access,
            native_refresh_token: Some("r1".into()),
        }
    }

    #[test]
    fn a_session_renews_an_hour_after_issue_and_backs_off_on_failure() {
        let t1 = token(
            serde_json::json!({"sub": "0xabc", "role": "r", "iat": 1000, "exp": 1000 + 166_400}),
        );
        let t2 = token(
            serde_json::json!({"sub": "0xabc", "role": "r", "iat": 5000, "exp": 5000 + 166_400}),
        );
        let api = Refresher(std::sync::Mutex::new(vec![
            Err(ApiError::Network("down".into())),
            Ok(Session {
                address: "0xabc".into(),
                access_token: t2.clone(),
                native_refresh_token: Some("r2".into()),
            }),
            Err(ApiError::Http {
                status: 401,
                body: String::new(),
            }),
        ]));
        let mut k = SessionKeeper::new(&session(t1));
        assert_eq!(k.due_at(), Some(1000 + MAX_TOKEN_AGE_S));
        assert!(matches!(k.refresh(&api, 4600), Refresh::Retry(_)));
        assert_eq!(k.due_at(), Some(4600 + 30));
        assert_eq!(k.refresh(&api, 4630), Refresh::Renewed);
        assert_eq!(k.access_token(), t2);
        assert_eq!(k.due_at(), Some(5000 + MAX_TOKEN_AGE_S));
        assert_eq!(k.refresh(&api, 8600), Refresh::Ended);
        assert_eq!(k.due_at(), None);
        // A test can shorten the age; expiry still bounds it.
        let short = token(serde_json::json!({"sub": "0xabc", "iat": 100, "exp": 130}));
        let k = SessionKeeper::new(&session(short)).with_max_age(60);
        assert_eq!(k.due_at(), Some(70));
        assert!(!format!("{k:?}").contains("eyJ"));
    }
}
