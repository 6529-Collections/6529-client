//! Decoding: every request becomes a plain-language [`Summary`] a person
//! could approve, or a refusal. Nothing is signed that was not decoded and
//! allowed; a raw digest, unknown typed data or an unknown message is blind
//! signing and is refused.

use crate::state::GrantRecord;
use client_codec::auth::{Kind as StructuredKind, Structured, parse_siwe, parse_structured};
use client_codec::event::{self, Fields, Kind};
use client_codec::grant::{self, AppGrant, are_canonical_scopes, describe_scopes, fingerprint};
use client_codec::ipc::{Refusal, Summary};
use client_codec::sanctions::List;
use client_codec::time::Utc;
use client_codec::{Address, B32, cjson, eth, hex};

/// Which services this signer may sign for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Environment {
    /// 6529.io and staging; wallet signatures need a verified sanctions list.
    Production,
    /// Staging only. Used before the sanctions trust root exists: without a
    /// list the signer never signs anything that production would accept.
    StagingOnly,
}

/// The allowlists.
#[derive(Clone, Debug)]
pub struct Policy {
    pub environment: Environment,
    /// API audiences of structured sign-in messages.
    pub audiences: Vec<String>,
    /// Web app hosts of SIWE messages.
    pub app_domains: Vec<String>,
    pub chain_id: u64,
    /// A sign-in message may be at most this old or this far ahead.
    pub max_skew_ms: i64,
    /// A sign-in message may be valid for at most this long.
    pub max_login_ttl_ms: i64,
    pub max_refs: usize,
    pub max_body_bytes: usize,
    /// Every wallet or device signature needs a verified sanctions list
    /// (ruling R3: never fail open). Only tests turn this off.
    pub require_sanctions: bool,
    /// The newest verified release may be at most this old (from its
    /// `published_at`); older, nothing is signed until a newer one loads.
    pub max_sanctions_age_ms: i64,
    /// Arweave networks this signer may sign data transactions for. Empty by
    /// default: no real network is allowed until the owner decides who
    /// publishes and pays (P48 MG8). `main.rs` adds `arlocal`, the local
    /// emulator, for a throwaway test key only.
    pub arweave_networks: Vec<String>,
    /// The largest Arweave data a transaction may carry.
    pub max_arweave_bytes: u64,
    /// The largest fee, in winston.
    pub max_arweave_reward: u128,
}

/// Fourteen days: the publisher rebuilds daily and each release says it
/// expires 14 days after publication.
pub const MAX_SANCTIONS_AGE_MS: i64 = 14 * 24 * 60 * 60 * 1000;

impl Policy {
    pub fn new(environment: Environment) -> Policy {
        let (audiences, app_domains) = match environment {
            Environment::Production => (
                vec!["api.6529.io".into(), "api.staging.6529.io".into()],
                grant::APP_GRANT_DOMAINS
                    .iter()
                    .map(|d| (*d).to_string())
                    .collect(),
            ),
            Environment::StagingOnly => (
                vec!["api.staging.6529.io".into()],
                vec!["staging.6529.io".into()],
            ),
        };
        Policy {
            environment,
            audiences,
            app_domains,
            chain_id: 1,
            max_skew_ms: 5 * 60 * 1000,
            max_login_ttl_ms: 10 * 60 * 1000,
            max_refs: 4,
            max_body_bytes: 64 * 1024,
            require_sanctions: true,
            max_sanctions_age_ms: MAX_SANCTIONS_AGE_MS,
            arweave_networks: Vec::new(),
            max_arweave_bytes: 10 * 1024 * 1024,
            // 1 AR: far above any fee for 10 MiB today.
            max_arweave_reward: 1_000_000_000_000,
        }
    }
}

/// Everything decoding needs besides the request.
#[derive(Debug)]
pub struct Context<'a> {
    pub policy: &'a Policy,
    pub wallet: Address,
    pub device_key: B32,
    pub now_ms: i64,
    pub grants: &'a [GrantRecord],
    pub last_claimed_time: u64,
    /// The newest verified sanctions list, if any.
    pub sanctions: Option<&'a List>,
    /// Unix ms of the loaded release's `published_at`.
    pub sanctions_published_ms: Option<i64>,
}

/// A refusal with whatever could be decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub reason: Refusal,
    pub summary: Option<Summary>,
    pub detail: String,
}

fn refuse(reason: Refusal, summary: Option<Summary>, detail: impl Into<String>) -> Refused {
    Refused {
        reason,
        summary,
        detail: detail.into(),
    }
}

fn short(a: &Address) -> String {
    let c = eth::checksum(a);
    format!("{}...{}", &c[..6], &c[38..])
}

fn minute(ms: i64) -> String {
    let t = Utc::from_unix_ms(ms);
    format!("{} {:02}:{:02} UTC", t.date(), t.hour, t.minute)
}

impl Context<'_> {
    /// C50 and R13 section 6.3: check the signer's own wallet before any
    /// signature. Never fail open in production.
    fn check_sanctions(&self, summary: &Summary) -> Result<(), Refused> {
        let as_of = Utc::from_unix_ms(self.now_ms).date();
        match self.sanctions {
            Some(_)
                if self
                    .sanctions_published_ms
                    .is_none_or(|p| self.now_ms - p > self.policy.max_sanctions_age_ms) =>
            {
                Err(refuse(
                    Refusal::StaleSanctionsList,
                    Some(summary.clone()),
                    "The sanctions list on this device is too old, so nothing can be signed until a \
                     newer one is loaded.",
                ))
            }
            Some(list) => {
                let status = list
                    .profile_status(&[eth::lower(&self.wallet)], &as_of)
                    .map_err(|_| refuse(Refusal::Invalid, None, "bad date"))?;
                if status.blocked {
                    return Err(refuse(
                        Refusal::Sanctioned,
                        Some(summary.clone()),
                        "This wallet is on a sanctions list 6529 enforces, so it cannot sign in or act. \
                         If you think this is a mistake, contact support@6529.io.",
                    ));
                }
                Ok(())
            }
            None if !self.policy.require_sanctions => Ok(()),
            None => Err(refuse(
                Refusal::NoSanctionsList,
                Some(summary.clone()),
                "No verified sanctions list has been loaded yet, so nothing can be signed.",
            )),
        }
    }

    fn check_wallet(&self, written: &str, summary: &Summary) -> Result<(), Refused> {
        match eth::parse_address(written) {
            Some(a) if a == self.wallet => Ok(()),
            _ => Err(refuse(
                Refusal::Invalid,
                Some(summary.clone()),
                "the message names another wallet",
            )),
        }
    }
}

/// Decodes a message for `personal_sign`.
pub fn decode_message(message: &str, ctx: &Context<'_>) -> Result<Summary, Refused> {
    if let Some(m) = parse_structured(message) {
        return decode_structured(&m, ctx);
    }
    if message.starts_with("6529 Authentication") || message.starts_with("6529 Action") {
        return Err(refuse(
            Refusal::BlindSigning,
            None,
            "a 6529 structured message that does not parse exactly",
        ));
    }
    if let Some(g) = grant::parse_signin_grant(message) {
        return decode_signin_grant(&g, ctx);
    }
    if let Some(s) = parse_siwe(message) {
        // Every term the signature covers, the free-text statement included.
        let mut lines = Vec::new();
        if let Some(statement) = &s.statement {
            lines.push(format!("\u{201c}{}\u{201d}", visible(statement)));
        }
        lines.push(format!("URI: {}", visible(&s.uri)));
        lines.push(format!("Chain ID: {}", s.chain_id));
        lines.push(format!("Nonce: {}", visible(&s.nonce)));
        lines.push(format!("Issued at: {}", visible(&s.issued_at)));
        for (label, v) in [
            ("Expires", &s.expiration_time),
            ("Not before", &s.not_before),
            ("Request ID", &s.request_id),
        ] {
            if let Some(v) = v {
                lines.push(format!("{label}: {}", visible(v)));
            }
        }
        let summary = Summary {
            title: format!("Sign in to {} as {}", s.domain, s.address),
            lines,
        };
        if !s.resources.is_empty() {
            return Err(refuse(
                Refusal::BlindSigning,
                Some(summary),
                "a sign-in message with unknown resources",
            ));
        }
        if !ctx.policy.app_domains.contains(&s.domain) || s.chain_id != ctx.policy.chain_id {
            return Err(refuse(
                Refusal::NotAllowed,
                Some(summary),
                "a sign-in for a site that is not allowed",
            ));
        }
        if s.uri != format!("https://{}", s.domain)
            && !s.uri.starts_with(&format!("https://{}/", s.domain))
        {
            return Err(refuse(
                Refusal::NotAllowed,
                Some(summary),
                "the URI is not on the signing domain",
            ));
        }
        ctx.check_wallet(&s.address, &summary)?;
        ctx.check_sanctions(&summary)?;
        return Ok(summary);
    }
    Err(refuse(
        Refusal::BlindSigning,
        None,
        "the message is not a format this signer can decode",
    ))
}

fn is_loopback_host(host: &str) -> bool {
    let name = host.rsplit_once(':').map_or(host, |(h, p)| {
        if p.bytes().all(|c| c.is_ascii_digit()) && !p.is_empty() {
            h
        } else {
            host
        }
    });
    matches!(name, "localhost" | "127.0.0.1" | "[::1]")
}

fn decode_structured(m: &Structured, ctx: &Context<'_>) -> Result<Summary, Refused> {
    let session = m
        .session_type
        .clone()
        .unwrap_or_else(|| "unspecified".into());
    let wallet = eth::parse_address(&m.wallet).unwrap_or_default();
    let (issued, expires) = m.times_ms().unwrap_or((0, 0));
    let summary = Summary {
        title: format!("Sign in to 6529 ({}) as {}", m.audience, short(&wallet)),
        lines: vec![
            format!(
                "App: {} session from {}",
                session,
                m.client_origin.as_deref().unwrap_or(&m.domain)
            ),
            format!("Valid until {}", minute(expires)),
            format!("Purpose: {}", m.purpose),
            "No transaction, no gas, no token approvals.".into(),
        ],
    };
    let not_allowed = |why: &str| {
        Err(refuse(
            Refusal::NotAllowed,
            Some(summary.clone()),
            why.to_string(),
        ))
    };
    if m.kind != StructuredKind::Authentication || m.action != "login" {
        return not_allowed("only sign-in is allowed, not other 6529 actions");
    }
    if !ctx.policy.audiences.contains(&m.audience) {
        return not_allowed("the API audience is not allowed");
    }
    if m.chain_id != ctx.policy.chain_id {
        return not_allowed("the chain is not allowed");
    }
    // Desktop and native sessions only; the domain and origin must be this
    // machine's loopback app, as the backend requires for desktop.
    match m.session_type.as_deref() {
        Some("desktop") => {
            let origin_ok = m.client_origin.as_deref().is_some_and(|o| {
                o.strip_prefix("http://")
                    .is_some_and(|h| h.eq_ignore_ascii_case(&m.domain) && is_loopback_host(h))
            });
            if !is_loopback_host(&m.domain) || !origin_ok {
                return not_allowed("a desktop sign-in must come from this machine's loopback app");
            }
        }
        Some("native") => {}
        _ => return not_allowed("only desktop and native sessions are allowed"),
    }
    if m.payload_hash.is_some() {
        return not_allowed("a sign-in carries no payload");
    }
    if (issued - ctx.now_ms).abs() > ctx.policy.max_skew_ms
        || expires <= ctx.now_ms
        || expires - issued > ctx.policy.max_login_ttl_ms
    {
        return Err(refuse(
            Refusal::Invalid,
            Some(summary),
            "the sign-in message is stale or too long-lived",
        ));
    }
    ctx.check_wallet(&m.wallet, &summary)?;
    ctx.check_sanctions(&summary)?;
    Ok(summary)
}

fn decode_signin_grant(g: &grant::SigninGrant, ctx: &Context<'_>) -> Result<Summary, Refused> {
    let summary = Summary {
        title: format!(
            "Sign in to {} and turn on signed messages on this device",
            g.domain
        ),
        lines: vec![
            format!("Wallet: {}", g.address),
            format!(
                "Device key {} may sign your {}",
                fingerprint(&g.terms.device_key),
                describe_scopes(&g.terms.scopes)
            ),
            format!(
                "Until {}",
                minute(g.terms.expires_at_seconds.saturating_mul(1000))
            ),
            "It can't move funds, change your handle, add devices or act as an admin.".into(),
        ],
    };
    if !ctx.policy.app_domains.contains(&g.domain) || g.chain_id != ctx.policy.chain_id {
        return Err(refuse(
            Refusal::NotAllowed,
            Some(summary),
            "a grant for a site that is not allowed",
        ));
    }
    if g.terms.device_key != ctx.device_key || g.mls.is_some() {
        // Never grant a key this device does not hold (grant-message.ts).
        return Err(refuse(
            Refusal::Invalid,
            Some(summary),
            "the grant names a key this device does not hold",
        ));
    }
    let expires_ms = g.terms.expires_at_seconds.saturating_mul(1000);
    if expires_ms <= ctx.now_ms || expires_ms > ctx.now_ms + grant::MAX_GRANT_TTL_SECONDS * 1000 {
        return Err(refuse(
            Refusal::Invalid,
            Some(summary),
            "the grant's expiry is not sane",
        ));
    }
    ctx.check_wallet(&g.address, &summary)?;
    ctx.check_sanctions(&summary)?;
    Ok(summary)
}

/// The suite of a version-1 grant: 0x004F, X-Wing with AES-128-GCM.
const MLS_CIPHERSUITE: u16 = 0x004f;
/// The suites this signer words in a version-2 grant (D172): 0x004F and
/// 0x004E. It refuses to grant an encryption key for a suite it does not
/// know.
const KNOWN_CIPHERSUITES: [u16; 2] = [0x004e, 0x004f];

fn suite_name(s: u16) -> String {
    match s {
        0x004f => "0x004F (X-Wing, AES-128-GCM)".into(),
        0x004e => "0x004E (X-Wing, AES-256-GCM)".into(),
        other => format!("{other:#06x}"),
    }
}

/// A wallet's revocation of one of this signer's grants: decoded to plain
/// language, refused for a grant this signer did not issue for this wallet
/// and device key.
pub fn decode_grant_revocation(
    grant_id: &str,
    seq_cutoff: u64,
    revoked_at_ms: u64,
    issued: &[(String, String)],
    ctx: &Context<'_>,
) -> Result<(Summary, client_codec::grant::Revocation), Refused> {
    let Some(id) = crate::hex_key(grant_id) else {
        return Err(refuse(
            Refusal::Invalid,
            None,
            "the grant id is not 32 bytes of hex",
        ));
    };
    let ours = hex::encode_0x(&id);
    let wallet = hex::encode_0x(&ctx.wallet);
    if !issued
        .iter()
        .any(|(g, w)| g.eq_ignore_ascii_case(&ours) && w.eq_ignore_ascii_case(&wallet))
    {
        return Err(refuse(
            Refusal::NotAllowed,
            None,
            "only a grant this signer issued for this wallet can be revoked here",
        ));
    }
    if i64::try_from(revoked_at_ms).unwrap_or(i64::MAX) > ctx.now_ms.saturating_add(10 * 60 * 1000)
    {
        return Err(refuse(
            Refusal::Invalid,
            None,
            "the revocation time is in the future",
        ));
    }
    let r = client_codec::grant::Revocation {
        grant_id: id,
        seq_cutoff,
        revoked_at_ms,
    };
    let summary = Summary {
        title: "Revoke a device's signing grant".into(),
        lines: vec![
            format!("Wallet: {}", eth::checksum(&ctx.wallet)),
            format!("Grant {}", fingerprint(&id)),
            format!(
                "Relays and clients stop accepting its events after sequence {seq_cutoff} or after {}",
                minute(i64::try_from(revoked_at_ms).unwrap_or(i64::MAX))
            ),
            "Events it signed before stay. No transaction, no gas, no token approvals.".into(),
        ],
    };
    Ok((summary, r))
}

/// Builds and decodes an app device grant for the signer's own device key,
/// and, when `mls_device_key` is given, for that end-to-end encryption key
/// too (the combined grant the core's MLS device enrolls with). The core
/// holds that key; the signer words it and signs nothing else. With
/// `mls_ciphersuites` the grant is version 2 on that set (D172); without, it
/// is version 1 on 0x004F.
pub fn decode_app_grant(
    scopes: &[String],
    mls_device_key: Option<&str>,
    mls_ciphersuites: Option<&[u16]>,
    ctx: &Context<'_>,
) -> Result<(Summary, AppGrant), Refused> {
    let key = match mls_device_key {
        None => None,
        Some(k) => match crate::hex_key(k) {
            Some(key) => Some(key),
            None => {
                return Err(refuse(
                    Refusal::Invalid,
                    None,
                    "the encryption key is not 32 bytes of hex",
                ));
            }
        },
    };
    if let Some(suites) = mls_ciphersuites {
        let known = suites.iter().all(|s| KNOWN_CIPHERSUITES.contains(s));
        if key.is_none() || !grant::is_canonical_suites(suites) || !known {
            return Err(refuse(
                Refusal::Invalid,
                None,
                "the encryption suites must be a sorted set of known suites, with a key",
            ));
        }
    }
    let now = ctx.now_ms / 1000;
    let g = match mls_ciphersuites {
        None => AppGrant::new_desktop(
            ctx.wallet,
            ctx.device_key,
            scopes.to_vec(),
            key.map(|k| (k, MLS_CIPHERSUITE)),
            now,
        ),
        Some(suites) => AppGrant::new_desktop_v2(
            ctx.wallet,
            ctx.device_key,
            scopes.to_vec(),
            key.map(|k| (k, suites.to_vec())),
            now,
        ),
    };
    let mls = g.mls.clone();
    let mut lines = vec![
        format!("Wallet: {}", eth::checksum(&ctx.wallet)),
        format!(
            "Device key {} may sign your {}",
            fingerprint(&ctx.device_key),
            describe_scopes(scopes)
        ),
    ];
    if let Some((k, suites)) = &mls {
        lines.push(format!(
            "Encrypted messages key {} may send and read your end-to-end encrypted messages",
            fingerprint(k)
        ));
        let names: Vec<String> = suites.iter().map(|s| suite_name(*s)).collect();
        lines.push(format!("Encryption suites: {}", names.join(", ")));
    }
    lines.push(format!(
        "Until {}",
        minute(g.expires_at_seconds.saturating_mul(1000))
    ));
    lines.push(g.statement());
    let summary = Summary {
        title: if mls.is_some() {
            "Turn on signed and encrypted messages on this device".into()
        } else {
            "Turn on signed messages on this device".into()
        },
        lines,
    };
    if !are_canonical_scopes(scopes) || scopes.iter().any(|s| s == "vote") {
        // Votes stay out of device grants until the voting scope is decided (NC6).
        return Err(refuse(
            Refusal::NotAllowed,
            Some(summary),
            "scopes must be canonical, include post, and exclude vote",
        ));
    }
    if !g.is_valid() {
        return Err(refuse(
            Refusal::Invalid,
            Some(summary),
            "the grant terms are not valid",
        ));
    }
    ctx.check_sanctions(&summary)?;
    Ok((summary, g))
}

/// An event request before the signer assigns its sequence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventRequest {
    pub kind: u16,
    pub wave: String,
    pub auth_ref: String,
    pub refs: Vec<String>,
    pub anchor: u64,
    pub claimed_time: u64,
    pub body: Option<String>,
}

fn is_id(s: &str) -> bool {
    // 6529 wave and drop ids are lower-case UUIDs.
    s.len() == 36
        && s.bytes().enumerate().all(|(i, c)| {
            if [8, 13, 18, 23].contains(&i) {
                c == b'-'
            } else {
                c.is_ascii_digit() || (b'a'..=b'f').contains(&c)
            }
        })
}

/// Text for a summary line: everything shown, control characters escaped
/// (so a newline or a direction override cannot hide or reorder anything).
fn visible(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control()
            || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

/// The fields a post (create) and an edit (update) body may carry: the
/// web's `ApiCreateDropRequest` and `ApiUpdateDropRequest` without
/// `device_signature`. Anything else is refused.
const POST_FIELDS: &[&str] = &[
    "client_drop_id",
    "drop_type",
    "hide_link_preview",
    "is_additional_action_promised",
    "is_safe_signature",
    "mentioned_groups",
    "mentioned_users",
    "mentioned_waves",
    "metadata",
    "parts",
    "referenced_nfts",
    "reply_to",
    "signature",
    "signature_message",
    "signer_address",
    "title",
    "wave_id",
];
const EDIT_FIELDS: &[&str] = &[
    "is_safe_signature",
    "mentioned_users",
    "mentioned_waves",
    "metadata",
    "parts",
    "referenced_nfts",
    "signature",
    "signature_message",
    "signer_address",
    "title",
];

type Obj = serde_json::Map<String, serde_json::Value>;

/// An object whose keys are all in `allowed`.
fn object<'a>(v: &'a serde_json::Value, allowed: &[&str], what: &str) -> Result<&'a Obj, Refused> {
    let o = v
        .as_object()
        .ok_or_else(|| bad(format!("{what} is not an object")))?;
    match o.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(k) => Err(refuse(
            Refusal::BlindSigning,
            None,
            format!("{what} has a field this signer cannot decode: {k}"),
        )),
        None => Ok(o),
    }
}

/// A body this signer refuses as malformed.
fn bad(why: impl Into<String>) -> Refused {
    refuse(Refusal::Invalid, None, why)
}

/// An optional array (absent or null reads as empty).
fn array<'a>(o: &'a Obj, key: &str) -> Result<&'a [serde_json::Value], Refused> {
    match o.get(key) {
        None | Some(serde_json::Value::Null) => Ok(&[]),
        Some(serde_json::Value::Array(a)) => Ok(a),
        Some(_) => Err(bad(format!("{key} is not a list"))),
    }
}

fn string<'a>(o: &'a Obj, key: &str, what: &str) -> Result<&'a str, Refused> {
    o.get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| bad(format!("{what} has no {key}")))
}

/// `{drop_id, drop_part_id}`: a 6529 drop id and a part number.
fn drop_part(v: &serde_json::Value, what: &str) -> Result<(String, u64), Refused> {
    let o = object(v, &["drop_id", "drop_part_id"], what)?;
    let id = string(o, "drop_id", what)?;
    let part = o
        .get("drop_part_id")
        .and_then(|p| p.as_u64())
        .ok_or_else(|| bad(format!("{what} has no part number")))?;
    if !is_id(id) {
        return Err(bad(format!("{what} does not name a 6529 drop")));
    }
    Ok((id.to_string(), part))
}

/// Every field of a post or edit body, decoded into summary lines. The
/// signature commits to the whole body, so each field is shown in full, and
/// a field this signer cannot show is refused rather than passed through.
fn drop_body_lines(
    kind: Kind,
    b: &serde_json::Value,
    r: &EventRequest,
) -> Result<Vec<String>, Refused> {
    let post = kind == Kind::Post;
    let o = object(b, if post { POST_FIELDS } else { EDIT_FIELDS }, "the body")?;
    let mut lines = Vec::new();
    if post {
        if o.get("wave_id").and_then(|w| w.as_str()) != Some(r.wave.as_str()) {
            return Err(bad("the body is not for this wave"));
        }
        match o.get("reply_to").filter(|v| !v.is_null()) {
            None if r.refs.is_empty() => {}
            None => {
                return Err(bad(
                    "the event references a drop the body does not reply to",
                ));
            }
            Some(v) => {
                let (id, part) = drop_part(v, "the reply")?;
                if r.refs.as_slice() != [id.clone()] {
                    return Err(bad("the reply does not match the event's reference"));
                }
                lines.push(format!("In reply to drop {id}, part {part}"));
            }
        }
        match o.get("drop_type").map(|t| t.as_str()) {
            None | Some(Some("CHAT")) => {}
            Some(Some("PARTICIPATORY")) => lines.push("Type: participatory drop".into()),
            Some(_) => return Err(bad("a drop type this signer does not sign")),
        }
        if let Some(id) = o.get("client_drop_id") {
            let id = id
                .as_str()
                .filter(|s| is_id(s))
                .ok_or_else(|| bad("the client id is not a UUID"))?;
            lines.push(format!("Client id {id}"));
        }
        for g in array(o, "mentioned_groups")? {
            match g.as_str() {
                Some(g @ ("ALL" | "CONTRIBUTORS" | "ADMINS" | "DEVS_6529")) => {
                    lines.push(format!("Mentions the group {g}"));
                }
                _ => return Err(bad("an unknown group mention")),
            }
        }
        for (key, line) in [
            ("hide_link_preview", "Link previews hidden"),
            (
                "is_additional_action_promised",
                "Promises an additional action",
            ),
        ] {
            match o.get(key) {
                None | Some(serde_json::Value::Bool(false)) => {}
                Some(serde_json::Value::Bool(true)) => lines.push(line.into()),
                Some(_) => return Err(bad(format!("{key} is not true or false"))),
            }
        }
    } else if r.refs.len() != 1 {
        // The web's edit names the edited drop as its only reference.
        return Err(bad("an edit references exactly the drop it edits"));
    }
    // A wallet signature belongs to wallet-signed drops, not to a body this
    // device signs.
    for key in ["signature", "signature_message", "signer_address"] {
        if !o.get(key).is_none_or(serde_json::Value::is_null) {
            return Err(bad(format!(
                "the body carries a wallet signature field ({key})"
            )));
        }
    }
    if !o
        .get("is_safe_signature")
        .is_none_or(|v| v == &serde_json::Value::Bool(false))
    {
        return Err(bad(
            "the body carries a wallet signature field (is_safe_signature)",
        ));
    }
    match o.get("title") {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::String(t)) => {
            lines.push(format!("Title: \u{201c}{}\u{201d}", visible(t)))
        }
        Some(_) => return Err(bad("the title is not text")),
    }
    let parts = array(o, "parts")?;
    if parts.is_empty() {
        return Err(bad("the body has no parts"));
    }
    let n = parts.len();
    for (i, p) in parts.iter().enumerate() {
        let what = format!("part {}", i + 1);
        let label = if n == 1 {
            String::new()
        } else {
            format!("Part {}: ", i + 1)
        };
        let po = object(
            p,
            &["attachments", "content", "media", "quoted_drop"],
            &what,
        )?;
        match po.get("content") {
            None | Some(serde_json::Value::Null) => {}
            Some(serde_json::Value::String(t)) => {
                lines.push(format!("{label}\u{201c}{}\u{201d}", visible(t)));
            }
            Some(_) => return Err(bad(format!("{what}: the content is not text"))),
        }
        if let Some(q) = po.get("quoted_drop").filter(|q| !q.is_null()) {
            let (id, part) = drop_part(q, &what)?;
            lines.push(format!("{label}quotes drop {id}, part {part}"));
        }
        for m in array(po, "media")? {
            let mo = object(m, &["media_upload_id", "mime_type", "url"], &what)?;
            let url = string(mo, "url", &what)?;
            let mime = string(mo, "mime_type", &what)?;
            lines.push(format!("{label}media {} {}", visible(mime), visible(url)));
        }
        if !array(po, "attachments")?.is_empty() {
            return Err(refuse(
                Refusal::BlindSigning,
                None,
                format!("{what}: attachments are not decoded by this signer yet"),
            ));
        }
    }
    for x in array(o, "referenced_nfts")? {
        let xo = object(x, &["contract", "name", "token"], "a referenced NFT")?;
        lines.push(format!(
            "References the NFT {} ({} #{})",
            visible(string(xo, "name", "a referenced NFT")?),
            visible(string(xo, "contract", "a referenced NFT")?),
            visible(string(xo, "token", "a referenced NFT")?)
        ));
    }
    for x in array(o, "mentioned_users")? {
        let what = "a mentioned user";
        let xo = object(
            x,
            &[
                "current_handle",
                "handle_in_content",
                "mentioned_profile_id",
            ],
            what,
        )?;
        lines.push(format!(
            "Mentions @{} (profile {})",
            visible(string(xo, "handle_in_content", what)?),
            visible(string(xo, "mentioned_profile_id", what)?)
        ));
    }
    for x in array(o, "mentioned_waves")? {
        let what = "a mentioned wave";
        let xo = object(x, &["wave_id", "wave_name_in_content"], what)?;
        lines.push(format!(
            "Mentions the wave {} ({})",
            visible(string(xo, "wave_name_in_content", what)?),
            visible(string(xo, "wave_id", what)?)
        ));
    }
    for x in array(o, "metadata")? {
        let what = "a metadata entry";
        let xo = object(x, &["data_key", "data_value"], what)?;
        lines.push(format!(
            "Metadata {} = {}",
            visible(string(xo, "data_key", what)?),
            visible(string(xo, "data_value", what)?)
        ));
    }
    Ok(lines)
}

/// Decodes an event request into its summary and fields (with `seq` 0, set
/// by the caller after reserving it).
pub fn decode_event(r: &EventRequest, ctx: &Context<'_>) -> Result<(Summary, Fields), Refused> {
    let kind = Kind::from_u16(r.kind)
        .ok_or_else(|| refuse(Refusal::NotAllowed, None, "unknown event kind"))?;
    let body_value = match &r.body {
        Some(b) if b.len() > ctx.policy.max_body_bytes => {
            return Err(refuse(Refusal::NotAllowed, None, "the body is too large"));
        }
        Some(b) if !cjson::is_canonical(b, cjson::Mode::Js) => {
            return Err(refuse(
                Refusal::Invalid,
                None,
                "the body is not canonical JSON",
            ));
        }
        Some(b) => Some(
            serde_json::from_str::<serde_json::Value>(b)
                .map_err(|_| refuse(Refusal::Invalid, None, "body"))?,
        ),
        None => None,
    };
    // The shape of the event before its body: the body's decoding checks the
    // references against these.
    if !is_id(&r.wave) || r.refs.len() > ctx.policy.max_refs || !r.refs.iter().all(|x| is_id(x)) {
        return Err(refuse(
            Refusal::NotAllowed,
            None,
            "wave and refs must be 6529 ids, at most four refs",
        ));
    }
    let target = r.refs.first().cloned().unwrap_or_default();
    let (title, mut lines) = match (kind, &body_value) {
        (Kind::Post | Kind::Edit, Some(b)) => {
            let title = if kind == Kind::Edit {
                format!("Edit drop {target} in wave {}", r.wave)
            } else if r.refs.is_empty() {
                format!("Post in wave {}", r.wave)
            } else {
                format!("Reply in wave {}", r.wave)
            };
            (title, drop_body_lines(kind, b, r)?)
        }
        (Kind::React, Some(b)) => {
            let o = object(b, &["on", "reaction"], "the reaction")?;
            let title = match (o.get("on").and_then(|v| v.as_bool()), o.get("reaction")) {
                (Some(true), Some(serde_json::Value::String(reaction))) => {
                    format!("React {} to drop {target}", visible(reaction))
                }
                (Some(false), None) => format!("Remove your reaction from drop {target}"),
                _ => return Err(bad("the reaction body does not decode")),
            };
            (title, vec![])
        }
        (Kind::Tombstone, None) => (format!("Delete drop {target}"), vec![]),
        _ => {
            return Err(refuse(
                Refusal::Invalid,
                None,
                "the body does not fit the event kind",
            ));
        }
    };
    lines.push(format!("Signed by this device for {}", short(&ctx.wallet)));
    let summary = Summary { title, lines };
    let bad =
        |reason: Refusal, why: &str| Err(refuse(reason, Some(summary.clone()), why.to_string()));

    if r.anchor != 0 {
        return bad(
            Refusal::NotAllowed,
            "interim events carry anchor 0 until the chain exists",
        );
    }
    let skew = ctx.policy.max_skew_ms as u64;
    let now = ctx.now_ms as u64;
    // Saturating: a claimed time near u64::MAX must be refused, not overflow.
    if r.claimed_time.saturating_add(skew) < now
        || r.claimed_time > now.saturating_add(skew)
        || r.claimed_time < ctx.last_claimed_time
    {
        return bad(
            Refusal::Invalid,
            "the claimed time is off the clock or goes backwards",
        );
    }
    let auth_ref = hex::decode_fixed::<32>(&r.auth_ref);
    let grant = ctx
        .grants
        .iter()
        .find(|g| Some(g.id.to_ascii_lowercase()) == auth_ref.map(|a| hex::encode_0x(&a)));
    match grant {
        None => return bad(Refusal::NotAllowed, "no grant of this signer has that id"),
        // Made for these keys only: after a key reset an old grant must not
        // authorize the new wallet or device key.
        Some(g) if !g.binds(&ctx.wallet, &ctx.device_key) => {
            return bad(
                Refusal::NotAllowed,
                "the grant was not made by this wallet for this device key",
            );
        }
        Some(g) if g.expires_at_seconds.saturating_mul(1000) <= ctx.now_ms => {
            return bad(Refusal::NotAllowed, "the grant has expired");
        }
        Some(g) if !g.scopes.iter().any(|s| s == kind.scope()) => {
            return bad(
                Refusal::NotAllowed,
                "the grant does not cover this kind of write",
            );
        }
        Some(_) => {}
    }
    ctx.check_sanctions(&summary)?;
    let (body_hash, body_size) = event::body_commitment(r.body.as_deref());
    let fields = Fields {
        kind: r.kind,
        kind_version: event::KIND_VERSION,
        wave: r.wave.clone(),
        author: ctx.wallet,
        key_type: event::ED25519_KEY_TYPE,
        device_key: ctx.device_key,
        auth_ref: auth_ref.unwrap_or_default(),
        seq: 0,
        anchor: 0,
        claimed_time: r.claimed_time,
        refs: r.refs.clone(),
        body_hash,
        body_size,
    };
    Ok((summary, fields))
}

/// An Arweave format-2 data transaction, decoded into words and checked
/// against the policy. The signer recomputes the signature data itself from
/// these fields; it never signs a hash it was handed.
pub fn decode_arweave(
    policy: &Policy,
    key_owner: &[u8],
    network: &str,
    tx_json: &str,
) -> Result<(Summary, client_codec::arweave::DataTx), Refused> {
    use client_codec::arweave::{DataTx, address_of, b64url_encode, winston_to_ar};
    let v: serde_json::Value = serde_json::from_str(tx_json)
        .map_err(|_| refuse_blind("an Arweave transaction that is not JSON"))?;
    let tx = DataTx::from_json(&v).map_err(|why| {
        refuse(
            Refusal::BlindSigning,
            None,
            format!("an Arweave transaction this signer cannot decode ({why})"),
        )
    })?;
    let size: u64 = tx
        .data_size
        .parse()
        .map_err(|_| refuse(Refusal::Invalid, None, "data_size is out of range"))?;
    // Every tag must be text a person can read; anything else is blind.
    let mut tags = Vec::with_capacity(tx.tags.len());
    for (n, val) in &tx.tags {
        match (std::str::from_utf8(n), std::str::from_utf8(val)) {
            (Ok(n), Ok(val)) if n.len() <= 128 && val.len() <= 1024 => {
                tags.push(format!("Tag {n}: {val}"));
            }
            _ => return Err(refuse_blind("an Arweave tag that is not short text")),
        }
    }
    let mut lines = vec![format!("From {}", address_of(&tx.owner))];
    lines.push(format!(
        "Fee {} AR ({} winston)",
        winston_to_ar(&tx.reward),
        tx.reward
    ));
    lines.push(if tx.data_root.is_empty() {
        "No data".into()
    } else {
        format!("Data root {}", b64url_encode(&tx.data_root))
    });
    lines.push(format!("Anchor {}", b64url_encode(&tx.last_tx)));
    lines.extend(tags);
    let summary = Summary {
        title: format!("Publish {size} bytes to Arweave ({network})"),
        lines,
    };
    let with = |reason: Refusal, why: &str| refuse(reason, Some(summary.clone()), why.to_string());
    if !policy.arweave_networks.iter().any(|n| n == network) {
        return Err(with(
            Refusal::NotAllowed,
            "this Arweave network is not allowed (none is until the owner decides who publishes and pays)",
        ));
    }
    if tx.owner != key_owner {
        return Err(with(
            Refusal::Invalid,
            "the transaction's owner is not this signer's Arweave key",
        ));
    }
    if !tx.target.is_empty() || tx.quantity != "0" {
        return Err(with(
            Refusal::NotAllowed,
            "a transfer of AR: only data transactions are allowed",
        ));
    }
    if size > policy.max_arweave_bytes || tx.tags.len() > 32 {
        return Err(with(
            Refusal::NotAllowed,
            "more data or tags than the policy allows",
        ));
    }
    let root_fits = if size == 0 {
        tx.data_root.is_empty()
    } else {
        tx.data_root.len() == 32
    };
    if !root_fits {
        return Err(with(Refusal::Invalid, "data_root does not fit data_size"));
    }
    if !matches!(tx.last_tx.len(), 0 | 32 | 48) {
        return Err(with(
            Refusal::Invalid,
            "the anchor is not a block or transaction hash",
        ));
    }
    // A reward too large for u128 (is_decimal allows 40 digits) is treated
    // as over the limit on purpose: never as zero, never accepted.
    let reward: u128 = tx.reward.parse().unwrap_or(u128::MAX);
    if reward > policy.max_arweave_reward {
        return Err(with(
            Refusal::NotAllowed,
            "the fee is above the policy's maximum",
        ));
    }
    Ok((summary, tx))
}

/// Requests that can never be signed.
pub fn refuse_blind(what: &str) -> Refused {
    refuse(
        Refusal::BlindSigning,
        None,
        format!(
            "{what}: this signer only signs what it can decode and show; raw digests and unknown formats are refused"
        ),
    )
}
