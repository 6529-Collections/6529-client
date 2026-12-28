//! Contract section 2: MLS device grants, a port of the web's
//! `lib/e2ee/grant.ts`. A device's MLS key counts only when a wallet granted
//! it, in one of three forms:
//!
//! - an EIP-712 `MlsDeviceGrant` (the web's separate grant prompt);
//! - a combined sign-in grant (NC8): a SIWE message whose MLS resource names
//!   the key, signed with EIP-191;
//! - an app grant: the EIP-712 `DeviceGrant` 6529 Mobile and 6529 Desktop
//!   sign, whose `mlsDeviceKey` names the key. This client enrolls with it.
//!
//! The credential every leaf carries is `6529-e2ee-v1:<wallet>:<grant id>`.

use crate::api::ApiDevice;
use crate::records::{DeviceGrant, E2EE_CIPHERSUITE_AES128, is_accepted_ciphersuite};
use client_codec::eip712::{
    digest, domain_name_version_salt, hash_struct, interim_salt, word_address, word_dynamic,
    word_u64, word_uint_array,
};
use client_codec::grant::{AppGrant, is_app_domain, is_canonical_suites, parse_signin_grant};
use client_codec::time::{parse_iso_utc_ms, utc_minute};
use client_codec::{auth, eth, hex};
use std::collections::BTreeSet;

const CREDENTIAL_PREFIX: &str = "6529-e2ee-v1";
const GRANT_MAX_LIFETIME_SECONDS: i64 = 181 * 86_400;
const MLS_GRANT_TYPE: &str = "MlsDeviceGrant(string statement,address wallet,bytes32 deviceKey,uint16 ciphersuite,uint64 issuedAt,uint64 expiresAt,string origin)";
const MLS_GRANT_TYPE_V2: &str = "MlsDeviceGrant(string statement,address wallet,bytes32 deviceKey,uint16[] ciphersuites,uint64 issuedAt,uint64 expiresAt,string origin)";

/// The suite aliases (D172): a grant naming `from` also admits `to`, for a
/// renumbering of the draft code points. Empty: no alias is in force.
pub const E2EE_SUITE_ALIASES: &[(u16, u16)] = &[];

/// The credential identity of a leaf.
pub fn credential_identity(wallet: &str, grant_id: &str) -> String {
    format!(
        "{CREDENTIAL_PREFIX}:{}:{}",
        wallet.to_ascii_lowercase(),
        grant_id.to_ascii_lowercase()
    )
}

fn is_hex_n(s: &str, bytes: usize) -> bool {
    s.strip_prefix("0x").is_some_and(|b| {
        b.len() == bytes * 2
            && b.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    })
}

/// `(wallet, grant id)` of a credential identity, both lowercase.
pub fn parse_credential_identity(identity: &str) -> Option<(String, String)> {
    let parts: Vec<&str> = identity.split(':').collect();
    match parts.as_slice() {
        [CREDENTIAL_PREFIX, wallet, grant_id] if is_hex_n(wallet, 20) && is_hex_n(grant_id, 32) => {
            Some(((*wallet).to_string(), (*grant_id).to_string()))
        }
        _ => None,
    }
}

/// The statement of an `MlsDeviceGrant`, as the web renders it.
pub fn render_grant_statement(device_key: &str, expires_at_seconds: i64) -> String {
    let lower = device_key.to_ascii_lowercase();
    let body = lower.strip_prefix("0x").unwrap_or(&lower);
    let short = if body.len() >= 16 {
        format!("{}...{}", &body[..8], &body[body.len() - 8..])
    } else {
        body.to_string()
    };
    format!(
        "Let this device send and read end-to-end encrypted messages as you until {} UTC (device key {short}). \
         6529 cannot read these messages. This signature cannot move funds, change your handle or act as an admin, \
         and it does not create a blockchain transaction or cost gas.",
        utc_minute(expires_at_seconds)
    )
}

/// The EIP-712 digest (grant id) of an `MlsDeviceGrant`; `None` when a field
/// is malformed.
pub fn mls_grant_id(grant: &DeviceGrant) -> Option<[u8; 32]> {
    let wallet = eth::parse_address(&grant.wallet)?;
    let key = hex::decode_fixed::<32>(&grant.device_key.to_ascii_lowercase())?;
    let issued = u64::try_from(grant.issued_at).ok()?;
    let expires = u64::try_from(grant.expires_at).ok()?;
    let v2 = grant.version == 2;
    let domain = domain_name_version_salt(
        "6529 Encrypted Messages",
        if v2 { "2" } else { "1" },
        &interim_salt(),
    );
    let suites = if v2 {
        let list: Vec<u64> = grant.ciphersuites.iter().map(|s| u64::from(*s)).collect();
        word_uint_array(&list)
    } else {
        word_u64(u64::from(grant.ciphersuite))
    };
    let s = hash_struct(
        if v2 {
            MLS_GRANT_TYPE_V2
        } else {
            MLS_GRANT_TYPE
        },
        &[
            word_dynamic(render_grant_statement(&grant.device_key, grant.expires_at).as_bytes()),
            word_address(&wallet),
            key,
            suites,
            word_u64(issued),
            word_u64(expires),
            word_dynamic(grant.origin.as_bytes()),
        ],
    );
    Some(digest(&domain, &s))
}

/// The suites a device's grant lets it join groups on (the backend's
/// `deviceSuites`, D172). Version 1: {0x004F}; the transition window, after
/// which version 1 admits nothing, is the server's to enforce through its
/// listings and claims. Version 2: the signed set within the accepted
/// suites, plus the aliases of its members.
pub fn device_suites(grant: &DeviceGrant) -> BTreeSet<u16> {
    if grant.version != 2 {
        return if grant.ciphersuite == E2EE_CIPHERSUITE_AES128 {
            BTreeSet::from([E2EE_CIPHERSUITE_AES128])
        } else {
            BTreeSet::new()
        };
    }
    let mut out: BTreeSet<u16> = grant
        .ciphersuites
        .iter()
        .copied()
        .filter(|s| is_accepted_ciphersuite(*s))
        .collect();
    for (from, to) in E2EE_SUITE_ALIASES {
        if grant.ciphersuites.contains(from) {
            out.insert(*to);
        }
    }
    out
}

/// Whether the device `grant` describes may be a member of a group on
/// `group_suite`: the one place the engine asks.
pub fn grant_admits_suite(grant: &DeviceGrant, group_suite: u16) -> bool {
    device_suites(grant).contains(&group_suite)
}

/// How a grant was accepted (the web's `GrantVerifiedVia`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifiedVia {
    /// The signature recovers to the wallet.
    Eoa,
    /// A contract-wallet grant this client cannot check, accepted only on
    /// the server's word and never reported as verified (D109 2.2 residual).
    Server,
}

/// The web's `GrantVerification`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantVerification {
    /// Acceptable (cryptographically, or on the server's word).
    pub ok: bool,
    /// Verified by this client.
    pub verified: bool,
    pub via: Option<VerifiedVia>,
    pub reason: Option<&'static str>,
}

const fn failed(reason: &'static str) -> GrantVerification {
    GrantVerification {
        ok: false,
        verified: false,
        via: None,
        reason: Some(reason),
    }
}

const VERIFIED: GrantVerification = GrantVerification {
    ok: true,
    verified: true,
    via: Some(VerifiedVia::Eoa),
    reason: None,
};

/// A contract-wallet grant this client cannot check. There is no Ethereum
/// RPC in the native engine yet, so EIP-1271 is never checked here.
fn unverifiable(device: &ApiDevice) -> GrantVerification {
    if device.verified_via == "eip1271" {
        GrantVerification {
            ok: true,
            verified: false,
            via: Some(VerifiedVia::Server),
            reason: None,
        }
    } else {
        failed("bad-signature")
    }
}

fn check_grant_fields(grant: &DeviceGrant, at_ms: i64) -> Option<&'static str> {
    // Version 1 is valid only as {0x004F} (D172). Version 2 needs a
    // canonical set; which of its suites count is `device_suites`' business.
    match grant.version {
        1 if grant.ciphersuite != E2EE_CIPHERSUITE_AES128 => return Some("ciphersuite"),
        1 => {}
        2 if !is_canonical_suites(&grant.ciphersuites) => return Some("ciphersuites"),
        2 => {}
        _ => return Some("version"),
    }
    if grant.expires_at % 60 != 0 {
        return Some("not-minute-aligned");
    }
    if grant.expires_at - grant.issued_at > GRANT_MAX_LIFETIME_SECONDS {
        return Some("too-long");
    }
    if grant.expires_at <= grant.issued_at {
        return Some("times");
    }
    if grant.expires_at.saturating_mul(1000) <= at_ms {
        return Some("expired");
    }
    None
}

fn signature_bytes(sig: &str) -> Option<Vec<u8>> {
    let lower = sig.to_ascii_lowercase();
    is_hex_n(&lower, 65).then(|| hex::decode(&lower[2..]))?
}

/// NC8: the SIWE message's MLS resource, wallet, domain and Issued At must be
/// exactly the record's grant, so a server cannot attach a sign-in grant to
/// another key.
fn verify_login_grant(device: &ApiDevice, message: &str) -> GrantVerification {
    let Some(parsed) = parse_signin_grant(message) else {
        return failed("login-grant-malformed");
    };
    let Some(mls) = parsed.mls.as_ref() else {
        return failed("login-grant-malformed");
    };
    if !is_app_domain(&parsed.domain) {
        return failed("login-grant-domain");
    }
    let grant = &device.grant;
    let issued_at = auth::parse_siwe(message)
        .and_then(|s| parse_iso_utc_ms(&s.issued_at))
        .map(|ms| ms.div_euclid(1000));
    let matches = hex::encode_0x(&mls.device_key) == grant.device_key.to_ascii_lowercase()
        && mls.version == grant.version
        && mls.ciphersuites == grant.signed_suites()
        && mls.expires_at_seconds == grant.expires_at
        && parsed.address.eq_ignore_ascii_case(&grant.wallet)
        && parsed.domain == grant.origin.to_ascii_lowercase()
        && issued_at == Some(grant.issued_at);
    if !matches {
        return failed("login-grant-mismatch");
    }
    let grant_id = hex::encode_0x(&eth::eip191_hash(message.as_bytes()));
    if grant_id != device.grant_id.to_ascii_lowercase() {
        return failed("grant-id-mismatch");
    }
    let signer = signature_bytes(&device.wallet_signature)
        .and_then(|s| eth::recover_personal(message.as_bytes(), &s))
        .map(|a| eth::lower(&a));
    if signer.as_deref() == Some(grant.wallet.to_ascii_lowercase().as_str()) {
        return VERIFIED;
    }
    unverifiable(device)
}

/// An app grant (6529 Mobile or Desktop): the record's grant must be exactly
/// the grant's encrypted-messages half.
fn verify_app_grant(device: &ApiDevice, message: &str) -> GrantVerification {
    let Some(app) = AppGrant::parse_message(message) else {
        return failed("app-grant-malformed");
    };
    let Some((mls_key, suites)) = app.mls.clone() else {
        return failed("app-grant-without-e2ee");
    };
    let grant = &device.grant;
    let matches = hex::encode_0x(&mls_key) == grant.device_key.to_ascii_lowercase()
        && app.version == grant.version
        && suites == grant.signed_suites()
        && eth::lower(&app.wallet) == grant.wallet.to_ascii_lowercase()
        && app.origin == grant.origin
        && app.issued_at_seconds == grant.issued_at
        && app.expires_at_seconds == grant.expires_at;
    if !matches {
        return failed("app-grant-mismatch");
    }
    let id = app.digest();
    if hex::encode_0x(&id) != device.grant_id.to_ascii_lowercase() {
        return failed("grant-id-mismatch");
    }
    let signer = signature_bytes(&device.wallet_signature)
        .and_then(|s| eth::recover_prehash(&id, &s))
        .map(|a| eth::lower(&a));
    if signer.as_deref() == Some(grant.wallet.to_ascii_lowercase().as_str()) {
        return VERIFIED;
    }
    unverifiable(device)
}

/// Contract 2.2 verification of a device record at `at_ms` (the web's
/// `verifyGrant`). `expected_profile`, when set, must own the record.
pub fn verify_grant(
    device: &ApiDevice,
    at_ms: i64,
    expected_profile: Option<&str>,
) -> GrantVerification {
    let grant = &device.grant;
    if !grant.device_key.eq_ignore_ascii_case(&device.device_key) {
        return failed("device-key-mismatch");
    }
    if expected_profile.is_some_and(|p| p != device.profile_id) {
        return failed("profile-mismatch");
    }
    if let Some(reason) = check_grant_fields(grant, at_ms) {
        return failed(reason);
    }
    if let Some(message) = device.grant_message.as_deref() {
        return if message.starts_with('{') {
            verify_app_grant(device, message)
        } else {
            verify_login_grant(device, message)
        };
    }
    let Some(id) = mls_grant_id(grant) else {
        return failed("malformed");
    };
    if hex::encode_0x(&id) != device.grant_id.to_ascii_lowercase() {
        return failed("grant-id-mismatch");
    }
    let signer = signature_bytes(&device.wallet_signature)
        .and_then(|s| eth::recover_prehash(&id, &s))
        .map(|a| eth::lower(&a));
    if signer.as_deref() == Some(grant.wallet.to_ascii_lowercase().as_str()) {
        return VERIFIED;
    }
    unverifiable(device)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::{E2EE_CIPHERSUITE, E2EE_CIPHERSUITE_AES128, E2EE_CIPHERSUITE_AES256};
    use client_codec::grant::DEFAULT_SCOPES;
    use k256::ecdsa::SigningKey;

    const NOW_S: i64 = 1_762_500_000;

    /// A random test wallet, one per test run.
    fn wallet_key() -> SigningKey {
        static KEY: std::sync::OnceLock<SigningKey> = std::sync::OnceLock::new();
        KEY.get_or_init(|| {
            let mut seed = [0u8; 32];
            getrandom::fill(&mut seed).unwrap();
            SigningKey::from_slice(&seed).unwrap()
        })
        .clone()
    }

    fn sign(digest32: &[u8; 32]) -> String {
        let (sig, recid) = wallet_key().sign_prehash_recoverable(digest32);
        let mut out = sig.to_bytes().to_vec();
        out.push(27 + recid.to_byte());
        hex::encode_0x(&out)
    }

    fn wallet() -> String {
        eth::lower(&eth::address_of(wallet_key().verifying_key()))
    }

    fn mls_key() -> String {
        format!("0x{}", "5a".repeat(32))
    }

    /// A version-1 app grant (0x004F), as devices enrolled before D172.
    fn app_grant_device() -> ApiDevice {
        app_grant_device_on(E2EE_CIPHERSUITE_AES128)
    }

    fn app_grant_device_on(suite: u16) -> ApiDevice {
        app_grant_device_with(AppGrant::new_desktop(
            eth::address_of(wallet_key().verifying_key()),
            [0x11; 32],
            DEFAULT_SCOPES.iter().map(|s| s.to_string()).collect(),
            Some((hex::decode_fixed::<32>(&mls_key()).unwrap(), suite)),
            NOW_S,
        ))
    }

    fn app_grant_device_v2(suites: &[u16]) -> ApiDevice {
        app_grant_device_with(AppGrant::new_desktop_v2(
            eth::address_of(wallet_key().verifying_key()),
            [0x11; 32],
            DEFAULT_SCOPES.iter().map(|s| s.to_string()).collect(),
            Some((
                hex::decode_fixed::<32>(&mls_key()).unwrap(),
                suites.to_vec(),
            )),
            NOW_S,
        ))
    }

    fn app_grant_device_with(app: AppGrant) -> ApiDevice {
        let id = app.digest();
        let suites = app.ciphersuites().to_vec();
        ApiDevice {
            device_key: mls_key(),
            profile_id: "p1".into(),
            grant: DeviceGrant {
                version: app.version,
                wallet: wallet(),
                device_key: mls_key(),
                ciphersuite: suites.first().copied().unwrap_or(0),
                ciphersuites: if app.version == 2 { suites } else { vec![] },
                issued_at: app.issued_at_seconds,
                expires_at: app.expires_at_seconds,
                origin: app.origin.clone(),
            },
            grant_id: hex::encode_0x(&id),
            wallet_signature: sign(&id),
            verified_via: "eoa".into(),
            label: String::new(),
            platform: "desktop".into(),
            created_at: 0,
            last_seen_at: None,
            revoked_at: None,
            revocation: None,
            grant_message: Some(app.message_text()),
        }
    }

    /// A version-1 `MlsDeviceGrant` (0x004F), as devices enrolled before D172.
    fn mls_grant_device() -> ApiDevice {
        mls_grant_device_on(E2EE_CIPHERSUITE_AES128)
    }

    fn mls_grant_device_on(suite: u16) -> ApiDevice {
        mls_grant_device_with(1, suite, vec![])
    }

    fn mls_grant_device_v2(suites: &[u16]) -> ApiDevice {
        mls_grant_device_with(2, suites.first().copied().unwrap_or(0), suites.to_vec())
    }

    fn mls_grant_device_with(version: u8, ciphersuite: u16, ciphersuites: Vec<u16>) -> ApiDevice {
        let grant = DeviceGrant {
            version,
            wallet: wallet(),
            device_key: mls_key(),
            ciphersuite,
            ciphersuites,
            issued_at: NOW_S,
            expires_at: NOW_S / 60 * 60 + 15_552_000,
            origin: "staging.6529.io".into(),
        };
        let id = mls_grant_id(&grant).unwrap();
        ApiDevice {
            grant_id: hex::encode_0x(&id),
            wallet_signature: sign(&id),
            grant_message: None,
            grant,
            ..app_grant_device()
        }
    }

    #[test]
    fn credentials_round_trip_and_reject_other_shapes() {
        let w = format!("0x{}", "ab".repeat(20));
        let id = format!("0x{}", "cd".repeat(32));
        let identity = credential_identity(&w.to_uppercase().replace("0X", "0x"), &id);
        assert_eq!(
            parse_credential_identity(&identity),
            Some((w.clone(), id.clone()))
        );
        assert!(parse_credential_identity(&format!("6529-e2ee-v2:{w}:{id}")).is_none());
        assert!(parse_credential_identity(&format!("6529-e2ee-v1:{w}")).is_none());
        assert!(parse_credential_identity(&format!("6529-e2ee-v1:0x12:{id}")).is_none());
    }

    #[test]
    fn statement_matches_the_web_renderer() {
        // The web's renderGrantStatement for this key and expiry.
        let s = render_grant_statement(
            &format!("0x{}{}", "d75a9801", "00".repeat(24) + "f707511a"),
            1_807_876_800,
        );
        assert!(s.starts_with(
            "Let this device send and read end-to-end encrypted messages as you until 2027-04-16 12:00 UTC (device key d75a9801...f707511a). "
        ));
        assert!(s.ends_with("and it does not create a blockchain transaction or cost gas."));
    }

    #[test]
    fn an_app_grant_verifies_and_binds_every_term() {
        let d = app_grant_device();
        assert_eq!(verify_grant(&d, NOW_S * 1000, Some("p1")), VERIFIED);
        assert_eq!(
            verify_grant(&d, NOW_S * 1000, Some("p2")).reason,
            Some("profile-mismatch")
        );
        let mut other_key = d.clone();
        other_key.device_key = format!("0x{}", "5b".repeat(32));
        other_key.grant.device_key = other_key.device_key.clone();
        assert_eq!(
            verify_grant(&other_key, NOW_S * 1000, None).reason,
            Some("app-grant-mismatch")
        );
        let mut wrong_id = d.clone();
        wrong_id.grant_id = format!("0x{}", "00".repeat(32));
        assert_eq!(
            verify_grant(&wrong_id, NOW_S * 1000, None).reason,
            Some("grant-id-mismatch")
        );
        let mut forged = d.clone();
        forged.wallet_signature = sign(&[9u8; 32]);
        assert_eq!(
            verify_grant(&forged, NOW_S * 1000, None).reason,
            Some("bad-signature")
        );
        forged.verified_via = "eip1271".into();
        let residual = verify_grant(&forged, NOW_S * 1000, None);
        assert!(residual.ok && !residual.verified);
        let expired = verify_grant(&d, (d.grant.expires_at + 1) * 1000, None);
        assert_eq!(expired.reason, Some("expired"));
    }

    /// Computed with viem's `hashTypedData` and `signTypedData` (the web's
    /// own library) for a public test key: the native digest and recovery
    /// must agree byte for byte.
    #[test]
    fn the_mls_grant_digest_matches_viem() {
        let d = ApiDevice {
            device_key: "0xd75a98013c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3cf707511a".into(),
            grant: DeviceGrant {
                version: 1,
                wallet: "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266".into(),
                device_key: "0xd75a98013c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3cf707511a".into(),
                ciphersuite: E2EE_CIPHERSUITE_AES128,
                ciphersuites: vec![],
                issued_at: 1_762_500_000,
                expires_at: 1_778_052_000,
                origin: "staging.6529.io".into(),
            },
            grant_id: "0x8bac0451020582ecc772aa4c4ccd3a42e1e0ea5a6c7f2556cb9f40223184eb31".into(),
            wallet_signature: "0x5011f5481b5ba839660985181924faf563140476af7307c32364877b488ce2b33e7622e3f2783142774e8bddec799fe3a7e563a8b05e1ec6e18db5311da7cbcb1c".into(),
            grant_message: None,
            ..app_grant_device()
        };
        assert_eq!(hex::encode_0x(&mls_grant_id(&d.grant).unwrap()), d.grant_id);
        assert_eq!(verify_grant(&d, NOW_S * 1000, None), VERIFIED);
    }

    /// D172: an `MlsDeviceGrant` version 2, computed by lane E2EE-SUITE with
    /// ethers v6 from the type definition (the backend pins the same
    /// values) for a public test key.
    #[test]
    fn the_mls_grant_v2_vector() {
        let key = "0xd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        assert_eq!(
            render_grant_statement(key, 1_775_822_400),
            "Let this device send and read end-to-end encrypted messages as you until 2026-04-10 12:00 UTC \
             (device key d75a9801...f707511a). 6529 cannot read these messages. This signature cannot move \
             funds, change your handle or act as an admin, and it does not create a blockchain transaction or cost gas."
        );
        let d = ApiDevice {
            device_key: key.into(),
            grant: DeviceGrant {
                version: 2,
                wallet: "0x70997970c51812dc3a010c7d01b50e0d17dc79c8".into(),
                device_key: key.into(),
                ciphersuite: 0x004e,
                ciphersuites: vec![0x004e],
                issued_at: 1_760_270_400,
                expires_at: 1_775_822_400,
                origin: "staging.6529.io".into(),
            },
            grant_id: "0x644ebe12cda087010bf3e47ed0d4d495867f9b5add5247156cc6e7f0cb7b2a88".into(),
            wallet_signature: "0x130adfb724a264fed9bebd65c0a4e379fb18f86f1a8239874fb2c68e7a2d3b5d66004f3537b6a8a516eca4476e8c38450a74fb0b714fe6b1619e8382bb8b8b1f1c".into(),
            grant_message: None,
            ..app_grant_device()
        };
        assert_eq!(hex::encode_0x(&mls_grant_id(&d.grant).unwrap()), d.grant_id);
        assert_eq!(verify_grant(&d, NOW_S * 1000, None), VERIFIED);
        assert_eq!(device_suites(&d.grant), BTreeSet::from([0x004e]));
    }

    /// D172: version 1 is valid only on 0x004F; version 2 on any canonical
    /// set, in both grant forms; the suites are part of what was signed.
    #[test]
    fn version_1_is_0x004f_and_version_2_a_canonical_set() {
        assert_eq!(
            verify_grant(&mls_grant_device_on(0x004f), NOW_S * 1000, None),
            VERIFIED
        );
        assert_eq!(
            verify_grant(&app_grant_device_on(0x004f), NOW_S * 1000, None),
            VERIFIED
        );
        for suite in [0x004e, 0x0001, 0x0003, 0x004d, 0xf0a0] {
            for d in [mls_grant_device_on(suite), app_grant_device_on(suite)] {
                assert_eq!(
                    verify_grant(&d, NOW_S * 1000, None).reason,
                    Some("ciphersuite"),
                    "version 1 on {suite:#06x}"
                );
            }
        }
        for suites in [vec![0x004e], vec![0x004e, 0x004f], vec![0x004e, 0x1234]] {
            assert_eq!(
                verify_grant(&mls_grant_device_v2(&suites), NOW_S * 1000, None),
                VERIFIED,
                "MlsDeviceGrant v2 {suites:?}"
            );
            assert_eq!(
                verify_grant(&app_grant_device_v2(&suites), NOW_S * 1000, None),
                VERIFIED,
                "app grant v2 {suites:?}"
            );
        }
        for suites in [
            vec![],
            vec![0x004f, 0x004e],
            vec![0x004e, 0x004e],
            vec![1, 2, 3, 4, 5],
        ] {
            assert_eq!(
                verify_grant(&mls_grant_device_v2(&suites), NOW_S * 1000, None).reason,
                Some("ciphersuites"),
                "{suites:?}"
            );
        }
        // A record that claims another set, or the other version, than the
        // wallet signed does not verify.
        let mut swapped = mls_grant_device_v2(&[0x004e]);
        swapped.grant.ciphersuites = vec![0x004e, 0x004f];
        assert_eq!(
            verify_grant(&swapped, NOW_S * 1000, None).reason,
            Some("grant-id-mismatch")
        );
        let mut swapped = app_grant_device_v2(&[0x004e]);
        swapped.grant.ciphersuites = vec![0x004e, 0x004f];
        assert_eq!(
            verify_grant(&swapped, NOW_S * 1000, None).reason,
            Some("app-grant-mismatch")
        );
        let mut downgraded = app_grant_device_v2(&[0x004f]);
        downgraded.grant.version = 1;
        downgraded.grant.ciphersuites = vec![];
        downgraded.grant.ciphersuite = 0x004f;
        assert_eq!(
            verify_grant(&downgraded, NOW_S * 1000, None).reason,
            Some("app-grant-mismatch")
        );
    }

    /// The backend's `deviceSuites`: version 1 is {0x004F}; version 2 is the
    /// signed set within the accepted suites (aliases empty).
    #[test]
    fn device_suites_follow_d172() {
        let v1 = mls_grant_device_on(0x004f).grant;
        assert_eq!(device_suites(&v1), BTreeSet::from([0x004f]));
        assert!(grant_admits_suite(&v1, 0x004f) && !grant_admits_suite(&v1, 0x004e));
        let v2 = mls_grant_device_v2(&[0x004e]).grant;
        assert_eq!(device_suites(&v2), BTreeSet::from([0x004e]));
        assert!(grant_admits_suite(&v2, 0x004e) && !grant_admits_suite(&v2, 0x004f));
        let later = mls_grant_device_v2(&[0x004e, 0x1234]).grant;
        assert_eq!(device_suites(&later), BTreeSet::from([0x004e]));
        let both = mls_grant_device_v2(&[0x004e, 0x004f]).grant;
        assert_eq!(device_suites(&both), BTreeSet::from([0x004e, 0x004f]));
        assert!(E2EE_SUITE_ALIASES.is_empty());
        assert_eq!(E2EE_CIPHERSUITE, 0x004e, "D172: new devices are on 0x004E");
        assert_eq!(E2EE_CIPHERSUITE_AES256, 0x004e);
    }

    #[test]
    fn an_mls_device_grant_verifies() {
        let d = mls_grant_device();
        assert_eq!(verify_grant(&d, NOW_S * 1000, None), VERIFIED);
        let mut moved = d.clone();
        moved.grant.origin = "6529.io".into();
        assert_eq!(
            verify_grant(&moved, NOW_S * 1000, None).reason,
            Some("grant-id-mismatch")
        );
        let mut suite = d.clone();
        suite.grant.ciphersuite = 1;
        assert_eq!(
            verify_grant(&suite, NOW_S * 1000, None).reason,
            Some("ciphersuite")
        );
        let mut long = d;
        long.grant.expires_at = long.grant.issued_at / 60 * 60 + 200 * 86_400;
        assert_eq!(
            verify_grant(&long, NOW_S * 1000, None).reason,
            Some("too-long")
        );
    }
}
