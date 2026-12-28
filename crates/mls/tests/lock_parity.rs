//! One implementation means the same dependency versions too: every crate
//! the web's MLS build locks (`vendor/mls-wasm/Cargo.lock`) must resolve to
//! the same version in this workspace's `Cargo.lock`, except the deviations
//! listed below with their reasons.

use std::collections::{BTreeMap, BTreeSet};

/// Allowed deviations: crate, the web's version, ours, and why.
const DEVIATIONS: &[(&str, &str, &str, &str)] = &[
    (
        "ctutils",
        "0.4.3",
        "0.4.8",
        "k256 0.14 (the signer's secp256k1, chosen for the RUSTSEC-2026-0387 fix) needs \
         crypto-bigint 0.7.8 or later, which needs ctutils 0.4.5 or later; a patch-level \
         difference in a constant-time helper. Proposed to the web's maintainers: move to 0.4.8",
    ),
    // Only Core uses SQLite. The web lock includes the optional OpenMLS
    // SQLite provider and its older collection dependencies.
    (
        "rusqlite",
        "0.37.0",
        "0.41.1",
        "Core bundles patched SQLite",
    ),
    ("libsqlite3-sys", "0.35.0", "0.39.1", "SQLite 3.54.1"),
    ("hashlink", "0.10.0", "0.12.2", "Required by rusqlite"),
    (
        "hashbrown",
        "0.15.5",
        "0.17.1",
        "Shared by hashlink and the web device",
    ),
    ("foldhash", "0.1.5", "0.2.0", "Used by hashbrown"),
    // Keep the original web device and its wire fixtures. These exact upgrades
    // match the frontend's native/mls-wasm lock at d7de27f6eb2c. Remove the
    // entries when the next device import carries that lock.
    (
        "curve25519-dalek",
        "5.0.0",
        "5.1.0",
        "Updated arithmetic backend",
    ),
    (
        "pin-project-lite",
        "0.2.17",
        "0.2.19",
        "The earlier release was yanked",
    ),
    (
        "serde",
        "1.0.229",
        "1.0.230",
        "The earlier release was yanked",
    ),
    ("serde_core", "1.0.229", "1.0.230", "Matches serde"),
    ("serde_derive", "1.0.229", "1.0.230", "Matches serde"),
    ("serde_json", "1.0.154", "1.0.157", "Updated JSON parsing"),
];

fn lock(path: &str) -> BTreeMap<String, BTreeSet<String>> {
    let text = std::fs::read_to_string(path).unwrap();
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for block in text.split("[[package]]").skip(1) {
        let field = |k: &str| {
            block
                .lines()
                .find_map(|l| l.strip_prefix(&format!("{k} = \"")))
                .and_then(|v| v.strip_suffix('"'))
                .map(str::to_string)
        };
        if let (Some(n), Some(v)) = (field("name"), field("version")) {
            out.entry(n).or_default().insert(v);
        }
    }
    out
}

#[test]
fn shared_crates_match_the_web_build() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let web = lock(&format!("{root}/vendor/mls-wasm/Cargo.lock"));
    let ours = lock(&format!("{root}/Cargo.lock"));
    // These only entered the old graph through the unused SQLite provider.
    // Reassess parity and minimum versions if they become necessary again.
    for package in ["refinery", "url", "form_urlencoded"] {
        assert!(
            !ours.contains_key(package),
            "review the return of {package}"
        );
    }
    // A listed upgrade requires the reviewed version. An accidental rollback
    // to the fixture's old version would otherwise also pass the parity check.
    for &(name, from, to, why) in DEVIATIONS {
        assert!(web[name].contains(from), "{name}: retire stale deviation");
        assert!(ours[name].contains(to), "{name} needs {to}: {why}");
        assert!(!ours[name].contains(from), "{name}: remove {from}");
    }
    let mut mismatches = Vec::new();
    for (name, versions) in &web {
        if name == "mls-wasm" {
            continue;
        }
        let Some(have) = ours.get(name) else {
            // In the web lock only as an optional, unbuilt dependency.
            continue;
        };
        for v in versions {
            if have.contains(v) {
                continue;
            }
            let allowed = DEVIATIONS
                .iter()
                .any(|(n, w, o, _)| n == name && w == v && have.contains(*o));
            if !allowed {
                mismatches.push(format!("{name}: web {v}, ours {have:?}"));
            }
        }
    }
    assert!(
        mismatches.is_empty(),
        "lock drift from the web's MLS build: {mismatches:#?}"
    );
}

// Only the stable toolchain excludes the nightly-only backend in the
// legacy 4.1.3 copy. The 5.x dependency must always carry the fix.
#[test]
fn legacy_curve_backend_stays_disabled() {
    let compiler = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let version = std::process::Command::new(compiler)
        .arg("--version")
        .output()
        .expect("read the compiler version");
    assert!(version.status.success());
    let release = String::from_utf8(version.stdout).unwrap();
    assert!(
        !release.split_whitespace().nth(1).unwrap().contains('-'),
        "curve25519-dalek 4.1.3 requires the stable toolchain: {release}"
    );
    let packages = lock(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock"));
    assert_eq!(
        packages["curve25519-dalek"],
        BTreeSet::from(["4.1.3".to_owned(), "5.1.0".to_owned()]),
        "recheck the backend exception before changing curve25519-dalek"
    );
}
