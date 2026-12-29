//! Command-line driver for Core. Account commands use staging. Content
//! commands can contact public gateways and publish to IPFS.
//!
//! ```text
//! c6529 --version                 prints `c6529 <version>` and exits
//! c6529 --data-dir <dir> serve [--listen 127.0.0.1:0|[::1]:0]
//!                                 the authenticated loopback API (docs/serve.md)
//!
//! c6529 --data-dir <dir> <command> [options]
//!
//!   waves                         list the most-subscribed staging waves
//!   login                         desktop sign-in through the signer (keys in the OS keystore)
//!   sync --wave <id> [--backfill <pages>]
//!   show --wave <id> [--limit <n>]
//!   post --wave <id> --text <text>
//!   verify-media --wave <id> [--limit <n>]
//!   verify-signed --wave <id> [--limit <n>]
//!   e2e --wave <id>               login, sync, post, verify media and signatures
//!   bench --wave <id> [--runs <n>]
//!   bench-open --wave <id> --count <n>   (one cold open, used by bench)
//!
//! c6529 cid <file> [--shape r17|kubo-v0|kubo-v1|all] [--chunker <bytes>]
//! c6529 fetch <ipfs://...|ar://...> [--out <file>] [--data-dir <profile dir>]
//!       [--sources path:<url>,car:<url>] [--arweave <url>,<url>] [--max-mb <n>]
//!       [--arweave-owner <address>] [--timeout-s <n>] [--json 1]
//! c6529 fetch-batch <list> [--report <jsonl>] [--threads <n>] (and the fetch source options)
//! c6529 publish <file> --to ipfs [--kubo-api <url>] [--kubo-mode add|import] [--gateway <url>]
//!       [--pinning-service <url>] [--encrypt 1] [--private-ok 1]
//! c6529 publish <file> --to arweave --arweave <url> [--network arlocal] [--mint 1]
//!       [--content-type <mime>] [--encrypt 1]   (local emulator only)
//! ```
//!
//! Secrets come only from the environment of one run: `C6529_STAGING_AUTH`
//! for the staging gate and `C6529_TOKEN`. Neither is logged or saved.

mod bench;
mod content;
mod memory;
mod publish;

use client_core::api::{Api, Environment, HttpApi};
use client_core::auth;
use client_core::media::{HttpFetcher, MediaCache};
use client_core::outbox::{self, NewPost, Sent};
use client_core::signer_client::SignerClient;
use client_core::store::Store;
use client_core::sync::Syncer;
use client_core::verify::{self, DropSignedEvents, Verdict};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

/// The loopback origin a desktop session is bound to.
pub const ORIGIN: &str = "http://localhost:4529";
/// The OS keystore profile of the CLI's own signer.
const SIGNER_PROFILE: &str = "c6529-staging-cli";

#[derive(Debug)]
pub struct Args {
    pub command: String,
    /// Empty only for the content commands, which need no profile.
    pub data_dir: PathBuf,
    pub opts: HashMap<String, String>,
    /// Arguments after the command that are not options.
    pub positional: Vec<String>,
}

/// Commands that run without a profile directory.
const NO_PROFILE: [&str; 4] = ["cid", "fetch", "fetch-batch", "publish"];

impl Args {
    fn parse() -> Result<Args, String> {
        let mut it = std::env::args().skip(1).peekable();
        let mut data_dir = None;
        let mut command = None;
        let mut opts = HashMap::new();
        let mut publish_error = None;
        let mut positional = Vec::new();
        while let Some(a) = it.next() {
            if let Some(name) = a.strip_prefix("--") {
                let value = it.next().ok_or_else(|| format!("--{name} needs a value"))?;
                // Options can precede the command. Preserve the first
                // ambiguity until we know whether this is a publication.
                if publish_error.is_none() {
                    if opts.contains_key(name) || (name == "data-dir" && data_dir.is_some()) {
                        publish_error = Some(format!("publish: repeated option --{name}"));
                    } else if value.starts_with("--") && !publish::FLAGS.contains(&name) {
                        publish_error = Some(format!("publish: --{name} needs a value"));
                    }
                }
                if name == "data-dir" {
                    data_dir = Some(PathBuf::from(value));
                } else {
                    opts.insert(name.to_string(), value);
                }
            } else if command.is_none() {
                command = Some(a);
            } else {
                positional.push(a);
            }
        }
        let command = command.ok_or(
            "no command (try: serve, waves, login, sync, show, post, e2e, bench, cid, fetch)",
        )?;
        if command == "publish"
            && let Some(e) = publish_error
        {
            return Err(e);
        }
        if !positional.is_empty() && !NO_PROFILE.contains(&command.as_str()) {
            return Err(format!("unexpected argument {}", positional[0]));
        }
        let data_dir = match data_dir {
            Some(d) => d,
            None if NO_PROFILE.contains(&command.as_str()) => PathBuf::new(),
            None => return Err("--data-dir is required".into()),
        };
        Ok(Args {
            command,
            data_dir,
            opts,
            positional,
        })
    }

    pub fn get(&self, name: &str) -> Result<&str, String> {
        self.opts
            .get(name)
            .map(String::as_str)
            .ok_or_else(|| format!("--{name} is required"))
    }

    pub fn num(&self, name: &str, default: u32) -> Result<u32, String> {
        self.opts.get(name).map_or(Ok(default), |v| {
            v.parse().map_err(|_| format!("--{name} must be a number"))
        })
    }
}

fn env_any(names: &[&str]) -> Option<String> {
    names
        .iter()
        .find_map(|n| std::env::var(n).ok().filter(|v| !v.is_empty()))
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// The staging API with the gate and, when given, a profile token.
pub fn staging_api() -> HttpApi {
    let api = HttpApi::new(
        Environment::Staging,
        env_any(&["C6529_STAGING_AUTH"]),
        ORIGIN,
    );
    api.set_token(env_any(&["C6529_TOKEN"]));
    api
}

pub fn open_store(dir: &Path) -> Result<Store, String> {
    Store::open(&dir.join("store.db")).map_err(|e| e.to_string())
}

fn signer_path() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let name = if cfg!(windows) {
        "client-signer.exe"
    } else {
        "client-signer"
    };
    Ok(exe.with_file_name(name))
}

fn spawn_signer(data_dir: &Path) -> Result<SignerClient, String> {
    let args = vec![
        "--environment".to_string(),
        "staging".into(),
        "--profile".into(),
        SIGNER_PROFILE.into(),
        "--state-dir".into(),
        data_dir.join("signer").to_string_lossy().into_owned(),
    ];
    SignerClient::spawn(&signer_path()?, &args).map_err(|e| format!("signer: {e}"))
}

/// Fetches staging's latest sanctions release and hands it to the signer,
/// which verifies it against its built-in staging root before signing.
pub fn load_sanctions(signer: &mut SignerClient) -> Result<(), String> {
    let fetched = client_core::sanctions::fetch_latest(
        &HttpFetcher::default(),
        client_core::sanctions::STAGING_LATEST,
    )
    .map_err(|e| format!("sanctions list: {e}"))?;
    match signer
        .call(&client_codec::ipc::Request::LoadSanctions {
            release: fetched.release,
            payload: fetched.payload,
        })
        .map_err(|e| e.to_string())?
    {
        client_codec::ipc::Response::SanctionsLoaded { sequence, expired } => {
            println!(
                "sanctions list: release {sequence} verified by the signer against its staging root{}",
                if expired {
                    " (expired: past its expires_at)"
                } else {
                    ""
                }
            );
            Ok(())
        }
        client_codec::ipc::Response::Refused { reason, detail, .. } => Err(format!(
            "the signer refused the sanctions release ({reason:?}): {detail}"
        )),
        other => Err(format!("sanctions: unexpected {other:?}")),
    }
}

fn login(args: &Args) -> Result<(), String> {
    let api = staging_api();
    let mut signer = spawn_signer(&args.data_dir)?;
    let id = signer
        .call(&client_codec::ipc::Request::InitKeys)
        .map_err(|e| e.to_string())?;
    if let client_codec::ipc::Response::Identity {
        wallet: Some(w), ..
    } = &id
    {
        println!(
            "signer {} ready; wallet {w} (key in the OS keystore)",
            signer.version
        );
    }
    load_sanctions(&mut signer)?;
    let t = Instant::now();
    let signed_in = auth::desktop_sign_in(&api, &mut signer).map_err(|e| e.to_string())?;
    println!("signed: {}", signed_in.summary.title);
    for line in &signed_in.summary.lines {
        println!("  {line}");
    }
    println!(
        "signed in on staging as {} in {} ms (desktop session; refresh token {}; tokens kept in memory only)",
        signed_in.session.address,
        t.elapsed().as_millis(),
        if signed_in.session.native_refresh_token.is_some() {
            "issued"
        } else {
            "absent"
        }
    );
    // A refusal to sign anything blind, end to end through the process.
    let refused = signer
        .call(&client_codec::ipc::Request::SignDigest {
            digest: client_codec::hex::encode_0x(&[7u8; 32]),
        })
        .map_err(|e| e.to_string())?;
    if let client_codec::ipc::Response::Refused { reason, .. } = refused {
        println!("blind digest refused as expected: {reason:?}");
    }
    signer.shutdown().map_err(|e| e.to_string())
}

fn waves(_: &Args) -> Result<(), String> {
    for w in staging_api().waves(20).map_err(|e| e.to_string())? {
        println!(
            "{}  {:>7}  {}",
            w.id,
            w.drops.map_or("?".into(), |d| d.to_string()),
            w.name
        );
    }
    Ok(())
}

pub fn sync_wave(args: &Args, api: &dyn Api, store: &mut Store, wave: &str) -> Result<(), String> {
    let syncer = Syncer::new(api);
    let t = Instant::now();
    let r = syncer.catch_up(store, wave).map_err(|e| e.to_string())?;
    println!(
        "catch-up: {} pages, {} fetched, {} new, {} ms",
        r.pages,
        r.fetched,
        r.inserted,
        t.elapsed().as_millis()
    );
    let pages = args.num("backfill", 0)?;
    if pages > 0 {
        let t = Instant::now();
        let r = syncer
            .backfill(store, wave, pages as usize)
            .map_err(|e| e.to_string())?;
        println!(
            "backfill: {} pages, {} new, {} ms",
            r.pages,
            r.inserted,
            t.elapsed().as_millis()
        );
    }
    let r = syncer.repair_gaps(store, wave).map_err(|e| e.to_string())?;
    if r.gaps_repaired > 0 {
        println!("gap repair: {} gaps, {} new", r.gaps_repaired, r.inserted);
    }
    let ranges = store.coverage(wave).map_err(|e| e.to_string())?;
    println!(
        "store: {} drops, known ranges {:?}",
        store.count(wave).map_err(|e| e.to_string())?,
        ranges
    );
    Ok(())
}

fn sync(args: &Args) -> Result<(), String> {
    let wave = args.get("wave")?.to_string();
    let mut store = open_store(&args.data_dir)?;
    sync_wave(args, &staging_api(), &mut store, &wave)
}

fn show(args: &Args) -> Result<(), String> {
    let store = open_store(&args.data_dir)?;
    let wave = args.get("wave")?;
    for p in store.pending_in_wave(wave).map_err(|e| e.to_string())? {
        println!(
            "[pending {}] {}",
            p.state.split('"').nth(3).unwrap_or("?"),
            p.client_id
        );
    }
    for d in store
        .page(wave, None, args.num("limit", 20)?)
        .map_err(|e| e.to_string())?
    {
        let text: String = d.content.chars().take(100).collect();
        println!(
            "#{} {} {}: {}",
            d.serial_no,
            d.id,
            d.author.as_deref().unwrap_or("?"),
            text.replace('\n', " ")
        );
    }
    Ok(())
}

pub fn post_text(
    api: &dyn Api,
    store: &mut Store,
    wave: &str,
    text: &str,
) -> Result<String, String> {
    let row = outbox::enqueue_for(
        api,
        store,
        &NewPost {
            wave_id: wave.into(),
            text: text.into(),
            reply_to: None,
        },
        now_ms(),
    )
    .map_err(|e| e.to_string())?;
    println!(
        "queued {} (client_drop_id {})",
        row.client_id, row.client_drop_id
    );
    for attempt in 1..=5 {
        let t = Instant::now();
        match outbox::send(api, store, &row.client_id, now_ms()).map_err(|e| e.to_string())? {
            Sent::Posted(d) => {
                println!(
                    "posted: drop {} serial {} in {} ms (lifecycle: sending -> submitted, shown as \"Posted\")",
                    d.id,
                    d.serial_no,
                    t.elapsed().as_millis()
                );
                if let Some(cid) = &d.client_drop_id {
                    println!("  the server echoed client_drop_id {cid}: settled exactly");
                }
                return Ok(d.id);
            }
            Sent::RetryLater { at, error } => {
                println!("attempt {attempt} failed ({error}); retry at {at:?}");
                let wait = at.map_or(1_000, |a| (a - now_ms()).max(0));
                std::thread::sleep(std::time::Duration::from_millis(wait as u64));
            }
            Sent::Refused { state, reason } => return Err(format!("{state}: {reason}")),
            Sent::Nothing => return Err("nothing to send".into()),
        }
    }
    Err("gave up after 5 attempts".into())
}

fn post(args: &Args) -> Result<(), String> {
    let mut store = open_store(&args.data_dir)?;
    post_text(
        &staging_api(),
        &mut store,
        args.get("wave")?,
        args.get("text")?,
    )
    .map(|_| ())
}

/// Fails if any media item is not accepted.
pub fn verify_media(args: &Args, store: &mut Store, wave: &str) -> Result<(), String> {
    let cache = MediaCache::new(&args.data_dir.join("media"));
    let fetcher = HttpFetcher::default();
    let (mut ok, mut bad) = (0, 0);
    let mut by: HashMap<String, usize> = HashMap::new();
    for d in store
        .page(wave, None, args.num("limit", 200)?)
        .map_err(|e| e.to_string())?
    {
        for m in &d.media {
            match cache.get(store, &fetcher, &m.url, &m.mime_type) {
                Ok(v) => {
                    ok += 1;
                    *by.entry(v.verified_by).or_default() += 1;
                }
                Err(e) => {
                    bad += 1;
                    println!("  media of drop {} not accepted: {e}", d.id);
                }
            }
        }
    }
    println!("media: {ok} verified ({by:?}), {bad} not accepted");
    if bad > 0 {
        return Err(format!("{bad} media items not accepted"));
    }
    Ok(())
}

/// Fails if the signed events of any drop are invalid.
pub fn verify_signed(args: &Args, api: &dyn Api, store: &Store, wave: &str) -> Result<(), String> {
    let mut tally: HashMap<&'static str, usize> = HashMap::new();
    for d in store
        .page(wave, None, args.num("limit", 200)?)
        .map_err(|e| e.to_string())?
    {
        if !d.is_signed {
            *tally.entry("not signed").or_default() += 1;
            continue;
        }
        let raw = api.signed_events(&d.id).map_err(|e| e.to_string())?;
        let data: DropSignedEvents =
            serde_json::from_value(raw).map_err(|e| format!("signed events: {e}"))?;
        let verdict = verify::verify_drop(&data, None);
        let k = match &verdict {
            Verdict::Signed { .. } => "signed and verified",
            Verdict::Unsigned => "no content events",
            Verdict::Unverifiable => "unverifiable (contract wallet)",
            Verdict::Invalid(why) => {
                println!("  drop {}: INVALID ({why})", d.id);
                "invalid"
            }
        };
        *tally.entry(k).or_default() += 1;
    }
    println!("signed events: {tally:?}");
    if let Some(n) = tally.get("invalid") {
        return Err(format!("{n} drops with invalid signed events"));
    }
    Ok(())
}

fn e2e(args: &Args) -> Result<(), String> {
    let wave = args.get("wave")?.to_string();
    println!("== 1. sign in on staging through the signer");
    login(args)?;
    println!("== 2. sync the wave");
    let api = staging_api();
    let mut store = open_store(&args.data_dir)?;
    sync_wave(args, &api, &mut store, &wave)?;
    println!("== 3. post a message (outbox, client_drop_id)");
    let text = format!("6529-client core e2e probe {} (staging)", now_ms());
    let id = post_text(&api, &mut store, &wave, &text)?;
    println!("== 4. sync again: the post arrives once, with no duplicate");
    sync_wave(args, &api, &mut store, &wave)?;
    let copies = store
        .page(&wave, None, 50)
        .map_err(|e| e.to_string())?
        .iter()
        .filter(|d| d.content == text)
        .count();
    println!("copies of the probe post in the store: {copies} (drop {id})");
    if copies != 1 {
        return Err("the post is not in the store exactly once".into());
    }
    println!("== 5. verify media");
    let media = verify_media(args, &mut store, &wave);
    println!("== 6. verify signed events");
    verify_signed(args, &api, &store, &wave)?;
    media?;
    println!("e2e: ok");
    Ok(())
}

/// This build: the workspace version, and the commit when the build set
/// `C6529_BUILD_COMMIT` (docs/serve.md, "Build commit").
fn build_info() -> client_serve::BuildInfo {
    client_serve::BuildInfo::new(env!("CARGO_PKG_VERSION"), option_env!("C6529_BUILD_COMMIT"))
}

/// `c6529 serve`: the loopback API until the host goes away. Stdout carries
/// only the ready line.
fn serve(args: &Args) -> Result<(), String> {
    if let Some(name) = args.opts.keys().find(|k| k.as_str() != "listen") {
        return Err(format!("serve: unknown option --{name}"));
    }
    let listen = client_serve::parse_listen(
        args.opts
            .get("listen")
            .map_or(client_serve::DEFAULT_LISTEN, String::as_str),
    )?;
    let config = client_serve::Config {
        data_dir: args.data_dir.clone(),
        listen,
        build: build_info(),
        lifeline: std::env::var_os(client_serve::LIFELINE_ENV).is_some_and(|v| v == "1"),
        signals: true,
        limits: client_serve::Limits::default(),
    };
    client_serve::run(config, &mut std::io::stdout().lock())
}

fn run() -> Result<(), String> {
    let mut raw = std::env::args().skip(1);
    if let Some(first) = raw.next()
        && (first == "--version" || first == "-V")
    {
        if raw.next().is_some() {
            return Err(format!("{first} takes no other arguments"));
        }
        println!("c6529 {}", build_info().display_version());
        return Ok(());
    }
    let args = Args::parse()?;
    match args.command.as_str() {
        "serve" => serve(&args),
        "waves" => waves(&args),
        "login" => login(&args),
        "sync" => sync(&args),
        "show" => show(&args),
        "post" => post(&args),
        "verify-media" => {
            let mut store = open_store(&args.data_dir)?;
            verify_media(&args, &mut store, args.get("wave")?)
        }
        "verify-signed" => {
            let store = open_store(&args.data_dir)?;
            verify_signed(&args, &staging_api(), &store, args.get("wave")?)
        }
        "e2e" => e2e(&args),
        "bench" => bench::bench(&args),
        "bench-open" => bench::open_once(&args),
        "cid" => content::cid(&args),
        "fetch" => content::fetch(&args),
        "fetch-batch" => content::fetch_batch(&args),
        "publish" => publish::publish(&args),
        other => Err(format!("unknown command {other}")),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("c6529: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use client_core::api::{ApiError, DropRecord, Nonce, Page, Session};
    use serde_json::{Value, json};

    /// Answers `signed_events` with the given events.
    struct Signed(Value);

    impl Api for Signed {
        fn wave_drops(&self, _: &str, _: Page) -> Result<Vec<DropRecord>, ApiError> {
            unimplemented!()
        }
        fn create_drop(&self, _: &Value) -> Result<DropRecord, ApiError> {
            unimplemented!()
        }
        fn signed_events(&self, drop_id: &str) -> Result<Value, ApiError> {
            Ok(
                json!({"drop_id": drop_id, "current_event_id": null, "events": self.0, "grants": []}),
            )
        }
        fn session_nonce(&self, _: &str) -> Result<Nonce, ApiError> {
            unimplemented!()
        }
        fn session_login(&self, _: &str, _: &Nonce, _: &str) -> Result<Session, ApiError> {
            unimplemented!()
        }
    }

    fn verify(events: Value) -> Result<(), String> {
        let mut store = Store::open_in_memory().unwrap();
        let drop = DropRecord {
            id: "d1".into(),
            wave_id: "w".into(),
            serial_no: 1,
            created_at: 1000,
            updated_at: None,
            author: None,
            content: "text".into(),
            media: vec![],
            is_signed: true,
            client_drop_id: None,
            json: "{}".into(),
        };
        store.merge("w", &[drop]).unwrap();
        let args = Args {
            command: "verify-signed".into(),
            data_dir: PathBuf::new(),
            opts: HashMap::new(),
            positional: Vec::new(),
        };
        verify_signed(&args, &Signed(events), &store, "w")
    }

    #[test]
    fn verify_signed_fails_on_an_invalid_drop() {
        // A post event without its grant does not verify.
        let event = json!({
            "id": "e1", "kind": client_codec::event::Kind::Post as u16, "kind_version": 1, "wave": "w",
            "author": "a", "key_type": 1, "device_key": "k", "auth_ref": "g", "seq": 1,
            "anchor": 0, "claimed_time": 0, "refs": [], "body": null, "body_hash": "",
            "body_size": 0, "signature": ""
        });
        assert!(verify(json!([event])).is_err());
    }

    #[test]
    fn verify_signed_accepts_a_drop_without_content_events() {
        assert_eq!(verify(json!([])), Ok(()));
    }
}
