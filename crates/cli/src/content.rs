//! Content commands (R17 C1): `cid`, `fetch` and `fetch-batch`.
//!
//! They read only public content (IPFS and Arweave) over HTTPS, without
//! credentials, and write nothing anywhere but the local files asked for.

use crate::Args;
use client_content::fetch::{ContentUri, Fetched, Fetcher, Source};
use client_content::{
    CacheCaps, CacheClass, ContentCache, ContentId, DagParams, VerifiedBy, build_reader,
};
use serde_json::{Value, json};
use std::io::Write;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

const USER_AGENT: &str = concat!(
    "6529-client/",
    env!("CARGO_PKG_VERSION"),
    " (content fetch)"
);

fn shape(name: &str) -> Result<DagParams, String> {
    Ok(match name {
        "r17" => DagParams::R17,
        "kubo-v0" => DagParams::KUBO_V0,
        "kubo-v1" => DagParams::KUBO_V1,
        other => {
            return Err(format!(
                "unknown --shape {other} (r17, kubo-v0, kubo-v1, all)"
            ));
        }
    })
}

/// `c6529 cid <file> [--shape r17|kubo-v0|kubo-v1|all] [--chunker <bytes>]`
pub fn cid(args: &Args) -> Result<(), String> {
    let file = args
        .positional
        .first()
        .ok_or("usage: c6529 cid <file> [--shape r17|kubo-v0|kubo-v1|all]")?;
    let shapes: Vec<(&str, DagParams)> = match args.opts.get("shape").map(String::as_str) {
        None | Some("r17") => vec![("r17", DagParams::R17)],
        Some("all") => vec![
            ("r17", DagParams::R17),
            ("kubo-v0", DagParams::KUBO_V0),
            ("kubo-v1", DagParams::KUBO_V1),
        ],
        Some(s) => vec![(s, shape(s)?)],
    };
    for (name, mut p) in shapes {
        if let Some(c) = args.opts.get("chunker") {
            p.chunk_size = c
                .parse()
                .ok()
                .filter(|n| (1..=1024 * 1024).contains(n))
                .ok_or("--chunker is a size from 1 to 1048576")?;
        }
        let f = std::fs::File::open(file).map_err(|e| format!("{file}: {e}"))?;
        let built = build_reader(std::io::BufReader::new(f), p).map_err(|e| e.to_string())?;
        println!(
            "{}\t{}\t{} bytes\t({})",
            built.root,
            name,
            built.size,
            p.kubo_flags()
        );
    }
    Ok(())
}

fn fetcher(args: &Args) -> Result<Fetcher, String> {
    let timeout = args.num("timeout-s", 180)?.clamp(5, 600);
    let mut f = Fetcher::with_timeout(USER_AGENT, std::time::Duration::from_secs(timeout.into()));
    if let Some(list) = args.opts.get("sources") {
        f.ipfs = list
            .split(',')
            .map(|s| Source::parse(s).map_err(|e| e.to_string()))
            .collect::<Result<_, _>>()?;
    }
    if let Some(list) = args.opts.get("arweave") {
        f.arweave = list
            .split(',')
            .map(|g| client_content::http::check_base(g).map_err(|e| format!("--arweave: {e}")))
            .collect::<Result<_, _>>()?;
    }
    if let Some(mb) = args.opts.get("max-mb") {
        let mb: u64 = mb.parse().map_err(|_| "--max-mb must be a number")?;
        // The fetcher reads up to twice the limit, so that must fit too.
        f.limits.max_bytes = mb
            .checked_mul(1024 * 1024)
            .filter(|b| b.checked_mul(2).is_some())
            .ok_or("--max-mb is too large")?;
    }
    f.arweave_owner = args.opts.get("arweave-owner").cloned();
    Ok(f)
}

fn how(v: VerifiedBy) -> String {
    match v {
        VerifiedBy::Rebuilt(p) => format!("rebuilt ({})", p.kubo_flags()),
        other => format!("{other:?}"),
    }
}

fn report(uri: &ContentUri, r: &Result<Fetched, String>, total_ms: u64) -> Value {
    match r {
        Ok(f) => json!({
            "uri": uri.to_string(),
            "ok": true,
            "source": f.source,
            "method": f.method,
            "verified_by": how(f.bytes.verified_by()),
            "bytes": f.bytes.len(),
            "fetch_ms": f.fetch_ms,
            "verify_ms": f.verify_ms,
            "total_ms": total_ms,
            "failed_sources": f.attempts.iter().filter(|a| a.error.is_some())
                .map(|a| json!({"source": a.source, "ms": a.ms, "error": a.error})).collect::<Vec<_>>(),
        }),
        Err(e) => json!({"uri": uri.to_string(), "ok": false, "error": e, "total_ms": total_ms}),
    }
}

/// `c6529 fetch <ipfs://…|ar://…> [--out <file>] [--data-dir <profile dir>]
/// [--sources path:<url>,car:<url>] [--arweave <url>,<url>] [--max-mb <n>]
/// [--arweave-owner <address>]`
pub fn fetch(args: &Args) -> Result<(), String> {
    let uri = ContentUri::parse(
        args.positional
            .first()
            .ok_or("usage: c6529 fetch <ipfs://...|ar://...> [--out <file>]")?,
    )
    .map_err(|e| e.to_string())?;
    let f = fetcher(args)?;
    // With --data-dir, the profile's content cache is used (and filled).
    let mut cache = if args.data_dir.as_os_str().is_empty() {
        None
    } else {
        Some(ContentCache::open(&args.data_dir, CacheCaps::DESKTOP).map_err(|e| e.to_string())?)
    };
    let t = Instant::now();
    let cache_id = match &uri {
        ContentUri::Ipfs { cid, path } if path.is_empty() => Some(ContentId::Cid(*cid)),
        ContentUri::Arweave(id) => Some(ContentId::Arweave(*id)),
        ContentUri::Ipfs { .. } => None,
    };
    let json = args.opts.get("json").is_some_and(|v| v == "1");
    // Check the block list even when the signer must come from the gateway.
    let cached = match (cache.as_mut(), &cache_id) {
        (Some(c), Some(id @ ContentId::Arweave(_))) if f.arweave_owner.is_some() => {
            if c.is_blocked(id).map_err(|e| e.to_string())? {
                return Err(client_content::ContentError::Blocked(id.to_string()).to_string());
            }
            None
        }
        (Some(c), Some(id)) => c.get(id).map_err(|e| e.to_string())?,
        _ => None,
    };
    if let Some(v) = cached {
        let total = t.elapsed().as_millis() as u64;
        if v.len() as u64 > f.limits.max_bytes {
            let e = format!("the cached object has {} bytes, over --max-mb", v.len());
            if json {
                println!("{}", report(&uri, &Err(e.clone()), total));
            }
            return Err(e);
        }
        if json {
            let hit = json!({
                "uri": uri.to_string(),
                "ok": true,
                "source": "cache",
                "method": "cache",
                "verified_by": how(v.verified_by()),
                "bytes": v.len(),
                "fetch_ms": 0,
                "verify_ms": total,
                "total_ms": total,
                "failed_sources": [],
            });
            println!("{hit}");
        } else {
            println!("{uri}\tverified\tcache\t{} bytes\t{total} ms", v.len());
        }
        return write_out(args, v.as_bytes());
    }
    let r = f.fetch(&uri).map_err(|e| e.to_string());
    let total = t.elapsed().as_millis() as u64;
    if json {
        println!("{}", report(&uri, &r, total));
    }
    let fetched = r?;
    for a in fetched.attempts.iter().filter(|a| a.error.is_some()) {
        eprintln!(
            "  tried {} ({} ms): {}",
            a.source,
            a.ms,
            a.error.as_deref().unwrap_or("")
        );
    }
    if !json {
        println!(
            "{uri}\tverified\t{}\t{}\t{}\t{} bytes\tfetch {} ms\tverify {} ms\ttotal {} ms",
            fetched.source,
            fetched.method,
            how(fetched.bytes.verified_by()),
            fetched.bytes.len(),
            fetched.fetch_ms,
            fetched.verify_ms,
            total
        );
    }
    if let Some(c) = cache.as_mut() {
        let meta = client_content::PutMeta {
            class: CacheClass::Viewed,
            mime: None,
            encrypted: false,
            source: Some(fetched.source.clone()),
        };
        c.put(&fetched.bytes, &meta).map_err(|e| e.to_string())?;
    }
    write_out(args, fetched.bytes.as_bytes())
}

fn write_out(args: &Args, bytes: &[u8]) -> Result<(), String> {
    if let Some(out) = args.opts.get("out") {
        std::fs::write(out, bytes).map_err(|e| format!("{out}: {e}"))?;
    }
    Ok(())
}

/// `c6529 fetch-batch <list file> [--report <jsonl>] [--threads <n>]` plus
/// the `fetch` source options. One reference per line (anything after a tab
/// is ignored). Prints a summary; the report has one JSON line per item.
pub fn fetch_batch(args: &Args) -> Result<(), String> {
    let list = args
        .positional
        .first()
        .ok_or("usage: c6529 fetch-batch <list file> [--report <jsonl>] [--threads <n>]")?;
    let text = std::fs::read_to_string(list).map_err(|e| format!("{list}: {e}"))?;
    let items: Vec<&str> = text
        .lines()
        .map(|l| l.split('\t').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    let f = fetcher(args)?;
    let threads = args.num("threads", 2)?.clamp(1, 8) as usize;
    let next = AtomicUsize::new(0);
    let out: Mutex<Vec<(usize, Value)>> = Mutex::new(Vec::new());
    let started = Instant::now();
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    let Some(item) = items.get(i) else { break };
                    let t = Instant::now();
                    let v = match ContentUri::parse(item) {
                        Ok(uri) => {
                            let r = f.fetch(&uri).map_err(|e| e.to_string());
                            report(&uri, &r, t.elapsed().as_millis() as u64)
                        }
                        Err(e) => json!({"uri": item, "ok": false, "error": e.to_string()}),
                    };
                    let ok = v["ok"] == json!(true);
                    eprintln!(
                        "[{}/{}] {} {}",
                        i + 1,
                        items.len(),
                        if ok { "ok  " } else { "FAIL" },
                        item
                    );
                    if let Ok(mut o) = out.lock() {
                        o.push((i, v));
                    }
                }
            });
        }
    });
    let mut results = out.into_inner().map_err(|_| "a worker panicked")?;
    results.sort_by_key(|(i, _)| *i);
    if let Some(path) = args.opts.get("report") {
        let mut w = std::fs::File::create(path).map_err(|e| format!("{path}: {e}"))?;
        for (_, v) in &results {
            writeln!(w, "{v}").map_err(|e| e.to_string())?;
        }
    }
    let ok: Vec<&Value> = results
        .iter()
        .map(|(_, v)| v)
        .filter(|v| v["ok"] == json!(true))
        .collect();
    let mut by: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for v in &ok {
        *by.entry(format!(
            "{} via {}",
            v["method"].as_str().unwrap_or("?"),
            v["source"].as_str().unwrap_or("?")
        ))
        .or_default() += 1;
    }
    let bytes: u64 = ok.iter().filter_map(|v| v["bytes"].as_u64()).sum();
    let mut lat: Vec<u64> = ok.iter().filter_map(|v| v["total_ms"].as_u64()).collect();
    lat.sort_unstable();
    let pct = |p: usize| {
        lat.get((lat.len() * p / 100).min(lat.len().saturating_sub(1)))
            .copied()
            .unwrap_or(0)
    };
    println!(
        "fetch-batch: {} of {} verified, {} failed; {} MB; p50 {} ms, p90 {} ms, max {} ms; {} s wall",
        ok.len(),
        results.len(),
        results.len() - ok.len(),
        bytes / 1_000_000,
        pct(50),
        pct(90),
        lat.last().copied().unwrap_or(0),
        started.elapsed().as_secs()
    );
    for (k, n) in by {
        println!("  {n}\t{k}");
    }
    let failed = results.len() - ok.len();
    if failed > 0 {
        return Err(format!("{failed} of {} items failed", results.len()));
    }
    Ok(())
}
