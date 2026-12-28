//! The measurements of M1: opening a cached 1,000-post wave (cold: a new
//! process; warm: the same process again), sync throughput (network and
//! local merge), and memory.

use crate::memory;
use crate::{Args, open_store, staging_api, sync_wave};
use client_core::api::DropRecord;
use client_core::store::Store;
use client_core::sync::Syncer;
use std::time::Instant;

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1000.0
}

fn pct(v: &mut [f64], p: f64) -> f64 {
    v.sort_by(f64::total_cmp);
    let i = ((v.len() as f64 - 1.0) * p).round() as usize;
    v.get(i).copied().unwrap_or(f64::NAN)
}

fn mib(b: u64) -> f64 {
    b as f64 / (1024.0 * 1024.0)
}

/// One cold open, run as its own process by `bench`: prints one JSON line.
pub fn open_once(args: &Args) -> Result<(), String> {
    let start = Instant::now();
    let wave = args.get("wave")?;
    let count = args.num("count", 1000)?;
    let t = Instant::now();
    let store = Store::open(&args.data_dir.join("store.db")).map_err(|e| e.to_string())?;
    let open_ms = ms(t);
    let t = Instant::now();
    let first = store.page(wave, None, 50).map_err(|e| e.to_string())?;
    let first_ms = ms(t);
    let t = Instant::now();
    let all = store.page(wave, None, count).map_err(|e| e.to_string())?;
    let all_ms = ms(t);
    // Touch every record's text, as a renderer would.
    let chars: usize = all.iter().map(|d| d.content.chars().count()).sum();
    let mem = memory::current().unwrap_or_default();
    println!(
        "{}",
        serde_json::json!({
            "open_ms": open_ms, "first_screen_ms": first_ms, "first_screen": first.len(),
            "all_ms": all_ms, "all": all.len(), "chars": chars, "total_ms": ms(start),
            "working_set": mem.working_set, "peak_working_set": mem.peak_working_set, "private": mem.private,
        })
    );
    Ok(())
}

fn synthetic(wave: &str, n: usize, serial0: i64) -> Vec<DropRecord> {
    (0..n)
        .map(|i| {
            let s = serial0 + i as i64 * 3;
            DropRecord {
                id: format!("synthetic-{s}"),
                wave_id: wave.into(),
                serial_no: s,
                created_at: 1_762_000_000_000 + s,
                updated_at: None,
                author: Some("bench".into()),
                content: format!(
                    "synthetic message {s}: {}",
                    "lorem ipsum dolor sit amet ".repeat(4)
                ),
                media: vec![],
                is_signed: false,
                client_drop_id: None,
                json: format!("{{\"id\":\"synthetic-{s}\",\"serial_no\":{s}}}"),
            }
        })
        .collect()
}

pub fn bench(args: &Args) -> Result<(), String> {
    let wave = args.get("wave")?.to_string();
    let runs = args.num("runs", 10)? as usize;
    let count = args.num("count", 1000)?;
    let api = staging_api();

    // 1. Sync throughput from staging into a fresh store.
    let fresh = args.data_dir.join("bench-fresh");
    let _ = std::fs::remove_dir_all(&fresh);
    let mut store = Store::open(&fresh.join("store.db")).map_err(|e| e.to_string())?;
    let syncer = Syncer::new(&api);
    let t = Instant::now();
    let first = syncer
        .catch_up(&mut store, &wave)
        .map_err(|e| e.to_string())?;
    let mut pages = first.pages;
    while (store.count(&wave).map_err(|e| e.to_string())? as u32) < count {
        let r = syncer
            .backfill(&mut store, &wave, 1)
            .map_err(|e| e.to_string())?;
        pages += r.pages;
        if r.inserted == 0 {
            break;
        }
    }
    let net_ms = ms(t);
    let n = store.count(&wave).map_err(|e| e.to_string())?;
    println!(
        "sync (staging, network): {n} drops in {pages} pages of {} in {net_ms:.0} ms = {:.0} drops/s",
        syncer.page_size,
        n as f64 * 1000.0 / net_ms
    );
    drop(store);

    // The cached wave the open measurements read: the fresh store.
    let mut cached = Args {
        command: args.command.clone(),
        data_dir: fresh.clone(),
        opts: args.opts.clone(),
        positional: Vec::new(),
    };
    cached.opts.insert("count".into(), count.to_string());

    // 2. Local merge throughput (no network).
    let mut mem_store = Store::open(&args.data_dir.join("bench-merge").join("store.db"))
        .map_err(|e| e.to_string())?;
    let drops = synthetic("bench", 10_000, 1);
    let t = Instant::now();
    for chunk in drops.chunks(200) {
        mem_store.merge("bench", chunk).map_err(|e| e.to_string())?;
    }
    let merge_ms = ms(t);
    println!(
        "merge (local, 200 per transaction): 10000 drops in {merge_ms:.0} ms = {:.0} drops/s",
        10_000.0 * 1000.0 / merge_ms
    );

    // 3. Cold opens: a new process each time.
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut cold = Vec::new();
    for _ in 0..runs {
        let t = Instant::now();
        let out = std::process::Command::new(&exe)
            .args(["bench-open", "--data-dir"])
            .arg(&fresh)
            .args(["--wave", &wave, "--count", &count.to_string()])
            .output()
            .map_err(|e| e.to_string())?;
        let wall = ms(t);
        let line = String::from_utf8_lossy(&out.stdout);
        let v: serde_json::Value =
            serde_json::from_str(line.trim()).map_err(|e| format!("bench-open: {e}: {line}"))?;
        cold.push((wall, v));
    }
    let col = |k: &str| -> Vec<f64> {
        cold.iter()
            .map(|(_, v)| v[k].as_f64().unwrap_or(f64::NAN))
            .collect()
    };
    let mut wall: Vec<f64> = cold.iter().map(|(w, _)| *w).collect();
    let (mut open, mut first, mut all) = (col("open_ms"), col("first_screen_ms"), col("all_ms"));
    let (mut peak, mut private) = (col("peak_working_set"), col("private"));
    let rows = cold
        .first()
        .map_or(0, |(_, v)| v["all"].as_u64().unwrap_or(0));
    println!("cold open ({runs} new processes, {rows} cached drops):");
    println!(
        "  process start to exit       p50 {:.1} ms  p95 {:.1} ms",
        pct(&mut wall, 0.5),
        pct(&mut wall, 0.95)
    );
    println!(
        "  open the store              p50 {:.2} ms  p95 {:.2} ms",
        pct(&mut open, 0.5),
        pct(&mut open, 0.95)
    );
    println!(
        "  first screen (50 newest)    p50 {:.2} ms  p95 {:.2} ms",
        pct(&mut first, 0.5),
        pct(&mut first, 0.95)
    );
    println!(
        "  all {rows}                    p50 {:.2} ms  p95 {:.2} ms",
        pct(&mut all, 0.5),
        pct(&mut all, 0.95)
    );
    println!(
        "  memory after reading all: peak working set p50 {:.1} MiB, private p50 {:.1} MiB",
        mib(pct(&mut peak, 0.5) as u64),
        mib(pct(&mut private, 0.5) as u64)
    );

    // 4. Warm opens: the same process, the store already open once.
    let store = open_store(&fresh)?;
    let _ = store.page(&wave, None, count);
    let (mut w_first, mut w_all, mut w_open) = (Vec::new(), Vec::new(), Vec::new());
    for _ in 0..runs.max(20) {
        let t = Instant::now();
        let s = Store::open(&fresh.join("store.db")).map_err(|e| e.to_string())?;
        w_open.push(ms(t));
        let t = Instant::now();
        let _ = s.page(&wave, None, 50).map_err(|e| e.to_string())?;
        w_first.push(ms(t));
        let t = Instant::now();
        let _ = s.page(&wave, None, count).map_err(|e| e.to_string())?;
        w_all.push(ms(t));
    }
    println!("warm open (same process, {} runs):", w_all.len());
    println!(
        "  open the store              p50 {:.2} ms  p95 {:.2} ms",
        pct(&mut w_open, 0.5),
        pct(&mut w_open, 0.95)
    );
    println!(
        "  first screen (50 newest)    p50 {:.2} ms  p95 {:.2} ms",
        pct(&mut w_first, 0.5),
        pct(&mut w_first, 0.95)
    );
    println!(
        "  all {rows}                    p50 {:.2} ms  p95 {:.2} ms",
        pct(&mut w_all, 0.5),
        pct(&mut w_all, 0.95)
    );
    let mem = memory::current().unwrap_or_default();
    println!(
        "bench process memory: working set {:.1} MiB, peak {:.1} MiB, private {:.1} MiB",
        mib(mem.working_set),
        mib(mem.peak_working_set),
        mib(mem.private)
    );
    let size = std::fs::metadata(fresh.join("store.db"))
        .map(|m| m.len())
        .unwrap_or(0);
    println!("store file: {:.2} MiB for {rows} drops", mib(size));
    let _ = sync_wave;
    Ok(())
}
