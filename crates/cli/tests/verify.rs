//! The exit status of the commands that verify content. Nothing here uses the
//! network: each rejected item is refused before a request.

use client_core::api::{DropRecord, MediaRef};
use client_core::store::Store;
use std::path::PathBuf;
use std::process::{Command, Output};

const CID: &str = "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy";

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("c6529-verify-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_c6529"))
            .arg("--data-dir")
            .arg(&self.0)
            .args(args)
            .output()
            .unwrap()
    }

    /// Runs `verify-media` on a wave with one drop that has `media`.
    fn verify_media(&self, media: Vec<MediaRef>) -> Output {
        let drop = DropRecord {
            id: "d1".into(),
            wave_id: "w".into(),
            serial_no: 1,
            created_at: 1000,
            updated_at: None,
            author: Some("a".into()),
            content: "text".into(),
            media,
            is_signed: false,
            client_drop_id: None,
            json: "{}".into(),
        };
        let mut store = Store::open(&self.0.join("store.db")).unwrap();
        store.merge("w", &[drop]).unwrap();
        std::mem::drop(store);
        self.run(&["verify-media", "--wave", "w"])
    }

    /// Runs `fetch-batch` on `list`, with a report.
    fn fetch_batch(&self, list: &str) -> Output {
        let (file, report) = (self.0.join("list"), self.0.join("report"));
        std::fs::write(&file, list).unwrap();
        self.run(&[
            "fetch-batch",
            file.to_str().unwrap(),
            "--report",
            report.to_str().unwrap(),
        ])
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn verify_media_fails_when_an_item_is_rejected() {
    let dir = Dir::new("media-bad");
    // A path inside an IPFS directory cannot be verified.
    let out = dir.verify_media(vec![MediaRef {
        url: format!("ipfs://{CID}/a.png"),
        mime_type: "image/png".into(),
    }]);
    assert!(stdout(&out).contains("1 not accepted"), "{}", stdout(&out));
    assert!(!out.status.success());
}

#[test]
fn verify_media_succeeds_when_nothing_is_rejected() {
    let out = Dir::new("media-ok").verify_media(vec![]);
    assert!(stdout(&out).contains("0 not accepted"), "{}", stdout(&out));
    assert!(out.status.success());
}

#[test]
fn fetch_batch_fails_when_an_item_fails() {
    let dir = Dir::new("batch-bad");
    let out = dir.fetch_batch("not-a-reference\n");
    assert!(stdout(&out).contains("1 failed"), "{}", stdout(&out));
    assert!(!out.status.success());
    // The report is still complete.
    let report = std::fs::read_to_string(dir.0.join("report")).unwrap();
    assert_eq!(report.lines().count(), 1);
}

#[test]
fn fetch_batch_succeeds_when_nothing_fails() {
    let out = Dir::new("batch-ok").fetch_batch("# no items\n");
    assert!(stdout(&out).contains("0 failed"), "{}", stdout(&out));
    assert!(out.status.success());
}
