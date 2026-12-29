//! The SQLite sink reports a write that did not happen.

use client_core::api::DropRecord;
use client_core::store::Store;
use client_transport::model::{Envelope, ItemRef};
use client_transport::ports::EventSink;
use client_transport::sink::StoreSink;

const WAVE: &str = "4a1e0e2c-7a7d-4b38-9c0b-2f1d6d1c9a10";

#[test]
fn a_refused_write_is_an_error_not_a_known_item() {
    let dir = std::env::temp_dir().join(format!("store-sink-{}", std::process::id()));
    let path = dir.join("store.db");
    let mut store = Store::open(&path).unwrap();
    // A second connection makes SQLite refuse writes.
    let other = rusqlite::Connection::open(&path).unwrap();
    other
        .execute_batch(
            "CREATE TRIGGER no_put BEFORE INSERT ON drops BEGIN SELECT RAISE(ABORT, 'full'); END;
             CREATE TRIGGER no_del BEFORE INSERT ON tombstones BEGIN SELECT RAISE(ABORT, 'full'); END;",
        )
        .unwrap();
    let json = serde_json::json!({"id": "d1", "serial_no": 1, "created_at": 1,
        "wave": {"id": WAVE}, "parts": [{"content": "x"}]});
    let item = Envelope::Legacy(Box::new(DropRecord::from_api(WAVE, &json).unwrap()));
    let target = ItemRef::LegacyDrop("d1".into());
    let mut sink = StoreSink { store: &mut store };
    assert!(sink.put(&item).is_err());
    assert!(sink.remove(&WAVE.into(), &target).is_err());
    other
        .execute_batch("DROP TRIGGER no_put; DROP TRIGGER no_del;")
        .unwrap();
    assert!(sink.put(&item).unwrap());
    assert!(!sink.put(&item).unwrap());
    sink.remove(&WAVE.into(), &target).unwrap();
    assert!(!sink.holds_legacy_serial(&WAVE.into(), 1));
    drop(other);
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}
