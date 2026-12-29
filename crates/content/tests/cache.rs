//! The per-profile cache: verified objects only, re-hashed on read, evicted
//! by class, purged at once on tombstones, labels, denylists and shreds.

use client_content::{
    CacheCaps, CacheClass, Cid, ContentCache, ContentError, ContentId, PurgeReason, PutMeta,
    VerifiedBy, verify_raw, verify_sha256,
};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "client-content-cache-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn open(dir: &Dir, caps: CacheCaps) -> (ContentCache, Arc<AtomicI64>) {
    let mut c = ContentCache::open(&dir.0, caps).unwrap();
    let t = Arc::new(AtomicI64::new(1_000));
    let tc = t.clone();
    c.set_clock(move || tc.load(Ordering::SeqCst));
    (c, t)
}

fn object(n: u8, len: usize) -> client_content::VerifiedBytes {
    let bytes = vec![n; len];
    verify_raw(&Cid::raw_of(&bytes), bytes).unwrap()
}

fn meta(class: CacheClass) -> PutMeta {
    PutMeta {
        class,
        mime: Some("image/png".into()),
        encrypted: class == CacheClass::PrivateCiphertext,
        source: Some("test".into()),
    }
}

const SMALL: CacheCaps = CacheCaps {
    main_bytes: 300,
    thumbnail_bytes: 150,
    followed_window_ms: None,
};

#[test]
fn stores_and_rehashes_on_read() {
    let dir = Dir::new("rehash");
    let (mut c, _) = open(&dir, CacheCaps::DESKTOP);
    let v = object(1, 64);
    c.put(&v, &meta(CacheClass::Viewed)).unwrap();
    let got = c.get(v.content_id()).unwrap().unwrap();
    assert_eq!(got.as_bytes(), v.as_bytes());
    assert_eq!(got.verified_by(), VerifiedBy::Cache);

    // A file changed on disk is dropped, not served.
    let row = c.entry(v.content_id()).unwrap().unwrap();
    let path = dir
        .0
        .join("content/objects")
        .join(&row.sha256[..2])
        .join(&row.sha256);
    std::fs::write(&path, b"tampered").unwrap();
    assert_eq!(c.get(v.content_id()).unwrap(), None);
    assert_eq!(c.entry(v.content_id()).unwrap(), None);
    assert!(!path.exists());
}

#[test]
fn profiles_do_not_share_and_sign_out_wipes() {
    let a = Dir::new("profile-a");
    let b = Dir::new("profile-b");
    let (mut ca, _) = open(&a, CacheCaps::DESKTOP);
    let (mut cb, _) = open(&b, CacheCaps::DESKTOP);
    let v = object(2, 10);
    ca.put(&v, &meta(CacheClass::Followed)).unwrap();
    assert!(ca.get(v.content_id()).unwrap().is_some());
    assert!(cb.get(v.content_id()).unwrap().is_none());
    ca.wipe().unwrap();
    assert!(!a.0.join("content").exists());
    let (mut again, _) = open(&a, CacheCaps::DESKTOP);
    assert!(again.get(v.content_id()).unwrap().is_none());
}

#[test]
fn evicts_viewed_first_then_oldest_followed_and_never_unreceipted_uploads() {
    let dir = Dir::new("evict");
    let (mut c, t) = open(&dir, SMALL);
    let own = object(1, 100);
    let followed = object(2, 100);
    let viewed_old = object(3, 50);
    let viewed_new = object(4, 50);
    for (v, class) in [
        (&own, CacheClass::OwnUpload),
        (&followed, CacheClass::Followed),
        (&viewed_old, CacheClass::Viewed),
        (&viewed_new, CacheClass::Viewed),
    ] {
        t.fetch_add(10, Ordering::SeqCst);
        c.put(v, &meta(class)).unwrap();
    }
    // 300 bytes: at the cap. Touch the old viewed object so it is the newer.
    t.fetch_add(10, Ordering::SeqCst);
    assert!(c.get(viewed_old.content_id()).unwrap().is_some());
    // 50 more bytes: the least recently used Viewed object goes.
    t.fetch_add(10, Ordering::SeqCst);
    let extra = object(5, 50);
    c.put(&extra, &meta(CacheClass::Viewed)).unwrap();
    assert!(c.entry(viewed_new.content_id()).unwrap().is_none());
    assert!(c.entry(viewed_old.content_id()).unwrap().is_some());

    // A big Followed object pushes out every Viewed one, then the older
    // Followed one; the own upload stays.
    t.fetch_add(10, Ordering::SeqCst);
    let big = object(6, 150);
    c.put(&big, &meta(CacheClass::Followed)).unwrap();
    assert!(c.entry(viewed_old.content_id()).unwrap().is_none());
    assert!(c.entry(extra.content_id()).unwrap().is_none());
    assert!(c.entry(followed.content_id()).unwrap().is_none());
    assert!(c.entry(own.content_id()).unwrap().is_some());
    assert_eq!(c.stats().unwrap().main_bytes, 250);

    // Two pinner receipts demote the upload to Followed; then it can go.
    c.record_receipt(own.content_id()).unwrap();
    assert_eq!(
        c.entry(own.content_id()).unwrap().unwrap().class,
        CacheClass::OwnUpload
    );
    c.record_receipt(own.content_id()).unwrap();
    assert_eq!(
        c.entry(own.content_id()).unwrap().unwrap().class,
        CacheClass::Followed
    );
    t.fetch_add(10, Ordering::SeqCst);
    c.put(&object(7, 100), &meta(CacheClass::Followed)).unwrap();
    assert!(c.entry(own.content_id()).unwrap().is_none());
}

#[test]
fn pins_hold_until_they_expire_and_thumbnails_have_their_own_cap() {
    let dir = Dir::new("pins");
    let (mut c, t) = open(&dir, SMALL);
    let pinned = object(1, 200);
    c.put(&pinned, &meta(CacheClass::Viewed)).unwrap();
    c.pin_until(pinned.content_id(), 5_000).unwrap();
    c.put(&object(2, 200), &meta(CacheClass::Viewed)).unwrap();
    assert!(c.entry(pinned.content_id()).unwrap().is_some(), "pinned");
    // Once the pin expires it is evicted like a Followed object.
    t.store(6_000, Ordering::SeqCst);
    c.put(&object(3, 200), &meta(CacheClass::Followed)).unwrap();
    assert!(c.entry(pinned.content_id()).unwrap().is_none(), "expired");

    for n in 10..14 {
        t.fetch_add(1, Ordering::SeqCst);
        c.put(&object(n, 50), &meta(CacheClass::Thumbnail)).unwrap();
    }
    let s = c.stats().unwrap();
    assert_eq!(s.thumbnail_bytes, 150);
    assert!(c.entry(object(10, 50).content_id()).unwrap().is_none());
}

/// Fills the cache with newer `Followed` objects, past the cap.
fn crowd(c: &mut ContentCache, t: &AtomicI64) {
    for n in 20..24 {
        t.fetch_add(10, Ordering::SeqCst);
        c.put(&object(n, 100), &meta(CacheClass::Followed)).unwrap();
    }
}

#[test]
fn an_upload_without_receipts_outlives_its_pin() {
    let dir = Dir::new("pin-upload");
    let (mut c, t) = open(&dir, SMALL);
    let own = object(1, 100);
    c.put(&own, &meta(CacheClass::OwnUpload)).unwrap();
    c.pin_until(own.content_id(), 2_000).unwrap();
    t.store(5_000, Ordering::SeqCst);
    crowd(&mut c, &t);
    assert!(c.entry(own.content_id()).unwrap().is_some());

    // Its receipts still release it.
    c.record_receipt(own.content_id()).unwrap();
    c.record_receipt(own.content_id()).unwrap();
    crowd(&mut c, &t);
    t.fetch_add(10, Ordering::SeqCst);
    c.put(&object(30, 100), &meta(CacheClass::Followed))
        .unwrap();
    assert!(c.entry(own.content_id()).unwrap().is_none());
}

#[test]
fn an_upload_put_again_as_pinned_still_waits_for_receipts() {
    for upload_first in [true, false] {
        let dir = Dir::new(&format!("pin-put-{upload_first}"));
        let (mut c, t) = open(&dir, SMALL);
        let own = object(1, 100);
        let mut classes = [CacheClass::OwnUpload, CacheClass::Pinned];
        if !upload_first {
            classes.reverse();
        }
        for class in classes {
            c.put(&own, &meta(class)).unwrap();
        }
        crowd(&mut c, &t);
        assert!(
            c.entry(own.content_id()).unwrap().is_some(),
            "upload first: {upload_first}"
        );
    }
}

#[test]
fn a_pinned_upload_with_receipts_is_kept_until_the_pin_expires() {
    let dir = Dir::new("pin-receipts");
    let caps = CacheCaps {
        followed_window_ms: Some(1_000),
        ..SMALL
    };
    let (mut c, t) = open(&dir, caps);
    let own = object(1, 100);
    c.put(&own, &meta(CacheClass::OwnUpload)).unwrap();
    c.pin_until(own.content_id(), 5_000).unwrap();
    c.record_receipt(own.content_id()).unwrap();
    c.record_receipt(own.content_id()).unwrap();
    // Older than the window, and the cache is full: the pin holds.
    t.store(3_000, Ordering::SeqCst);
    crowd(&mut c, &t);
    assert!(c.entry(own.content_id()).unwrap().is_some(), "pinned");
    // Put again, it does not wait for receipts it already has.
    c.put(&own, &meta(CacheClass::OwnUpload)).unwrap();
    t.store(6_000, Ordering::SeqCst);
    crowd(&mut c, &t);
    assert!(c.entry(own.content_id()).unwrap().is_none(), "expired");
}

#[test]
fn the_followed_window_evicts_by_age() {
    let dir = Dir::new("window");
    let caps = CacheCaps {
        followed_window_ms: Some(1_000),
        ..CacheCaps::DESKTOP
    };
    let (mut c, t) = open(&dir, caps);
    let v = object(1, 10);
    c.put(&v, &meta(CacheClass::Followed)).unwrap();
    t.fetch_add(2_000, Ordering::SeqCst);
    c.enforce_caps().unwrap();
    assert!(c.entry(v.content_id()).unwrap().is_none());
}

#[test]
fn purges_at_once_and_labels_block_refetch() {
    let dir = Dir::new("purge");
    let (mut c, _) = open(&dir, CacheCaps::DESKTOP);
    // The last tombstone purges.
    let v = object(1, 10);
    c.put(&v, &meta(CacheClass::Followed)).unwrap();
    c.add_ref(v.content_id()).unwrap();
    c.add_ref(v.content_id()).unwrap();
    assert!(!c.release_ref(v.content_id()).unwrap());
    assert!(c.release_ref(v.content_id()).unwrap());
    assert!(c.get(v.content_id()).unwrap().is_none());
    // A shred purges but does not block.
    c.put(&v, &meta(CacheClass::Followed)).unwrap();
    c.purge(v.content_id(), PurgeReason::Shred).unwrap();
    c.put(&v, &meta(CacheClass::Followed)).unwrap();

    // A label purges and blocks: no put, no get.
    let bad = object(9, 10);
    c.put(&bad, &meta(CacheClass::Viewed)).unwrap();
    c.purge(bad.content_id(), PurgeReason::Label).unwrap();
    assert!(c.is_blocked(bad.content_id()).unwrap());
    assert!(matches!(
        c.put(&bad, &meta(CacheClass::Viewed)),
        Err(ContentError::Blocked(_))
    ));
    assert!(matches!(
        c.get(bad.content_id()),
        Err(ContentError::Blocked(_))
    ));
    // A denylist hit blocks an id never cached.
    let never = ContentId::Sha256([7; 32]);
    c.purge(&never, PurgeReason::Denylist).unwrap();
    assert!(c.is_blocked(&never).unwrap());
    assert_eq!(c.stats().unwrap().blocked, 2);
}

/// Puts a directory where the object's file was, so removing it fails.
fn make_unremovable(dir: &Dir, c: &ContentCache, id: &ContentId) -> PathBuf {
    let sha = c.entry(id).unwrap().unwrap().sha256;
    let path = dir.0.join("content/objects").join(&sha[..2]).join(&sha);
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    path
}

#[test]
fn a_purge_that_fails_still_blocks_and_can_be_retried() {
    for why in [PurgeReason::Label, PurgeReason::Tombstone] {
        let dir = Dir::new(&format!("purge-retry-{why:?}"));
        let (mut c, _) = open(&dir, CacheCaps::DESKTOP);
        let v = object(1, 10);
        c.put(&v, &meta(CacheClass::Followed)).unwrap();
        let path = make_unremovable(&dir, &c, v.content_id());
        assert!(c.purge(v.content_id(), why).is_err());
        let blocks = why == PurgeReason::Label;
        assert_eq!(c.is_blocked(v.content_id()).unwrap(), blocks);
        if blocks {
            assert!(matches!(
                c.get(v.content_id()),
                Err(ContentError::Blocked(_))
            ));
        } else {
            assert_eq!(c.get(v.content_id()).unwrap(), None);
            assert!(c.entry(v.content_id()).unwrap().is_some());
        }

        // After a restart, with a removable file again, the retry removes it.
        drop(c);
        std::fs::remove_dir(&path).unwrap();
        std::fs::write(&path, v.as_bytes()).unwrap();
        let (mut c, _) = open(&dir, CacheCaps::DESKTOP);
        c.purge(v.content_id(), why).unwrap();
        assert!(!path.exists(), "{why:?}");
        assert_eq!(c.entry(v.content_id()).unwrap(), None);
        assert_eq!(c.is_blocked(v.content_id()).unwrap(), blocks);
    }
}

#[test]
fn a_failed_purge_hides_an_empty_object_after_restart() {
    let dir = Dir::new("purge-empty");
    let (mut c, _) = open(&dir, CacheCaps::DESKTOP);
    let v = object(1, 0);
    c.put(&v, &meta(CacheClass::Followed)).unwrap();
    assert!(c.get(v.content_id()).unwrap().is_some());
    let path = make_unremovable(&dir, &c, v.content_id());
    assert!(c.purge(v.content_id(), PurgeReason::Tombstone).is_err());
    drop(c);

    std::fs::remove_dir(&path).unwrap();
    std::fs::write(&path, v.as_bytes()).unwrap();
    let (mut c, _) = open(&dir, CacheCaps::DESKTOP);
    assert_eq!(c.get(v.content_id()).unwrap(), None);
    assert!(!path.exists());
    c.put(&v, &meta(CacheClass::Followed)).unwrap();
    assert!(c.get(v.content_id()).unwrap().is_some());
}

#[test]
fn an_object_whose_purge_failed_is_not_served() {
    let dir = Dir::new("purge-unserved");
    let (mut c, _) = open(&dir, CacheCaps::DESKTOP);
    let v = object(1, 10);
    c.put(&v, &meta(CacheClass::Followed)).unwrap();
    c.add_ref(v.content_id()).unwrap();
    let path = make_unremovable(&dir, &c, v.content_id());
    assert!(c.release_ref(v.content_id()).is_err());

    // The intact file is still there after a restart: it is removed, not read.
    drop(c);
    std::fs::remove_dir(&path).unwrap();
    std::fs::write(&path, v.as_bytes()).unwrap();
    let (mut c, _) = open(&dir, CacheCaps::DESKTOP);
    assert_eq!(c.get(v.content_id()).unwrap(), None);
    assert!(!path.exists());
    assert_eq!(c.entry(v.content_id()).unwrap(), None);
}

#[test]
fn a_failed_purge_does_not_take_a_copy_stored_later_under_another_id() {
    let dir = Dir::new("purge-shared");
    let (mut c, _) = open(&dir, CacheCaps::DESKTOP);
    let v = object(1, 10);
    c.put(&v, &meta(CacheClass::Followed)).unwrap();
    let path = make_unremovable(&dir, &c, v.content_id());
    assert!(c.purge(v.content_id(), PurgeReason::Tombstone).is_err());
    std::fs::remove_dir(&path).unwrap();

    let by_sha = verify_sha256(*Cid::raw_of(v.as_bytes()).digest(), v.as_bytes().to_vec()).unwrap();
    c.put(&by_sha, &meta(CacheClass::OwnUpload)).unwrap();
    assert_eq!(c.get(v.content_id()).unwrap(), None);
    assert_eq!(
        c.get(by_sha.content_id()).unwrap().unwrap().as_bytes(),
        v.as_bytes()
    );
}

#[test]
fn an_object_that_cannot_be_removed_does_not_stop_eviction() {
    let dir = Dir::new("evict-skip");
    let (mut c, t) = open(&dir, SMALL);
    let stuck = object(1, 100);
    c.put(&stuck, &meta(CacheClass::Viewed)).unwrap();
    make_unremovable(&dir, &c, stuck.content_id());
    for n in 2..6 {
        t.fetch_add(10, Ordering::SeqCst);
        c.put(&object(n, 100), &meta(CacheClass::Viewed)).unwrap();
    }
    assert!(c.entry(stuck.content_id()).unwrap().is_some());
    assert!(c.entry(object(5, 100).content_id()).unwrap().is_some());
    assert_eq!(c.stats().unwrap().main_bytes, 300);
}

#[test]
fn private_media_is_ciphertext_only_and_ids_share_one_copy() {
    let dir = Dir::new("private");
    let (mut c, _) = open(&dir, CacheCaps::DESKTOP);
    let v = object(1, 10);
    let plain = PutMeta {
        encrypted: false,
        ..meta(CacheClass::PrivateCiphertext)
    };
    assert!(matches!(
        c.put(&v, &plain),
        Err(ContentError::Unsupported(_))
    ));
    c.put(&v, &meta(CacheClass::PrivateCiphertext)).unwrap();
    assert!(c.entry(v.content_id()).unwrap().unwrap().encrypted);

    // The same bytes under a sha256 id share the file; purging one keeps it.
    let by_sha = verify_sha256(*Cid::raw_of(v.as_bytes()).digest(), v.as_bytes().to_vec()).unwrap();
    c.put(&by_sha, &meta(CacheClass::Followed)).unwrap();
    c.purge(v.content_id(), PurgeReason::Shred).unwrap();
    assert_eq!(
        c.get(by_sha.content_id()).unwrap().unwrap().as_bytes(),
        v.as_bytes()
    );
    // A stronger class holds when the same id is put again weaker.
    c.put(&by_sha, &meta(CacheClass::Viewed)).unwrap();
    assert_eq!(
        c.entry(by_sha.content_id()).unwrap().unwrap().class,
        CacheClass::Followed
    );
}
