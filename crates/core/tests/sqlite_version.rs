// RUSTSEC-2026-0459 is fixed in SQLite 3.54.0. Check the library that
// actually answers queries, even when the build environment changes.
#[test]
fn linked_sqlite_includes_the_wal_fix() {
    assert!(
        rusqlite::version_number() >= 3_054_000,
        "expected SQLite 3.54.0 or later, linked {}",
        rusqlite::version()
    );
}
