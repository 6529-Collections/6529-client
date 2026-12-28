# Message interoperability

The [native device](../crates/mls) uses the web client’s OpenMLS implementation. The [message engine](../crates/e2ee) manages enrollment, claims, trust, message processing, encrypted local state and backup. A device can participate in groups with different cipher suites. A group keeps the suite it started with.

## Run the checks

Use Node.js 22.17.1 and set `MLS_INTEROP_REQUIRED=1`. The [vendor pins](../vendor/PROVENANCE.md) identify both web builds. Fetch them before running the tests.

```sh
python scripts/fetch_interop.py
python scripts/check_mls_vendor.py
cargo test --locked -p client-mls -p client-e2ee -p client-content
```

The tests cover the older web module on suite `0x004F` and the newer module on `0x004F` and `0x004E`. They exercise messages in both directions, transfer of test device state and encrypted media. The saved vectors contain disposable test state. Never replace them with a user’s device export.

Review the [dependency differences](dependencies.md) when importing a new device. The workspace lockfile controls the native build. The nested lockfile records the web reference.
