# Testing 6529 Client

Use a focused test to reproduce a behavior, then run the workspace checks before opening a pull request. The first two [getting started examples](../README.md#build-and-try-it) build the executables and start the local server with a temporary profile. They require no account.

## Choose a test

| If you changed… | Run from the repository root | Inspect the result |
| --- | --- | --- |
| Desktop startup or HTTP | `cargo test --locked -p client-cli --test serve` | The parent can read the version, close the lifeline and reclaim the profile. |
| Pending posts | `cargo test --locked -p client-core outbox` | A retry keeps the request body and an early live update can settle the post. |
| Delivery and recovery | `cargo test --locked -p client-transport --test conformance` | A stale cursor leads to history repair. |
| Event interpretation | `cargo test --locked -p client-events --test interim_v1_vectors` | The same signed inputs produce the expected decisions. |
| Signing policy | `cargo test --locked -p client-signer --test decode_and_refuse` | Valid requests succeed and unsupported requests receive a refusal. |
| Signer process | `cargo test --locked -p client-signer --test session` | Inspect the [process cases](../crates/signer/tests/session.rs) for session behavior. |
| Shared message code | [Native and web checks](mls.md#test-both-directions) | Require Node so a missing runtime cannot silently omit a peer. |
| Media and storage | [Content tests](content.md#what-to-test) | Match the expected reference and detect changed bytes on disk. |
| SQLite bindings | `cargo test --locked -p client-core --test sqlite_version` | Check the library the test loads against the required version. |

## Prepare the web fixtures

Install the [native build tools](../README.md#build-and-try-it), Python 3.11 or later and Node.js 22.17.1. On Linux install D-Bus, GNOME Keyring and libsecret tools. The [workflow](../.github/workflows/ci.yml) lists the Debian package names and exact tool versions.

1. Set `MLS_INTEROP_REQUIRED=1` in your test shell. In PowerShell use `$env:MLS_INTEROP_REQUIRED = "1"`. In a POSIX shell use `export MLS_INTEROP_REQUIRED=1`.
2. Run the two scripts below from the repository root. Both contact public sources. Neither requires you to supply a personal token.

```sh
python scripts/fetch_interop.py
python scripts/check_mls_vendor.py
```

The [fetcher](../scripts/fetch_interop.py) downloads two WebAssembly modules and checks their digests. The [vendor checker](../scripts/check_mls_vendor.py) compares pinned files with the upstream revisions. If a digest differs, check the download and the [pin](../vendor/PROVENANCE.md) before using the file. Changing the expected digest to match a download defeats the comparison.

## Run the workspace

On Windows and macOS, use the shell where you prepared the fixtures.

```sh
cargo test --no-fail-fast --workspace --all-features --locked
```

On Linux, run the workspace command through the [Secret Service wrapper](../scripts/with-secret-service.sh). It creates a temporary GNOME Keyring on a private session bus and requires the key store tests to reach it.

```sh
bash scripts/with-secret-service.sh cargo test --no-fail-fast --workspace --all-features --locked
```

CI also runs the core and transport packages under a Linux limit of 1,024 open files. For that job, use the [workflow's file limit setting](../.github/workflows/ci.yml) in a disposable shell. The limit applies to that process and its children.

## Understand optional coverage

| Case | What it needs | What a default green run tells you |
| --- | --- | --- |
| [Live retrieval](../crates/content/tests/live_fetch.rs) | External services | Cargo ignores the live cases by default. Offline checks do not measure availability. |
| [Local Kubo](../crates/content/tests/kubo_local.rs) | `KUBO_BIN` pointing to Kubo | Set `KUBO_REQUIRED=1` to require it. For offline checks, use the [recorded Kubo vectors](../crates/content/tests/kubo_vectors.rs) as evidence of format compatibility. |
| [ArLocal](../crates/signer/tests/arweave.rs) | `ARLOCAL_URL` for a disposable emulator | Set `ARLOCAL_REQUIRED=1` to require the emulator test. |
| [Web peers](../crates/mls/tests/interop.rs) | Node and the pinned modules | Set `MLS_INTEROP_REQUIRED=1` to make a missing runtime a failure. |

Record the platform, source revision, failed cases and optional services used. Avoid sharing environment dumps, profile contents or process startup records. For a performance claim, give the dataset size, build profile, cache state, hardware, number of runs and distribution of results. A unit test's elapsed time is a poor estimate of a user's sync latency.

## Finish the review

Run the [format, lint, dependency and writing checks](../CONTRIBUTING.md#run-the-checks). A passing dependency check includes the [recorded audit exemptions](dependencies.md#audit-work). For a package update, describe the reason and the evidence for each changed exemption.
