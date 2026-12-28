# Processes, state and trust

The workspace separates the host process, the replication libraries and the signing process. The distinction matters at link time. [`client-cli`](../crates/cli/Cargo.toml) depends on `client-core`, `client-codec`, `client-content` and `client-serve`. A deployment that packages only the command-line programs does not expose the full Rust API.

## Choose the entry point

| Task | Entry point | Who controls the work? |
| --- | --- | --- |
| Check an installed engine | [`c6529 serve`](serve.md) | The host starts a child, holds its credential and closes its input on shutdown. |
| Read recent drops into a local profile | [`Syncer`](../crates/core/src/sync.rs) | A Rust caller selects a Wave, supplies an API and store, and initiates sync. |
| Combine updates from more than one source | [`DeliveryManager`](../crates/transport/src/manager.rs) | The caller supplies adapters and a destination for events. |
| Decide whether to sign | [`client-signer`](../crates/signer/src/server.rs) | A separate process decodes requests and applies signing policy. |
| Enroll a device and process group messages | [`Engine`](../crates/e2ee/src/engine.rs) | A Rust caller owns the engine and schedules sync and maintenance. |
| Check a file against an expected reference | [`client-content`](../crates/content/src/verify.rs) | The caller selects the reference it trusts and the sources to try. |

## Execution model

The [command dispatcher](../crates/cli/src/main.rs) selects one operation per invocation. The HTTP server owns a listener and handles a bounded number of connections. It serves process metadata without opening the Wave database. The signer has a different lifetime and communicates over authenticated standard streams.

The [transport traits](../crates/transport/src/ports.rs) are blocking. Adapters send tagged signals to a channel. A single [delivery manager](../crates/transport/src/manager.rs) consumes those signals through `poll`, keeps per-source cursors and writes accepted records to its sink. An application with a UI event loop needs to schedule blocking network work off that loop.

The [encrypted message engine](../crates/e2ee/src/engine.rs) uses exclusive mutable access to serialize state transitions. `EngineOptions` selects a profile, wallet, platform, device label and cipher suite. `EngineDeps` supplies the API, store, grant provider, clock, randomness, block policy and retry sleep function. Tests can control time and network outcomes without a live account.

## Wave replication API

[`Syncer`](../crates/core/src/sync.rs) borrows an API implementation and takes a mutable store for each operation. This example reproduces the catch-up and gap repair passes of the [CLI sync command](../crates/cli/src/main.rs). Each pass reports its own progress.

```rust
use client_core::api::Api;
use client_core::store::Store;
use client_core::sync::{Report, SyncError, Syncer};

pub fn refresh_wave(
    api: &dyn Api,
    store: &mut Store,
    wave: &str,
) -> Result<(Report, Report), SyncError> {
    let sync = Syncer::new(api);
    let recent = sync.catch_up(store, wave)?;
    let repaired = sync.repair_gaps(store, wave)?;
    Ok((recent, repaired))
}
```

`catch_up` starts with the newest page for an empty store. For an existing store it requests newer records from the highest covered serial. `repair_gaps` attempts to join the covered intervals. Check `store.coverage(wave)` after the call to identify any [remaining gaps](waves.md#a-gap-is-a-question-about-one-wave). Earlier history requires an explicit `backfill` call.

The two calls do not share a transaction. If repair fails after catch-up, the first pass can already have modified the store. On retry, derive the next request from the persisted coverage. See [Wave synchronization](waves.md) for the ordering and reconciliation rules.

## State ownership

Scope profile directories to the active account. Reusing a directory across accounts can expose both stored messages and the set of objects a previous account fetched.

| State | Owner and lifetime | What a host must consider |
| --- | --- | --- |
| Loopback credential | The server generates one on each start. Its parent reads it from a pipe. | Discard the credential and address together when the process exits. |
| Wave history and pending sends | [SQLite store](../crates/core/src/store.rs) in the selected profile | After an interruption, check for a pending post before creating another one. |
| Content | [Per-profile cache](../crates/content/src/cache.rs) with an index and object files | Recheck bytes on read. Keep eviction separate from deleting a drop. |
| Signing material | [Signer key store](../crates/signer/src/keystore.rs) | Bind requests to the intended profile and device. Protect the operating system session. |
| Encrypted conversation state | [Message store](../crates/e2ee/src/store.rs) and its [local encryption layer](../crates/e2ee/src/at_rest.rs) | Persist a consistent checkpoint. A history backup omits live group state. |

The message store has its own encryption layer. Do not infer that every profile file has that protection. Treat the whole directory as private, including caches, journals and diagnostic exports.

## Signing and approvals

[`SignerClient`](../crates/core/src/signer_client.rs) spawns a signer and opens an authenticated session. The signer interprets signed requests in the context of the selected profile, key and policy. This lets it reject unsupported operations before it accesses a signing key.

```mermaid
sequenceDiagram
    participant C as Caller
    participant S as client-signer
    participant K as OS key store
    C->>S: Send a typed request over the private session
    S->>S: Decode fields and apply policy
    alt Request is outside policy
        S-->>C: Refusal
    else Request is allowed and approved
        S->>K: Access the selected key
        K-->>S: Selected key
        S-->>C: Signed result
    end
```

The [codec](../crates/codec/src/lib.rs) defines how bytes represent a request. The [signer decoder](../crates/signer/src/decode.rs) interprets the request against policy and prepares a summary or refusal. The [session protocol](../crates/codec/src/ipc.rs) carries requests and responses over the signer's standard streams. That session is separate from the [HTTP connection](serve.md) used for Desktop health checks.

Windows uses Credential Manager, macOS uses the login Keychain and Linux uses a Secret Service on the session bus. If the required service is unavailable, report that failure to the user. Tests can use an in-memory key store. Keep development identities separate from personal wallets.

For review, pair a successful request with one that changes the account, device or requested authority. Compare the [decoding cases](../crates/signer/tests/decode_and_refuse.rs) with the [session tests](../crates/signer/tests/session.rs). A valid encoding alone cannot authorize a request.

## Command boundaries

| Commands | Effects |
| --- | --- |
| `--version`, `cid` | Report build information or compute a file identifier locally. |
| `serve` | Lock a profile directory and listen on loopback. Keep stdout private. |
| `show` | Read stored drops. Output can contain message text. |
| `waves`, `login`, `sync`, `post` | Use the staging service. Login uses the signer. Posting changes remote state. |
| `verify-media`, `verify-signed`, `bench`, `bench-open`, `e2e` | Development tools for verification and measurements. In particular, `e2e` signs in and posts a drop. |
| `fetch`, `fetch-batch`, `publish` | Read from content services or send data to them. A publication can make a file available to other people. |

The CLI requires `--data-dir` for profile commands. Use a disposable directory and synthetic data. The [offline examples](../README.md#build-and-try-it) avoid accounts and publishing. For a specific command, consult the [argument parser](../crates/cli/src/main.rs) and [content options](../crates/cli/src/content.rs).
