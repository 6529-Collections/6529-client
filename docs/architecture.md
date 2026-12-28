# Processes, state and trust

An application developer has two entry points into Core. A native host can launch the local server. A Rust program can call a library with a store, a transport or a device that it owns. The choice determines which data the program can read and which work it must schedule.

## Choose the entry point

| Task | Entry point | Who controls the work? |
| --- | --- | --- |
| Check an installed engine | [`c6529 serve`](serve.md) | The host starts a child, holds its credential and closes its input on shutdown. |
| Read recent drops into a local profile | [`Syncer`](../crates/core/src/sync.rs) | A Rust caller selects a Wave, supplies an API and store, and initiates sync. |
| Combine updates from more than one source | [`DeliveryManager`](../crates/transport/src/manager.rs) | The caller supplies adapters and a destination for events. |
| Decide whether to sign | [`client-signer`](../crates/signer/src/server.rs) | A separate process decodes requests and applies signing policy. |
| Enroll a device and process group messages | [`Engine`](../crates/e2ee/src/engine.rs) | A Rust caller owns the engine and schedules sync and maintenance. |
| Check a file against an expected reference | [`client-content`](../crates/content/src/verify.rs) | The caller selects the reference it trusts and the sources to try. |

The [command dispatcher](../crates/cli/src/main.rs) selects one command per invocation. Running `serve` does not run the other commands in the background.

## Which state belongs where?

Consider two profiles on one computer. Alice reads a Wave, downloads an image and signs out. Bob then opens the app. Giving Bob the directory Alice used would mix their histories and reveal which objects Alice fetched. A host needs a consistent mapping from each profile to its own local state.

| State | Owner and lifetime | What a host must consider |
| --- | --- | --- |
| Loopback credential | The server generates one on each start. Its parent reads it from a pipe. | Discard the credential and address together when the process exits. |
| Wave history and pending sends | [SQLite store](../crates/core/src/store.rs) in the selected profile | After an interruption, check for a pending post before creating another one. |
| Content | [Per-profile cache](../crates/content/src/cache.rs) with an index and object files | Recheck bytes on read. Keep eviction separate from deleting a drop. |
| Signing material | [Signer key store](../crates/signer/src/keystore.rs) | Bind requests to the intended profile and device. Protect the operating system session. |
| Encrypted conversation state | [Message store](../crates/e2ee/src/store.rs) and its [local encryption layer](../crates/e2ee/src/at_rest.rs) | Persist a consistent checkpoint. A history backup omits live group state. |

The message store has its own encryption layer. Do not infer that every profile file has that protection. Treat the whole directory as private, including caches, journals and diagnostic exports.

## Signing and approvals

Suppose an application needs a device authorization. It has to identify the account, the device and the authority it is asking the user to grant. A generic prompt asking the user to approve a digest leaves those details invisible.

```mermaid
sequenceDiagram
    participant C as Core caller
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

The current parser treats `--help` as an option that needs a value. Use the table above to choose a command. The CLI requires `--data-dir` for profile commands. Use a disposable directory and synthetic data. The [offline examples](../README.md#build-and-try-it) avoid accounts and publishing. For a specific command, consult the [argument parser](../crates/cli/src/main.rs) and [content options](../crates/cli/src/content.rs).

## Where the application takes over

A successful status request gives a host a process it can talk to. A product that wants to show a Wave must still choose an account, authorize access, schedule work and represent incomplete history to the reader. The [Wave guide](waves.md) explains the information available for that decision. The [message guide](mls.md) covers the extra state for private conversations.
