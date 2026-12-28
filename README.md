# 6529 Client

6529 Client implements the replication and messaging protocols of the [6529 social network](https://6529.io) in Rust. Its libraries synchronize conversations into a local SQLite database, verify signed posts and edits, and exchange end-to-end encrypted messages across devices. A host application supplies the user interface and selects the accounts, conversations and data sources.

The central design problem is that **a conversation is mutable even when every event in it is signed**. A post and an edit to that post can both have valid signatures. A client receiving the edit first must eventually display the same text as a client receiving the post first. Both clients must also agree on whether a reaction to the original text still counts after the edit.

The client therefore separates **delivery**, **verification** and **merge rules**. Two replicas with the same valid events can compute the same state even if different relays delivered those events in different orders. The harder problem is getting both replicas to see the same events. A signature can authenticate an edit. It cannot reveal that a relay withheld a later one.

**Where it runs today.** [Desktop](#desktop) launches 6529 Client but still uses the web application to read and post messages. The Rust command-line client can already do both against the staging service.

## Contents

1. [System architecture](#system-architecture)
2. [Wave synchronization and event ordering](#wave-synchronization-and-event-ordering)
3. [Encrypted messaging](#encrypted-messaging)
4. [Content addressing](#content-addressing)
5. [Integration into 6529](#integration-into-6529)
   - [Desktop](#desktop)
   - [Mobile](#mobile)
   - [Web](#web)
   - [P2P](#p2p)
6. [Build and try it](#build-and-try-it)
7. [Trust assumptions](#trust-assumptions)
8. [Testing and implementation status](#testing-and-implementation-status)
9. [Implementation limits](#implementation-limits)
10. [Repository guide](#repository-guide)
11. [Contributing](#contributing)
12. [License and attribution](#license-and-attribution)

## System architecture

The [Cargo workspace](Cargo.toml) contains ten crates and builds two executables, `c6529` and `client-signer`. There are three ways to use the implementation.

| Interface | Execution model | Scope |
| --- | --- | --- |
| Rust libraries | The application owns the stores, adapters and scheduling loop. | Wave replication, event verification, transport, encrypted groups, media and backups |
| `c6529` commands | Each invocation runs one operation against a profile or file. | Staging account operations, sync, posting, local queries and content tools |
| `c6529 serve` | A native host supervises a child process over authenticated loopback HTTP. | Three read-only endpoints for the Desktop host |

The data paths below span the workspace. An application links the libraries it needs. For example, the command-line executable uses the Wave store and content verifier, while the encrypted message engine requires a separate Rust caller.

```mermaid
flowchart LR
    subgraph Sources
        API["6529 REST and WebSocket"]
        Relay["CRP relay"]
        Delivery["Encrypted message service"]
        Gateway["Content gateway"]
    end
    subgraph Client["Client libraries"]
        Sync["Wave sync"]
        Manager["DeliveryManager"]
        Verify["Signed event verification"]
        Engine["Message engine and MLS"]
        Files["Content verification"]
    end
    API --> Sync --> Store[("Wave store")]
    API --> Manager
    Manager -->|"Service records"| Sink["EventSink"]
    Relay --> Manager
    Manager -->|"Events"| Verify --> Sink
    Delivery <--> Engine --> State[("Encrypted checkpoints")]
    Gateway --> Files --> Cache[("Object cache")]
```

For signing, the caller sends a typed request to a separate process over authenticated standard streams. [`client-signer`](crates/signer) decodes the request, checks it against signing policy and uses the selected key from the operating system key store. The [architecture guide](docs/architecture.md) covers the process boundary, threading model and ownership of persistent state.

## Wave synchronization and event ordering

A **Wave** is a conversation. A **drop** is a post in a Wave. The repository implements two representations of a conversation, with different ordering and persistence rules.

| Property | 6529 service records | Signed events |
| --- | --- | --- |
| Unit of replication | A drop and its current revision | A signed action such as a post, edit, removal or reaction |
| Position | The service assigns a serial number. | Each transport maintains its own cursor. The v1 merge rules order valid events by claimed time and event ID. |
| Reconciliation | Merge pages and live updates into SQLite. Reject stale revisions and retain deletion markers. | Verify grants and signatures, deduplicate events and apply the rules for each action. |
| Persistence | The Wave store persists drops, covered ranges and pending posts. | The reference in-memory sink retains events. The SQLite adapter currently stores only service records. |

### Replicating service records

[`Syncer`](crates/core/src/sync.rs) tracks the serial ranges covered by each local Wave. Serial numbers are global across Waves. If the last local drop has serial 100 and a new one has serial 105, the four intervening numbers can all belong to other Waves. A predecessor reference to 103 in the same Wave, however, identifies a gap. The client fetches history to repair it.

The write path persists the request body and `client_drop_id` before submitting a post. Either the HTTP response or a live creation event can reconcile the pending row. Retries reuse the body and identifier. Duplicate suppression depends on server support for that identifier. See [delivery and recovery](docs/waves.md).

### Reconstructing state from events

[`DeliveryManager`](crates/transport/src/manager.rs) accepts updates from the 6529 adapter and from relays speaking the client-relay protocol (CRP). A cursor identifies a source position. An event ID identifies the signed action. Several sources can therefore advance their cursors while contributing a single event.

The [verifier](crates/events/src/verify.rs) checks the event body, device signature and grant. The [merge rules](crates/events/src/merge.rs) determine the visible state. An author's removal takes precedence over edits. A reaction counts only if it applies to the displayed version. In v1 the reaction names the drop, so the client infers the version from event order. Clock skew makes that inference approximate near an edit.

## Encrypted messaging

[`client-mls`](crates/mls) compiles the OpenMLS device implementation shared with the web client. [`client-e2ee`](crates/e2ee) manages device enrollment, trust, group membership, the message log and encrypted history backups. The application drives a synchronous engine per profile.

The delivery service orders competing membership changes. The first commit accepted for an epoch wins. Before submission, the client persists its pending commit. If the response is lost, the client resolves the outcome from the group log. The local store checkpoints the MLS state and derived conversation records in one transaction.

A history backup excludes live MLS state and device keys. Restoring a backup can recover readable history before a replacement device joins the group. The [message protocol guide](docs/mls.md) describes the transition and the interoperability tests between native Rust and two pinned WebAssembly builds.

## Content addressing

[`client-content`](crates/content) retrieves and verifies objects referenced by messages. It checks raw IPFS blocks against their identifiers, walks UnixFS trees from an expected root and verifies supported Arweave transaction headers and payloads. The cache rechecks stored bytes on read.

A caller that already knows the expected identifier can change gateways without changing the acceptance rule. The identifier alone says nothing about retention. The [content guide](docs/content.md) traces verification from the transport format to the decoded file.

## Integration into 6529

The goal is to implement the rules for reconstructing a Wave once, in Rust, and reuse them across Desktop, Mobile and Web. Applications would retain control over storage and delivery, with 6529 P2P as an additional way to exchange events. Given the same events, all three would agree on which version of a drop to display and which reactions still count. The integration proposals below have no fixed rollout order.

### Desktop

When you open a Wave in [6529 Desktop](https://github.com/6529-Collections/6529-desktop), the [bundled web application](https://github.com/6529-Collections/6529-desktop/blob/main/web/README.md) fetches the conversation. Desktop also starts a [specific build of Client](https://github.com/6529-Collections/6529-desktop/blob/main/engine/ENGINE.pin) in a separate process. Desktop uses Client's [local HTTP API](docs/serve.md#requests-and-responses) only to check that process's health, identify the build and see whether the profile has a database file.

Extending that API to serve Wave history would let Desktop display the drops already on disk while Client fetches changes in the background. Desktop would select a profile and a Wave, read the saved history through the API and subscribe to updates from Client.

### Mobile

[6529 Mobile](https://github.com/6529-Collections/6529-mobile) runs 6529.io inside Capacitor on iOS and Android, so the website handles both reading and posting. Developers can test a [native Wave reader in staging](https://github.com/6529-Collections/6529-mobile/blob/main/README.md#environments), but the App Store and Google Play releases do not include Client.

Linking Client into the app as a native library would let Mobile reopen a Wave from the phone's local database while offline. On reconnection, Client would fetch the changes since the last sync. If the user switched profiles in the meantime, Client would save those changes only to the original profile's database.

### Web

The [web application](https://github.com/6529-Collections/6529seize-frontend) and Client already share code for encrypted messaging. Both use the same [Rust implementation of Messaging Layer Security (MLS)](vendor/PROVENANCE.md), compiled to WebAssembly for the browser and to native code for Client. [Compatibility tests](docs/mls.md#test-both-directions) verify that each build can decrypt messages from the other.

Compiling Client's event verification and merge rules to WebAssembly would let the browser keep its own networking and storage code. Even if the browser received an edit before the original drop, it would reconstruct the same conversation as a phone that received them in order.

### P2P

[6529 P2P](https://github.com/6529-Collections/6529-p2p) explores how peers can deliver messages directly, forward them for one another or leave them in a mailbox for an offline recipient. Client already accepts signed events from relays, but its [relay adapter](crates/transport/src/relay.rs) speaks a different protocol.

A [P2P adapter](https://github.com/6529-Collections/6529-p2p/blob/main/docs/6529-integration.md) would let Client process an event the same way regardless of how it arrived. Suppose a phone receives an edit directly from a peer and finds a copy in its mailbox after a restart. Client would check the author's permission to edit the drop under the same rules on both paths. A persistent log of event IDs would let it recognize the second copy and skip it.

## Build and try it

Install [Rust with rustup](https://rustup.rs/) and your platform's native build tools. Use Visual Studio Build Tools with C++ on Windows, Xcode Command Line Tools on macOS or a C compiler and linker on Linux. The [toolchain file](rust-toolchain.toml) selects stable Rust. Run the commands from the repository root. Cargo downloads dependencies on the first build. You need no 6529 account or wallet.

### 1. Build both executables

```sh
cargo build --locked -p client-cli -p client-signer
cargo run --locked -p client-cli -- --version
cargo run --locked -p client-signer -- --version
```

A local build with no embedded revision prints `c6529 0.1.0` and `client-signer 0.1.0`.

### 2. Exercise the Desktop connection

```sh
cargo test --locked -p client-cli --test serve
```

The [process tests](crates/cli/tests/serve.rs) launch a real child with a temporary profile, call all three endpoints and check shutdown. This is the simplest way to observe the contract without handling a credential. **Keep the server's startup line private.** It contains the token for that process.

### 3. Compute a content address offline

```sh
cargo run --locked -p client-cli -- cid crates/content/tests/vectors/kubo/car/hello-v0.car --shape r17
```

The first output field is `bafkreiexnlptyjsqyzmb5rlhzlejlh3jdspltttsfz6orypnx6yzzgcfgq`. You addressed the 112 bytes of the archive itself. The archive also describes a file with [its own identifier](docs/content.md#two-identifiers-for-one-archive).

## Trust assumptions

| Component | Locally verifiable property | External assumption |
| --- | --- | --- |
| Signed events | The event ID matches its canonical body and fields. The device signature and grant pass the verifier. | The client has the relevant authorization and revocation data. A contract wallet requires an Ethereum reader. |
| Replication | The store rejects older revisions and prevents deleted drops from reappearing. | History coverage depends on the service returning the requested range. |
| Device directory | A device grant links a wallet to a device key. | The initial association between a profile and its wallets depends on the directory. The client pins those wallets on first use. |
| Content | The received bytes match a supported reference. | The caller has an authentic reference and at least one source retains the data. |
| Local processes | The HTTP server authenticates its caller. The signer uses a separate authenticated session. | The host protects the pipes and the operating system account. |

Use synthetic data and disposable profiles for development. Account commands use staging. Content commands can contact public services or publish data. Report sensitive issues through the [confidential reporting process](SECURITY.md).

## Testing and implementation status

| Capability | Evidence you can inspect | Limit of that evidence |
| --- | --- | --- |
| Local server | [Process tests](crates/cli/tests/serve.rs) | They exercise the child process. Packaged upgrades belong to Desktop. |
| Pending sends and retries | [Outbox tests](crates/core/src/outbox.rs) | Identical retries rely on the receiving service honoring the request identifier. |
| Delivery adapters | [Conformance tests](crates/transport/tests/conformance.rs) | Mock relays and a fake server exercise the contract under controlled conditions. |
| Signing decisions | [Decoding and refusal tests](crates/signer/tests/decode_and_refuse.rs) | Each supported request has its own policy. |
| Encrypted conversations | [Cross-client tests](crates/mls/tests/interop.rs) and [restore tests](crates/e2ee/tests/backup.rs) | The tests cover the pinned browser implementations and synthetic devices. |
| Content retrieval | [Kubo vectors](crates/content/tests/kubo_vectors.rs) and [Arweave cases](crates/content/tests/arweave.rs) | Offline fixtures cannot measure gateway availability. |

[Continuous integration](.github/workflows/ci.yml) runs the workspace on Linux, macOS and Windows. The [testing guide](docs/testing.md) maps changes to focused checks and explains the optional network tests.

## Implementation limits

- **Persistence across restarts.** The [SQLite transport sink](crates/transport/src/sink.rs) stores service drops. It has no signed event table. A host that needs a durable relay log must supply an implementation of [`EventSink` and `SyncIndex`](crates/transport/src/ports.rs) that persists those events.
- **Cross-source ordering.** A relay cursor describes a position in one stream. The merge rules produce a deterministic view of the same set of valid events. They cannot establish that two replicas received the same set.
- **Application integration.** The CLI and the embedded Rust libraries have different capabilities. In particular, [`client-cli`](crates/cli/Cargo.toml) does not link the encrypted message engine. Using that engine requires a Rust caller that provides its dependencies and schedules synchronization.

## Repository guide

| You want to understand | Start here |
| --- | --- |
| Command routing and the Desktop server | [cli](crates/cli) and [serve](crates/serve) |
| Local storage and delivery | [core](crates/core) and [transport](crates/transport) |
| Requests, signing and event rules | [codec](crates/codec), [signer](crates/signer) and [events](crates/events) |
| Groups and private messages | [mls](crates/mls) and [e2ee](crates/e2ee) |
| Content addressing and publishing | [content](crates/content) |

See the [documentation index](docs/README.md) for integration contracts, protocol behavior and test coverage.

## Contributing

Read the [contribution guide](CONTRIBUTING.md) and [code of conduct](CODE_OF_CONDUCT.md). Include a test that demonstrates the behavior and explain what an older client sees. Report sensitive issues through the [private reporting process](SECURITY.md).

## License and attribution

The [Apache License 2.0](LICENSE) covers the original work here. The shared MLS device retains its [MIT license](vendor/LICENSE-mls-wasm). See [NOTICE](NOTICE) and [third-party sources](THIRD_PARTY.md) for attribution and distribution terms.
