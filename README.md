# 6529 Core

6529 Core is the Rust engine for 6529 applications. The repository is called `6529-client`. It contains the code a device uses to keep a local copy of a conversation, check who signed a message, exchange encrypted messages and verify the files people share.

A **Wave** is a shared conversation on 6529. A **drop** is a post in a Wave. Imagine sending a drop from a train as the connection disappears. Your screen still shows a pending post. Another reader sees it in the Wave. When you reconnect, how can your app tell whether it needs to send the drop again?

The Wave library saves the pending post and its identifier before sending it. The server can return that identifier in the reply or in a live update. Either can settle the pending post. On a server that supports this identifier, Core can retry the same request without creating a second drop. [Follow the post through the outbox](docs/waves.md#one-post-two-ways-to-confirm-it).

**What ships in Desktop today.** [6529 Desktop](https://github.com/6529-Collections/6529-desktop) starts `c6529 serve` and asks three questions over a local connection. Is the process healthy? Which build is running? Does this profile have a store file? The host API stops there. The example above describes the Rust library. Starting Desktop's engine does not sign you in, sync a Wave or start the signer.

## Contents

1. [System architecture](#system-architecture)
2. [How a client reconstructs a Wave](#how-a-client-reconstructs-a-wave)
3. [Private conversations](#private-conversations)
4. [Files and content addresses](#files-and-content-addresses)
5. [Integration into 6529](#integration-into-6529)
6. [Build and try it](#build-and-try-it)
7. [Security and trust](#security-and-trust)
8. [Testing and implementation status](#testing-and-implementation-status)
9. [Open questions](#open-questions)
10. [Repository guide](#repository-guide)
11. [Contributing](#contributing)
12. [License and attribution](#license-and-attribution)

## System architecture

Core produces two executables. `c6529` runs the local server or a command you choose. `client-signer` holds signing keys and decides which requests it signs. The command you run determines which services and stores Core uses.

```mermaid
flowchart LR
    D["6529 Desktop"] -->|"Local HTTP"| S["c6529 serve"]
    S --> P["Profile status"]
    C["Development CLI"] --> W["Wave sync and outbox"]
    W <--> DB[("SQLite")]
    W <--> A["Staging API"]
    C --> K["client-signer"]
    K --> OS["OS key store"]
    C --> F["Content verification"]
    F <--> G["Content services"]
    H["Rust caller"] --> E["Message engine"]
    E --> M["Shared MLS device"]
```

Read the diagram from left to right. Desktop talks only to the local server in this diagram. The other paths start from a development command or a Rust caller. For example, a Rust caller can drive the message engine directly. An HTTP caller cannot use the three Desktop endpoints to do that.

See the [architecture guide](docs/architecture.md) for process boundaries, state ownership and the distinction between local commands and network operations.

## How a client reconstructs a Wave

On first sync, Core fetches a page of recent drops. It records which part of that Wave's history the page covers. Subsequent syncs fetch newer pages, and a reader scrolling back can request older ones.

A live connection can deliver a drop before a page containing the same drop arrives. It can also miss a whole stretch of conversation. Core uses the previous drop's serial number to decide whether a live update extends known history. Serial numbers span many Waves, so a jump from 100 to 105 alone cannot identify a gap.

In the signed event model, a delivery service carries a message and a device signs it. Core checks the signature and the authority granted to the device. It then applies rules for edits, deletion and reactions. [Wave delivery and recovery](docs/waves.md) walks through a missing range and an edit that changes which reactions count.

## Private conversations

A person can read the same conversation on several devices. Each participating device has its own identity and group state. Core shares the web client's implementation of **Messaging Layer Security (MLS)**, a protocol for exchanging encrypted messages as group membership changes.

An encrypted history backup lets a reader recover earlier messages. A new device still has to enroll and establish the state it needs to participate. The distinction matters when you replace a phone or restore after a failure.

The [interoperability guide](docs/mls.md) covers enrollment, recovery, changes to the group's cryptographic settings and the tests between Rust and the web implementation.

## Files and content addresses

A drop can refer to a file by its content. That lets a reader fetch the file from a different source and check it against the reference. Core can reconstruct an IPFS content identifier (CID) from bytes or verify a tree of blocks. It also checks supported Arweave transaction headers and payloads.

The content address answers whether the bytes match. Availability still depends on someone keeping and serving the file. The [content guide](docs/content.md) explains what a gateway, a cache and a pinning service each contribute.

## Integration into 6529

| Project | Relationship to Core |
| --- | --- |
| [Desktop](https://github.com/6529-Collections/6529-desktop) | Selects an [engine revision and version](https://github.com/6529-Collections/6529-desktop/blob/main/engine/ENGINE.pin). The native host owns the child process and its local connection. |
| [Web](https://github.com/6529-Collections/6529seize-frontend) | Supplies the pinned MLS implementation, browser modules and fixtures used to check compatibility. |
| [Mobile](https://github.com/6529-Collections/6529-mobile) | Runs the hosted website in Capacitor. The public [Mobile build guide](https://github.com/6529-Collections/6529-mobile/blob/main/README.md) describes the separate staging reader. |
| [P2P](https://github.com/6529-Collections/6529-p2p) | Experiments with peer delivery. Core has its own relay adapter and tests. The Desktop host API has no peer delivery operation. |

An update here changes source. Check the revision bundled by an application before assuming that a change is available to its users.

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

## Security and trust

| Question | What Core checks | What the caller still needs to decide |
| --- | --- | --- |
| Who can use the local API? | The server requires a per-start token and the expected host. It rejects browser request markers. | The parent must protect the pipes and the operating system account. |
| What did a device sign? | The signer decodes supported requests and applies policy. Event verification checks the signed data and grant. | An application must show the user what an operation means and which account it affects. |
| Did I receive the complete conversation? | The sync code tracks covered ranges and requests missing history. | A service can withhold data. A valid signature on one event cannot establish completeness. |
| Can I recover a conversation? | The backup code checks the supplied recovery material and history chunks. | The user needs the recovery code and an available backup. A backup excludes the device's live group keys. |

Use synthetic messages and disposable profiles for development. Account commands use staging. Content commands can contact public services or publish data. See [security reporting](SECURITY.md) before sharing diagnostic information.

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

## Open questions

- **Which operation belongs in the host API next?** Reading a Wave would require a profile selection rule, a way to show missing history and a decision about when to contact a service.
- **What can readers trust while sources disagree?** A verified message can arrive before the service assigns it a position in the conversation. A client needs to explain which facts it has confirmed.
- **How can an app explain recovery?** Users can read restored messages before they enroll a device to send replies. The interface needs to distinguish these states.

These are design questions for [reviewers](REVIEWING.md). The [host contract](docs/serve.md) defines the operations available today.

## Repository guide

| You want to understand | Start here |
| --- | --- |
| Command routing and the Desktop server | [cli](crates/cli) and [serve](crates/serve) |
| Local storage and delivery | [core](crates/core) and [transport](crates/transport) |
| Requests, signing and event rules | [codec](crates/codec), [signer](crates/signer) and [events](crates/events) |
| Groups and private messages | [mls](crates/mls) and [e2ee](crates/e2ee) |
| Content addressing and publishing | [content](crates/content) |

The [documentation index](docs/README.md) has reading paths for application developers, contributors and reviewers.

## Contributing

Read the [contribution guide](CONTRIBUTING.md) and [code of conduct](CODE_OF_CONDUCT.md). Include a test that demonstrates the behavior and explain what an older client sees. Report sensitive issues through the [private reporting process](SECURITY.md).

## License and attribution

The [Apache License 2.0](LICENSE) covers the original work here. The shared MLS device retains its [MIT license](vendor/LICENSE-mls-wasm). See [NOTICE](NOTICE) and [third-party sources](THIRD_PARTY.md) for attribution and distribution terms.
