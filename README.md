# 6529 Core

6529 Core is a Rust engine for 6529 apps. [6529 Desktop](https://github.com/6529-Collections/6529-desktop) starts `c6529 serve` as a child process and checks its health, version and status over loopback. Those three read-only requests are the entire [host API](docs/serve.md). Starting the server does not sign in, start the signer or sync a Wave.

## Build and try it

Install Rust with rustup and the native build tools for your platform. Use Visual Studio Build Tools with C++ on Windows, Xcode Command Line Tools on macOS or a C compiler and linker on Linux. Rustup reads the stable toolchain from `rust-toolchain.toml`.

```sh
cargo build --locked -p client-cli -p client-signer
cargo run --locked -p client-cli -- --version
cargo run --locked -p client-signer -- --version
cargo test --locked -p client-cli --test serve
```

The version commands print `c6529 0.1.0` and `client-signer 0.1.0` for a local build. The test starts the engine with a temporary profile and checks requests and shutdown without an account. Never paste the server’s startup line into a terminal log or issue. It contains a bearer token.

## Find the implementation

| Crates | Responsibility |
| --- | --- |
| [cli](crates/cli) and [serve](crates/serve) | Command parsing, process lifetime and the authenticated HTTP server |
| [core](crates/core) and [transport](crates/transport) | Wave storage in SQLite, sync, retries and delivery adapters |
| [signer](crates/signer) and [codec](crates/codec) | Key storage, signing policy, request decoding and wire formats |
| [events](crates/events) | Signed events and rules for combining edits and reactions |
| [mls](crates/mls) and [e2ee](crates/e2ee) | [Encrypted messages](docs/mls.md), device state and backup |
| [content](crates/content) | Verification and publishing for IPFS and Arweave |

The CLI also has development commands. Account operations use staging. Content commands can contact public services and publish data. Use the local tests above to explore Core. Never use a real account, wallet or message history for development.

## Contribute

Read [Contributing](CONTRIBUTING.md) for all checks and [Security](SECURITY.md) to report a vulnerability in confidence. App packaging, signing and distribution happen separately. A source change here cannot update an installed app.

Core uses the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) and [third-party sources](THIRD_PARTY.md) for exceptions and attribution.
