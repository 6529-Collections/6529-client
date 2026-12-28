# Third-party sources and test data

The [Apache License](LICENSE) covers the 6529 frontend and backend material listed here unless a component declares separate terms. Keep [NOTICE](NOTICE) with the distribution.

| Material | Source and changes |
| --- | --- |
| Native MLS device | [Frontend source](https://github.com/6529-Collections/6529seize-frontend/tree/32100014c1f7857f1f1e34fd44feb2c20e5ce5fd/native/mls-wasm), unchanged. Its manifest declares MIT. See the [MIT notice](vendor/LICENSE-mls-wasm). |
| Media code, JavaScript glue and TypeScript declarations | [Pinned frontend files](vendor/PROVENANCE.md), unchanged. The repository omits the compiled web modules. |
| Native message engine and web compatibility tests | Rust adaptations of frontend message, backup, signing and storage behavior. [Codec fixtures](crates/codec/tests/vectors/PROVENANCE.md) include frontend constants and backend test cases. |
| Event and message fixtures | [Event generator](tools/event-vectors/gen-vectors.mjs) compares the two projects at the revisions in the output. Merge scenarios are handwritten. [MLS vectors](tools/mls-interop/gen-vectors.mjs) use disposable test devices. Backup inputs are fixed. The attachment script runs the web filename function. |
| Content fixtures | [Content provenance](crates/content/tests/vectors/PROVENANCE.md) lists deterministic Kubo exports, encrypted media, arweave-js output and three synthetic large upload headers. |
| Contribution and workflow files | Adapted from [6529 Desktop](https://github.com/6529-Collections/6529-desktop/tree/8938fe090210669babee7b00a310e4be997190e0) under Apache-2.0. 6529 Client has its own test jobs and review guidance. |

The [cargo-vet import lock](supply-chain/imports.lock) records selected public audit entries. [Wasmtime](https://github.com/bytecodealliance/wasmtime/tree/main/supply-chain) supplies the Bytecode Alliance reviews. It also includes reviews from [Google](https://github.com/google/rust-crate-audits) and [Mozilla](https://github.com/mozilla/supply-chain). These projects offer Apache-2.0 terms. The lock includes published reviewer credits and crates.io publisher records.

## Trace an imported file

For message code, start with the [pin inventory](vendor/PROVENANCE.md). Match the repository path to its upstream revision and compare the bytes. For a generated fixture, follow the input recipe below. A fresh signature can differ even when the input is identical.

## Generated test files

Kubo and arweave-js generated test data from the inputs in [Content fixtures](crates/content/tests/vectors/PROVENANCE.md). This tree includes their output only. The offline Arweave cases use disposable test keys and synthetic inputs. The optional network test reads a public transaction by ID.

## Cargo dependencies

This source tree includes no app package or signing inputs. Cargo downloads the [dependencies](docs/dependencies.md) listed as registry crates in the [workspace lockfile](Cargo.lock) separately. Their own licenses apply. The [license policy](deny.toml) lists the licenses the project accepts. Check each package’s declared terms for the target and features you distribute.

The message engine uses three MPL-2.0 crates through OpenMLS. They are `hpke-rs`, `hpke-rs-crypto` and `hpke-rs-rust-crypto`. The lockfile also includes `hpke-rs-libcrux` for an optional provider. Check the lockfile for versions.

Run `cargo tree --locked --edges normal -p client-cli -p client-signer --target <triple>` with your target triple and build features. Look for `hpke-rs` in each tree. Repeat this check when dependencies or features change.

Before distributing a binary that contains MPL-covered code, tell recipients where to obtain the corresponding MPL source, including any changes. See [Mozilla’s guidance on executable distribution](https://www.mozilla.org/en-US/MPL/2.0/FAQ/). Check notices and license terms for the other components in the binary as well.
