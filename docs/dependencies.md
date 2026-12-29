# Dependencies and audit coverage

Changing a Rust dependency can affect the CLI, signer, shared message device or several of them at once. Start with the package table, then compare the [native lockfile](../Cargo.lock) with the [web device lockfile](../vendor/mls-wasm/Cargo.lock). The native build resolves the workspace graph.

## Review a version change

1. Identify the crates and features that use the package. Check the [distribution notes](../THIRD_PARTY.md#cargo-dependencies) for the target you ship.
2. Review the manifest change and every resulting lockfile change. If you update shared MLS code, [verify the upstream files](../vendor/PROVENANCE.md) and run both web builds.
3. Run the [policy checks](../CONTRIBUTING.md#run-the-checks). Compare new audit exemptions with the previous version and record which reviews still apply.
4. Exercise the behavior that depends on the package. In particular, a successful compilation does not establish that a store written by the previous build still opens.

## Direct dependencies

Direct registry dependencies use exact versions. Commit the workspace lockfile and review changes to indirect dependencies. The [vendor pins](../vendor/PROVENANCE.md) cover the local MLS device. The [license policy](../deny.toml) checks the registry graph.

| Package | Version | Crates | Reason |
| --- | --- | --- | --- |
| `aes-gcm` | 0.10.3 | content, e2ee | Authenticated encryption for content and device state |
| `ed25519-dalek` | 2.2.0 | codec, events (test), signer, transport (test) | Device signatures |
| `getrandom` | 0.4.3 | codec (test), content, core, e2ee, serve, signer, transport (test) | Read randomness from the operating system |
| `hkdf` | 0.13.0 | e2ee | Derive backup keys |
| `hmac` | 0.13.0 | codec | Authenticate stored state |
| `icu_normalizer` | 2.4.0 | e2ee | Normalize attachment names |
| `k256` | 0.14.0 | codec, e2ee (test), events (test), signer, transport (test) | Wallet signing and signature recovery |
| `libc` | 0.2.190 | serve | Unix signal handling and file access |
| `mio` | 1.2.4 | core | Socket readiness |
| `mls-wasm` | vendor | mls | Shared web message implementation |
| `num-bigint` | 0.4.8 | content | Arweave signature verification |
| `ring` | 0.17.14 | signer | Arweave test signing |
| `rusqlite` | 0.41.1 | content, core, e2ee, transport (test) | SQLite storage |
| `serde` | 1.0.230 | codec, core, e2ee, events, signer, transport | Serialize wire records |
| `serde_json` | 1.0.157 | cli, codec, content, core, e2ee, events, mls, serve, signer, transport | Parse and encode JSON |
| `sha2` | 0.11.1 | codec, content, core, e2ee | SHA-256 digests |
| `sha3` | 0.12.0 | codec | Keccak digests |
| `tungstenite` | 0.30.0 | core, transport | WebSocket transport |
| `ureq` | 3.5.1 | cli (test), content, core | HTTP requests and host contract tests |
| `windows-sys` | 0.61.2 | cli, serve, signer | Windows credentials, process metrics and console handling |
| `zeroize` | 1.9.1 | content, e2ee, signer | Clear sensitive buffers |

## Mobile reader

The staging reader in [`client-mobile`](../crates/mobile/Cargo.toml) links only the local `client-core` crate. It reuses the existing HTTP client, session handling and pinned randomness source. The [native adapters](mobile.md) belong to 6529 Mobile. No third-party version changes with this addition.

## Lockfile updates

The [parity tests](../crates/mls/tests/lock_parity.rs) compare the native graph with the web device lock. They require the reviewed updates to the SQLite, collection, JSON, serialization, pinning and curve dependencies and the signer’s version of ctutils. Keep the stable toolchain and version bounds for the legacy curve dependency. The exact differences and reasons live in the tests.

Run the parity test after resolving the workspace. A difference needs an explanation even when both sides build successfully.

```sh
cargo test --locked -p client-mls --test lock_parity
```

## SQLite

The Wave store, content index and encrypted device store use rusqlite 0.41.1. The workspace locks libsqlite3-sys 0.39.1, which bundles SQLite 3.54.1. A [runtime check](../crates/core/tests/sqlite_version.rs) requires SQLite 3.54.0 or later for [RUSTSEC-2026-0459](https://rustsec.org/advisories/RUSTSEC-2026-0459.html).

The web device uses OpenMLS memory storage. Cargo also resolves the optional OpenMLS SQLite provider, which requires an older native SQLite library. The [workspace patch](../Cargo.toml) substitutes a [build guard](../compat/no-openmls-sqlite/lib.rs) for that unused provider. It contains no storage code and stops compilation if a feature enables it. Remove the patch and its directory when the pinned device supports a compatible SQLite version. Recheck the native graph, lock parity and both web builds then.

Use `cargo test --locked -p client-core --test sqlite_version` to check the native runtime. That test checks the library version. A change to stored data also needs an upgrade test with an older fixture.

## Audit work

The [vet configuration](../supply-chain/config.toml) imports Mozilla, Google and Bytecode Alliance reviews. Each exemption is an outstanding audit task. Review the signing and message paths first. Preserve the evidence for older versions when a partial audit covers only the change between versions. Replace exemptions with audit records as coverage improves.

Review each exception in [deny.toml](../deny.toml) when the dependency changes. The imported reviews stop before the current rusqlite and libsqlite3-sys versions. Audit both upgrades and the two WebAssembly dependencies sqlite-wasm-rs 0.6.3 and rsqlite-vfs 0.2.0. These four exact versions have pending audit exemptions. The WebAssembly packages do not build on native targets. Do not open untrusted database files. A successful policy check still includes the documented exceptions.
