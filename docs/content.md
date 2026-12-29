# Content addresses and verification

A reader can fetch an attachment from a different gateway than the one its author used. To check the result, the reader needs an expected identifier from a source they trust. A gateway that supplies both a file and its only reference can choose the pair.

## Two identifiers for one archive

A content-addressed archive (CAR) is a container for blocks and a list of roots. In the [small example](../crates/content/tests/vectors/kubo/car/hello-v0.car), Kubo packaged a file containing `hello world` followed by a newline. The archive adds a header and block framing.

1. From the repository root, use the [build prerequisites](../README.md#build-and-try-it) to calculate a CID for the archive as a file.

```sh
cargo run --locked -p client-cli -- cid crates/content/tests/vectors/kubo/car/hello-v0.car --shape r17
```

2. Run the archive reader against the same fixture and the other [Kubo cases](../crates/content/tests/vectors/PROVENANCE.md#kubo-0321).

```sh
cargo test --locked -p client-content --test car
```

3. Compare the first field of the command output with the root asserted by [`walks_kubo_cars`](../crates/content/tests/car.rs).

| Object | Identifier | How to interpret it |
| --- | --- | --- |
| 112-byte CAR file | `bafkreiexnlptyjsqyzmb5rlhzlejlh3jdspltttsfz6orypnx6yzzgcfgq` | The CLI applied the selected raw-leaf format to the whole archive. |
| Root inside the CAR | `QmT78zSuBmuS4z925WZfrqQ1qHaJ56DQaTfyMUF7F8ff5o` | The test follows this UnixFS root and checks the resulting 12 bytes. |

Both identifiers are correct. To check a download, first decide whether your reference names the container or the object it carries. A different chunk size, tree layout or leaf encoding can also change a CID for the same original file.

## Source verification

The [fetcher](../crates/content/src/fetch.rs) tries sources in order and records failed attempts. Remote sources use HTTPS. The local development path also supports plain HTTP on loopback.

| Source | What arrives | Validation |
| --- | --- | --- |
| IPFS path gateway | A file | For a raw CID, hash the bytes. For a supported UnixFS file, rebuild the tree and compare its root. |
| IPFS CAR gateway | Blocks and roots | Hash each block against its CID, then walk the requested tree from the expected root. |
| Arweave gateway | A transaction header and data | Check the transaction ID against its signature, verify the signed header, then recompute the data root and size. |
| Local cache | A previously stored object | Recompute its digest on read. Drop a mismatched copy and fetch again. |

The [verification types](../crates/content/src/verify.rs) distinguish a verified block from a verified object. A block can match its own CID while belonging to a different tree. The [UnixFS decoder](../crates/content/src/dagpb.rs) needs verified blocks and a walk from the intended root to establish which file you received.

The [Arweave verifier](../crates/content/src/arweave.rs) covers supported format 2 layer-one transactions. Bundled ANS-104 items require a different verification path. Header and payload checks alone establish neither chain inclusion nor continued availability.

## Publishing and retention

The [publisher](../crates/content/src/publish.rs) builds the IPFS tree locally using CIDv1, raw leaves and 1 MiB chunks. It compares the identifier returned by each pinning service with the local result. The [CLI](../crates/cli/src/publish.rs) also fetches Arweave content back and compares it. For IPFS, it does this only when you pass `--gateway`. A matching response describes what the service returned at that moment. Future retrieval still depends on retained copies.

For encrypted media, the [blob format](../crates/content/src/blob.rs) authenticates the position and total count of the chunks. The content reference identifies the encrypted bytes. The receiving device also needs the decryption material carried with the message. Keep keys, file contents and private references out of reports.

IPFS publication can expose bytes to other parties. The CLI's Arweave publishing path targets the local ArLocal emulator. Use the offline examples above to study verification without publishing data.

## What to test

```sh
cargo test --locked -p client-content --test cache
cargo test --locked -p client-content --test arweave
```

The [cache tests](../crates/content/tests/cache.rs) exercise reuse and corruption. The [Arweave cases](../crates/content/tests/arweave.rs) use offline fixtures. For encrypted media, follow the [web compatibility checks](mls.md#test-both-directions). The [testing guide](testing.md) explains which integrations need additional services.
