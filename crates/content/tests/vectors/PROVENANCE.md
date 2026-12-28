# Content fixtures

The [content walkthrough](../../../../docs/content.md#two-identifiers-for-one-archive) uses the smallest CAR below. When regenerating a fixture, keep the command options, original input size and expected identifier together.

The tests recreate input bytes with `(31 * i + 7) mod 251` at byte index `i`. The Kubo, media and Arweave tests use the same pattern.

## Kubo 0.32.1

`kubo/cids.json` records results from `ipfs add --only-hash` offline. The cases include empty files, chunk boundaries and trees up to three levels deep. For the CAR files, run `ipfs add --offline` and `ipfs dag export`.

| File | Input and flags |
| --- | --- |
| `hello-v0` | `hello world\n` with default flags |
| `small3-v1raw-1k` | 2,500 bytes with `--cid-version=1 --raw-leaves --chunker=size-1024` |
| `deep-v1raw-256` and `deep-v0-256` | 51,300 bytes with `--chunker=size-256`, first with `--cid-version=1 --raw-leaves` and then without |
| `dir-v1raw-1k` | Add a directory recursively with the flags for `small3-v1raw-1k`. Put `hello world\n` in `a.txt` and 2,500 pattern bytes in `sub/b.bin`. |

## Encrypted media

Run `node --experimental-strip-types tools/blob-interop/peer.mjs vectors <out>` to regenerate `e2ee-blob-v1/web.json` from the pinned frontend. The peer supplies test key bytes 0 through 31 and nonce bytes `a0` through `ab`. Input sizes cover 0, 1, 17 and both sides of the 1 MiB minus 16 chunk boundary. Chunks over 64 bytes use a length and digest. The attachment cases record what the web parser accepts or refuses.

## Arweave

The Node driver for arweave-js 1.15.7 generated `arweave/arweave-js.json`. It computed roots at 14 sizes near 256 KiB and 32 KiB boundaries. A disposable RSA-4096 key signed format 2 transactions using maximum, 32-byte and zero-length salts. The library verified each transaction before the generator removed the 70,000 bytes of test data. One case includes a transfer.

The three `large-*.json` files are synthetic format 2 headers. The Node driver for arweave-js 1.15.7 generated a separate disposable RSA-4096 key for this set. For each index i from 1 through 3, the driver used 46,000,000 + i pattern bytes and 48 anchor bytes each equal to i. The reward was 100,000,000,000 + i. Each header had one `Content-Type` tag with value `text/csv` and a 478-byte salt. It signed offline and verified each transaction before and after removing the payload. No transaction was submitted. A fresh key and random salts produce different signatures and IDs on each run.
