# Vendored frontend files

The [frontend](https://github.com/6529-Collections/6529seize-frontend) supplies the files below. The pin files name every source path and commit. The [vendor check](../scripts/check_mls_vendor.py) compares Git blob IDs and checks the entire native device directory.

| Pin | Files |
| --- | --- |
| [mls-wasm.pin](mls-wasm.pin) | Native MLS source under `mls-wasm` and the second web build’s glue and manifest under `mls-wasm-web-next` |
| [mls-wasm-web.pin](mls-wasm-web.pin) | The first web build’s glue and manifest under `mls-wasm-web` |
| [e2ee-web.pin](e2ee-web.pin) | Media, bytes and payload TypeScript files under `e2ee-web` |

The module directories include local `package.json` files to load ES modules in Node. The [fetch script](../scripts/fetch_interop.py) downloads the two excluded WebAssembly binaries for tests. It checks each digest before writing or reusing a file.

## Update a pin

1. Select a reviewed frontend revision and record the source paths. Import the upstream files unchanged, including the device documentation.
2. Check the [notices and attribution](../THIRD_PARTY.md). The native crate declares MIT. Preserve [its license](LICENSE-mls-wasm) and the [frontend license](../LICENSE).
3. [Fetch both modules and verify their digests](../docs/testing.md#prepare-the-web-fixtures). Run the vendor check against the selected revisions.
4. Review [lockfile differences](../docs/dependencies.md#lockfile-updates) and rerun [interoperability tests](../docs/mls.md#test-both-directions). Confirm that a device on the earlier build can still exchange messages with the new one.
