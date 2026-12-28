# The Desktop loopback API

The host starts `c6529 serve --data-dir <dir>` with pipes accessible only to the host and child for stdin, stdout and stderr. It sets `DESKTOP_STDIN_LIFELINE=1` and keeps stdin open. Core locks the directory and binds to `127.0.0.1:0` by default. The operating system picks the port. The host can select IPv6 with `--listen [::1]:0`.

## Startup and shutdown

Read one JSON line from stdout. It contains `v` equal to 1, the loopback `host`, the numeric `port` and a fresh 256-bit `token` in lowercase hex. Keep this line in the parent process. Never log it or forward it to a page. Read diagnostics from stderr separately.

Use a native HTTP client with proxies disabled. Send `Authorization: Bearer <token>` and a `Host` matching the bound address and port. Core rejects requests with `Origin` or `Sec-Fetch-*` headers. Closing stdin with the lifeline enabled tells Core to exit and release the directory lock.

## Requests

Each connection carries one HTTP/1.1 request without a body. Successful responses are JSON with `v` equal to 1 and `Cache-Control: no-store`.

| GET path | Other fields |
| --- | --- |
| `/v1/health` | `ok` is true. |
| `/v1/version` | `engine` gives the package version, `api` is 1 and `commit` gives the build revision or null. |
| `/v1/status` | `uptime_s` counts seconds and `profile_store` says whether `store.db` exists. |

Core returns an empty body on refusal. It checks the host and browser headers before authentication. Wrong host or browser headers give 403. Missing or incorrect authorization gives 401. An authenticated request for another path gives 404. A different method on a known path gives 405.

## Limits

Core accepts at most 16 connections at a time. Each request head has a limit of 8 KiB and 32 fields. Reading the head and writing the response each have a five-second limit. The API assumes the host and processes running as the same operating system user are trusted. Loopback and a per-start token cannot protect a compromised user account.

## Build commit

Set `C6529_BUILD_COMMIT` to the full source commit at build time. Core accepts 7 to 40 lowercase hex digits. The version command appends `+g` and up to 12 digits. The API returns the full supplied value. The signer prints its package version alone. See the [process tests](../crates/cli/tests/serve.rs) and [Desktop host](https://github.com/6529-Collections/6529-desktop/tree/main/engine).
