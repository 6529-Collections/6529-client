# The Desktop loopback API

The API described here connects a native host to the copy of Client running on the same machine. Desktop uses `c6529 serve` to check that process, identify its build and find out whether a profile has a store file. These are the only three operations in version 1.

Desktop still uses the hosted 6529 API for Wave data. The [proposal to read local history](../README.md#desktop) would require new operations on this loopback connection. Starting the server today leaves Wave synchronization, signing and peer connections to other code.

## Run a complete session

With the [build prerequisites](../README.md#build-and-try-it) installed, run the [process tests](../crates/cli/tests/serve.rs) from the repository root.

```sh
cargo test --locked -p client-cli --test serve
```

Look for `serves_the_three_endpoints_and_exits_when_stdin_closes`. It checks a real server in a temporary directory. A separate test starts a second engine on the same directory and expects it to fail.

## Start the child

```mermaid
sequenceDiagram
    participant H as Native host
    participant C as c6529 serve
    participant P as Profile directory
    H->>C: Start with private pipes and stdin lifeline
    C->>P: Acquire serve.lock
    C->>C: Bind a loopback port and generate a token
    C-->>H: Write one ready line to stdout
    H->>C: Authenticated GET /v1/version
    C-->>H: Report engine, API version and build revision
    H->>C: Close stdin
    C->>P: Release the lock on exit
```

1. Select a directory for the profile. Start `c6529 serve --data-dir <dir>` as a child with private stdin, stdout and stderr pipes. Set `DESKTOP_STDIN_LIFELINE=1` on the child and keep the input open. Drain stderr separately.
2. Wait for one JSON line on stdout. The child acquires the directory lock and binds `127.0.0.1:0` by default. Port zero asks the operating system to choose an available port. For IPv6 loopback, pass `--listen [::1]:0` as arguments.
3. Parse the ready record in the parent. Check the format version and the reported loopback address before connecting. If startup fails, discard any partial record.
4. Use a native HTTP client with proxies disabled. Open a connection for each request. Read the response and check its schema version before using the fields.
5. On shutdown, close the child's stdin and wait for it to exit. Discard its address and credential. A new child chooses its own port and generates a fresh token.

| Ready field | Meaning |
| --- | --- |
| `v` | Ready record format, currently `1` |
| `host` | Loopback address |
| `port` | Numeric port selected by the operating system or specified at startup |
| `token` | Per-start credential containing 256 random bits in lowercase hexadecimal |

**Keep the ready line in the native parent.** Never forward it to a web page or copy it into logs, screenshots, bug reports or a command history. Treat request headers with the same care. The [server](../crates/serve/src/server.rs) relies on the parent and operating system account to protect the pipes.

## Requests and responses

Send a single bodyless HTTP/1.1 request on each connection. Use the bound address and port in `Host`. For IPv6, enclose the address in brackets. The server also accepts `localhost` with the bound port. Use `Authorization: Bearer <token>` with the token from this process. The [request gate](../crates/serve/src/auth.rs) rejects `Origin` and `Sec-Fetch-*` headers. Keep HTTP in the native host process.

Successful responses use JSON and `Cache-Control: no-store`. These are example bodies for a local build one second after startup with an empty profile. Field order has no significance.

| GET path | Example JSON |
| --- | --- |
| `/v1/health` | `{"v":1,"ok":true}` |
| `/v1/version` | `{"v":1,"engine":"0.1.0","api":1,"commit":null}` |
| `/v1/status` | `{"v":1,"uptime_s":1,"profile_store":false}` |

Health confirms that the process can answer this request. The status handler checks whether `store.db` is a file. A value of `true` gives no evidence that the database opens successfully, that its schema is current or that a user is signed in. See the [response implementation and tests](../crates/serve/src/api.rs).

## Identify a build

The package version, API version and source revision answer different questions. A packager can supply `C6529_BUILD_COMMIT` at build time. Use the full source commit for a release. The build accepts 7 to 40 lowercase hexadecimal digits. The CLI appends `+g` and up to 12 digits to its version string. The version endpoint returns the full supplied value in `commit`. The signer prints its package version alone.

Compare the reported revision and package version with the [Desktop pin](https://github.com/6529-Collections/6529-desktop/blob/main/engine/ENGINE.pin) for the application release you are testing. A null revision means there is no embedded commit to compare. Build metadata is a declaration by the builder. The application's packaging process remains responsible for verifying the artifact.

## Diagnose a failure

Refusals from the HTTP parser, request gate and route handler have empty bodies. The gate checks the host and browser headers before it checks authorization.

| Observation | What to check |
| --- | --- |
| Child exits before readiness | Check the selected profile, directory permissions, listen address and whether another process holds `serve.lock`. |
| `400` | Check that the request is well formed, has no body and fits the size limits below. |
| `505` | Use HTTP/1.1. |
| `403` | Compare the host and port with this child's ready record. Check whether the HTTP client added browser headers. |
| `401` | Check whether the parent is using the credential from a previous process. Keep the value out of diagnostics. |
| `404` | Check the versioned path after authentication. |
| `405` | Use GET for a known route. |
| A new request sees a closed connection | Open a fresh connection for each request. Check that the host does not hold 16 connections open: the server closes any above that limit without a response. |
| Child keeps running after input closes | Check that the lifeline variable was set at launch and that no writer still holds the pipe open. |

The [HTTP parser](../crates/serve/src/http.rs) limits the entire request head to 8 KiB, with at most 32 fields and a request target of at most 256 bytes. The server defaults to 16 simultaneous connections. Reading the head and writing the response each have a five-second limit.

The protocol assumes trusted processes under the same operating system user. A process that controls the parent's account or can read its private pipes lies outside that boundary. See [security reporting](../SECURITY.md) and the [Desktop integration notes](https://github.com/6529-Collections/6529-desktop/blob/main/docs/engine.md).
