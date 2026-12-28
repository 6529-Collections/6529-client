# Wave delivery and recovery

A reader opening a Wave wants to see a consistent conversation even if a page, a live update and a retry all describe the same post. The client needs to answer three questions independently. Which history has it fetched? Which action did a device sign? Which pending post did a server accept?

## One post, two ways to confirm it

When Alice writes a drop, the client records the body and a new `client_drop_id` in its [outbox](../crates/core/src/outbox.rs) before making the request. The service accepts the drop, but the HTTP reply stalls.

```mermaid
sequenceDiagram
    participant A as Alice's client
    participant O as Local outbox
    participant W as Wave service
    A->>O: Save body and client_drop_id
    A->>W: Create drop with that identifier
    W-->>A: Live creation frame with the same identifier
    A->>O: Settle the pending post
    W-->>A: Delayed create response for the same drop
    A->>A: Keep one server copy
```

The create response can also arrive first. Sometimes the connection fails before either confirmation arrives. For a retry, preserve the exact body and identifier. Generating a fresh identifier makes the second request look like a new action.

The server has a role in this guarantee. The client supports older services that reject the identifier and can fall back to requests that omit it. On that path, the service cannot use `client_drop_id` to recognize a retry. A timeout leaves the outcome uncertain.

The [action state machine](../crates/core/src/lifecycle/mod.rs) calls server acceptance `submitted` and displays it as **Posted**. This describes the service's response. It says nothing about which readers have received the drop.

## A gap is a question about one Wave

Serial numbers span Waves. Suppose your local copy covers a Wave up to serial 100, and the next live drop has serial 105.

| Previous serial in the frame | What you know | Next action |
| --- | --- | --- |
| 100 | This drop follows the last entry you have in this Wave. Other Waves can account for the jump. | Extend the known range. |
| 103 | The sender refers to a predecessor beyond the range you have. | Keep the newer observation and request the missing stretch of history. |

A [syncer](../crates/core/src/sync.rs) starts with the newest page. It uses `FIND_NEWER` above the newest covered range to catch up and `FIND_OLDER` below the oldest range to backfill. When two ranges leave a gap, the repair pass fetches pages between them. A range describes the surviving drops returned for that Wave. A missing integer in the global sequence is insufficient evidence of a missing drop.

## Delivery from several sources

The [transport interfaces](../crates/transport/src/ports.rs) separate a source of updates from the store receiving them. The [legacy adapter](../crates/transport/src/legacy.rs) translates REST and WebSocket activity into signals. The [relay adapter](../crates/transport/src/relay.rs) speaks a relay protocol over WebSocket.

The [delivery manager](../crates/transport/src/manager.rs) keeps a cursor per source and Wave. It can resume a stream at that source's position. If a source reports a gap, requests a resync or cannot replay from the cursor, the manager turns to history. A cursor from one relay has no meaning at a different relay.

Two sources can deliver the same event. The manager tracks event identifiers and versions of service drops. A receipt can connect an event identifier to the service drop it became. This lets the client recognize two representations of one action. The count of sources that delivered an item describes coverage. It cannot establish authorship.

## What happens to an edit?

The [event verifier](../crates/events/src/verify.rs) checks the signed event before the [merge rules](../crates/events/src/merge.rs) interpret it. In the interim v1 format, edits, removals and reactions refer to the service's drop identifier.

1. Alice publishes a drop and Bob reacts to it.
2. Alice changes the text. Bob’s earlier reaction no longer counts as an endorsement of the new text.
3. Bob reacts again. The client considers his latest reaction and its order relative to the edit.
4. If Alice removes the drop, the author's removal takes precedence over her edits.

A v1 reaction does not include the exact event identifier of the version Bob saw. The merge rules use claimed time and event identifier to order actions. Different device clocks can disagree near an edit. The service's reaction state remains authoritative for this case. The [event fixtures](../crates/events/tests/interim_v1_vectors.rs) give reviewers concrete inputs.

## Reproduce the failure cases

The [build prerequisites](../README.md#build-and-try-it) are enough for these checks. Run them from the repository root.

```sh
cargo test --locked -p client-core outbox
cargo test --locked -p client-transport --test conformance
cargo test --locked -p client-events --test interim_v1_vectors
```

Look for `retries_resend_the_identical_body` and `the_creation_frame_can_settle_first` in the first run. The [conformance suite](../crates/transport/tests/conformance.rs) tests recovery from an expired cursor with mock relays and exercises the service adapter against a fake server. It gives no estimate of live network latency.
