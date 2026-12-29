# Encrypted messaging and device state

A device can hold the entire history of an encrypted conversation and still lack the keys to read the next message. Client therefore stores readable history separately from the live Messaging Layer Security (MLS) state that lets a device participate in the group.

## What the two crates do

[`client-mls`](../crates/mls/src/lib.rs) runs the shared OpenMLS device. MLS divides the life of a group into **epochs**. A commit moves the group into a new epoch and can change its membership. A Welcome gives a new member the information it needs to join.

[`client-e2ee`](../crates/e2ee/src/engine.rs) manages enrollment, the device directory, trust decisions, delivery, history and recovery. A Rust caller owns the engine for a profile and schedules sync and maintenance. Starting the [Desktop server](serve.md) alone leaves those operations idle.

The current engine depends on a directory to find devices and on a delivery service to order membership changes. In the [proposed peer network](https://github.com/6529-Collections/6529-p2p/blob/main/docs/6529-integration.md), a relay can hold ciphertext for an offline member without receiving that member’s keys. A group that wants to run independently still needs to agree on which devices belong to it and how to resolve competing changes.

## Enroll a device

1. The [enrollment code](../crates/e2ee/src/enroll.rs) prepares a grant naming the device's signing and MLS keys. The wallet authorizes the device.
2. The device registers and publishes KeyPackages. A KeyPackage supplies the public material another group member needs to invite that device.
3. The inviting client [checks the claimed package](../crates/e2ee/src/claims.rs) and decides whether it trusts the device for the intended person.
4. The group processes the membership change. The new device uses the Welcome to join.

A grant connects a wallet to a device. The delivery service associates the device with a profile. The first time a client encounters a profile, it records which wallets signed the profile's devices. A device signed by a different wallet subsequently requires explicit approval. The same applies to a contract wallet the client cannot verify. The [trust rules](../crates/e2ee/src/trust.rs) describe this first-contact assumption.

## Commit ordering and recovery

Two devices can propose membership changes for the same group epoch. The delivery service accepts the first commit for that epoch. The [submitting device](../crates/e2ee/src/commit.rs) checkpoints its pending commit before sending it. On acceptance it merges the commit locally. On an explicit refusal it discards the pending state.

If the connection fails before the response arrives, the device keeps its pending commit until it can [check the group log](../crates/e2ee/src/process.rs). It merges its own commit if it finds it there. If another commit won the epoch, the device discards its proposal and processes the winning entry.

A third outcome is possible when the device reaches the end of the log. If the server still reports the epoch of the pending commit, the service never added that commit to the log. The device discards it in `catch_up_group`. The [group tests](../crates/e2ee/tests/groups.rs) cover competing commits and retry.

## Save a consistent state

Suppose the client receives a membership change and closes before the new group record reaches disk. If it saved the new keys but kept the old conversation record, the two would disagree on restart. The [local store](../crates/e2ee/src/store.rs) writes the device state, group records and associated messages in one transaction.

Each write names the state version it started from. If another process wrote a newer checkpoint, the stale write fails with `StoreError::Conflict`. A caller must work from current state before attempting another update.

The [local encryption layer](../crates/e2ee/src/at_rest.rs) protects record contents. The database still exposes indexing information such as group and message identifiers, order and pending status. Keep the database out of bug reports.

## Restore history on a replacement device

```mermaid
flowchart TD
    R["Replacement device"] --> H["Recover earlier messages"]
    R --> D["Enroll a new device"]
    H --> V["Check the recovery code and backup chain"]
    V --> I["Import verified history"]
    I --> RO["Read restored conversations"]
    D --> M["Join through a group membership change"]
    M --> A["Participate in the current group"]
```

The [backup manager](../crates/e2ee/src/backup/manager.rs) encrypts a snapshot of message history. Later runs append changes. The device uses the recovery code to decrypt the backup key. The restore path checks the sequence of chunks before importing history. A missing or reordered chunk breaks that sequence.

Devices of one user share the chain. At 1000 chunks, a device writes the history again as a new chain and removes the old chunks. It reads the old chain first, so the new one keeps history that only another device had. A restore or a rewrite keeps a deletion over a live copy, readable text over a placeholder and an edit over the original. Between two edits the later chunk wins. The device uses its own copy at the same stage only if it changed since the last upload. If the download fails, the device keeps adding to the old chain and tries again on a later run. A missing chunk might hold a deletion. The writer stops with `E2EE_BACKUP_CORRUPT` if history is missing or the service rolls back its position. It can retry when the history is available again. Only a conflicting copy of the device’s own upload can be skipped, after checking its exact bytes. A restore still requires a complete chain.

The backup excludes live MLS state and device keys. A restored conversation stays read-only until the new device joins. The [backup tests](../crates/e2ee/tests/backup.rs) cover a successful restore followed by a reply, wrong recovery codes, reordered chunks, two devices extending the same backup and one of them starting a new chain.

## When a group changes cryptographic settings

A cipher suite selects the algorithms a group uses. Each group keeps the suite it started with. The device can participate in groups with different suites. A separate case arises when the host selects a suite outside the stored device's grant.

The [suite transition](../crates/e2ee/src/suite.rs) retains conversation history, read cursors and trust pins. It discards the old device record, MLS state, unsent outbox entries and device-bound backup state. The user needs to enroll again. Conversations on another suite become read-only. Restarting one creates a successor on the current suite. Repeating that operation returns the existing successor.

Warn the user about unsent messages before a transition. The [transition tests](../crates/e2ee/tests/suite_move.rs) check that history survives an interruption during enrollment.

## Test both directions

Use the [test environment](testing.md#prepare-the-web-fixtures), including Node.js 22.17.1 and `MLS_INTEROP_REQUIRED=1`. The [source pins](../vendor/PROVENANCE.md) identify the browser implementations.

| Web module | Suite identifiers tested with the native device |
| --- | --- |
| [First build](../vendor/mls-wasm-web) | `0x004F` |
| [Multi-suite build](../vendor/mls-wasm-web-next) | `0x004F` and `0x004E` |

```sh
cargo test --locked -p client-mls --test interop
cargo test --locked -p client-e2ee --test backup
cargo test --locked -p client-e2ee --test suite_move
```

The [native test](../crates/mls/tests/interop.rs) and a [Node peer](../tools/mls-interop/peer.mjs) exchange Welcomes, commits and messages through an in-memory delivery service. They also check transfer of synthetic device state. That test export is different from the user-facing history backup described above.

For encrypted attachments and the full set of device tests, run the three related packages together.

```sh
cargo test --locked -p client-mls -p client-e2ee -p client-content
```

The [media fixtures](../crates/content/tests/vectors/PROVENANCE.md#encrypted-media) exercise chunk boundaries and attachment parsing. The [dependency guide](dependencies.md#lockfile-updates) explains which differences between the web and native lockfiles require review. Use synthetic devices for these tests. Never substitute a personal recovery code or device export.
