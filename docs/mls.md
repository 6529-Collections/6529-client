# Private conversations across devices

Alice reads a conversation on the website and enrolls a second device. Which messages appear? Can the device send a reply? These are separate questions. A history restore gives the reader earlier messages. Joining the group gives the new device the state it needs for future participation.

## What the two crates do

[`client-mls`](../crates/mls/src/lib.rs) runs the shared OpenMLS device. Messaging Layer Security (MLS) gives each group a sequence of states called **epochs**. Membership changes take effect through commits. A Welcome brings a new member into the group.

[`client-e2ee`](../crates/e2ee/src/engine.rs) manages enrollment, the device directory, trust decisions, delivery, history and recovery. A Rust caller owns the engine for a profile and schedules sync and maintenance. Starting the [Desktop server](serve.md) alone leaves those operations idle.

## Enroll a device

1. The [enrollment code](../crates/e2ee/src/enroll.rs) prepares a grant naming the device's signing and MLS keys. The wallet authorizes the device.
2. The device registers and publishes KeyPackages. A KeyPackage supplies the public material another group member needs to invite that device.
3. The inviting client [checks the claimed package](../crates/e2ee/src/claims.rs) and decides whether it trusts the device for the intended person.
4. The group processes the membership change. The new device uses the Welcome to join.

Why check trust separately? A grant connects a wallet to a device. The delivery service lists that device under a profile. The first time a client sees a person, it records which wallets signed their devices. On later encounters, a device signed by another wallet needs explicit approval. A contract wallet the client cannot check also needs a decision. The [trust rules](../crates/e2ee/src/trust.rs) describe this first-contact assumption.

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

The backup excludes live MLS state and device keys. A restored conversation stays read-only until the new device joins. The [backup tests](../crates/e2ee/tests/backup.rs) cover a successful restore followed by a reply, wrong recovery codes, reordered chunks and two devices extending the same backup.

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
