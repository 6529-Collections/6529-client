# Reviewing 6529 Client

Start with the behavior the pull request claims to change. Trace one successful operation and one interrupted or refused operation from the caller to the state the next invocation reads. Record the exact head revision you reviewed.

## Questions for reviewers

| Area | Question | Evidence |
| --- | --- | --- |
| Desktop | Can a host distinguish an empty profile from a failed startup? Does closing stdin still stop the child? | [Contract](docs/serve.md) and [process tests](crates/cli/tests/serve.rs) |
| Mobile | Does a profile switch invalidate the previous tap even if a response arrives after consent? | [Reader contract](docs/mobile.md) and [scene tests](crates/core/src/api/native_reader/scene.rs) |
| Signing | What does the user authorize? Does changing the active account or device change the decision? | [Decoder](crates/signer/src/decode.rs) and [refusals](crates/signer/tests/decode_and_refuse.rs) |
| Wave history | Can two deliveries create two posts? What happens if the reply arrives after the live update? | [Outbox example](docs/waves.md#one-post-two-ways-to-confirm-it) and [delivery tests](crates/transport/tests/conformance.rs) |
| Events | Which version did a reaction endorse? Can an older copy replace a deletion? | [Merge rules](crates/events/src/merge.rs) and [local store](crates/core/src/store.rs) |
| Peer delivery | Which decisions still require a hosted service? After a change of relay, what survives a restart? | [Service dependencies](docs/architecture.md#what-still-depends-on-a-service) and [proposed integration checks](docs/testing.md#testing-independence-from-a-provider) |
| Private messages | Can an older web device still read a message? Which state survives enrollment or recovery? | [Web tests](docs/mls.md#test-both-directions) and [backup cases](crates/e2ee/tests/backup.rs) |
| Content | Where did the expected identifier come from? Does the check cover the object named by the reference? | [Verification paths](docs/content.md#source-verification) |
| Dependencies | What changed in the resolved graph? Which versions still require audit? | [Dependency policy](docs/dependencies.md) and [third-party notices](THIRD_PARTY.md) |

## Review a compatibility change

1. Identify the last format the previous caller wrote. Find an example created by that version.
2. Check both directions of a wire change. When a new reader opens old stored state, check what an interruption leaves on disk.
3. Read the test for failure as closely as the test for success. The [suite transition](docs/mls.md#when-a-group-changes-cryptographic-settings), for example, preserves history but discards pending sends. A test that checks only the number of messages misses that distinction.
4. Check the supported platforms and the services used in each run. A passing mock test covers a contract. Claims about a deployed service need separate evidence.

## Review documentation and CI

Follow the instructions from a clean checkout. Check links and rendered diagrams. Confirm that the expected output matches the command. Verify the source and revision of imported material. Check workflow permissions, pinned actions, license terms and audit exemptions. Keep credentials and release infrastructure out of pull requests. Move sensitive findings to the [confidential channel](SECURITY.md).

## Merge through a pull request

Check the current head, effective branch rules, required checks and review conversations. Resolve feedback and update the branch before merging. A maintainer who accepts another contributor's work reviews and approves it. A maintainer can merge their own pull request without a self-review or second approval. Squash through GitHub only after the required checks pass.

A merge changes source. To determine whether an installed application contains it, check the application's selected revision and release evidence.
