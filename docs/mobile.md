# Opening a Wave from a mobile notification

A notification can arrive for one profile while you’re reading a Wave under another. Before opening the link, the app needs to check that the selected account can read the Wave and that the same account is still active when the page opens.

[`client-mobile`](../crates/mobile) is an experimental Rust library for this decision in **staging**. A successful operation gives the native app a verified destination. The website still displays the conversation. The library neither downloads the Wave history nor connects to a peer.

## Who owns the operation?

| Component | Responsibility |
| --- | --- |
| [Native application](https://github.com/6529-Collections/6529-mobile) | Owns the foreground view, the notification tap, the account store and the consent prompt. |
| [Account owner](../crates/mobile/src/account.rs) | Selects a direct account and keeps track of login, renewal, recovery and disconnect. |
| [Coordinator](../crates/mobile/src/coordinator.rs) | Associates callbacks with one account selection. Selecting the same wallet again starts a new selection. |
| [Staging client](../crates/core/src/api/native_reader.rs) | Checks the session and the server’s decision for the requested destination. |
| [Platform adapter](../crates/mobile/src/platform.rs) | Gives the native view a way to compare the route and advance or cancel the operation. |

The host implements the [storage contract](../crates/mobile/src/account.rs) and saves the account before it accepts a tap. An interrupted renewal must resume with its original request ID. A failed restore leaves the account unavailable until recovery. Treating that failure as an empty store risks overwriting the account the user is trying to recover.

## Why check twice?

A person can leave the app, change accounts or lose access while the consent prompt is open. The [scene](../crates/core/src/api/native_reader/scene.rs) therefore checks the destination on both sides of that prompt. The host must invalidate the operation when the account or foreground view changes.

```mermaid
sequenceDiagram
    participant M as Mobile
    participant C as Client
    participant S as Staging service
    M->>C: Submit the tap for the selected account
    C->>S: Check the destination
    S-->>C: Return the account, Wave and position
    C-->>M: Offer the verified destination
    alt User approves and the view is current
        M->>C: Confirm this operation
        C->>S: Check the destination again
        S-->>C: Return the current decision
        C-->>M: Release the position only if the checks agree
    else User cancels or the view changes
        M->>C: Cancel the operation
    end
```

The two C functions have distinct roles. `core6529_reader_matches_v1` compares the 224-byte route produced by the native owner with the pending operation. `core6529_reader_v2` cancels, polls for a prompt, confirms or polls for a result. Neither function registers an account. Keep the operation and the host’s account callbacks on the native side of the WebView.

The [iOS header](https://github.com/6529-Collections/6529-mobile/blob/main/ios/App/App/DirectReader.h) and [Android JNI wrapper](https://github.com/6529-Collections/6529-mobile/blob/main/android/app/src/stagingDebug/cpp/reader.c) use these symbols. Their historical `core6529_` prefix is part of the binary interface. Both functions come from this workspace.

## Time available for consent

The current experiment gives a tap ten seconds, including both requests and the user's decision. [iOS](https://github.com/6529-Collections/6529-mobile/blob/main/ios/App/App/ReaderConsentState.swift) requires at least four seconds left to present the prompt. [Android](https://github.com/6529-Collections/6529-mobile/blob/main/android/app/src/stagingDebug/java/com/core6529/app/WaveReader.java) applies that minimum when a tap waits for the first page to load. An [Android test](https://github.com/6529-Collections/6529-mobile/blob/main/android/app/src/test/reader/com/core6529/app/WaveReaderTest.java) shows that an already loaded view can present the prompt with five milliseconds left. Neither path extends the deadline. The host must discard an expired operation.

Someone using a screen reader or switch control can run out of time even on a fast connection. A production version needs an accessible consent period independent of network latency. That change requires both hosts and Client to agree on when to start a fresh check after the user responds. Increasing only the Rust timeout would still leave the native deadlines in force.

## Run the tests

With the [build prerequisites](../README.md#build-and-try-it) installed, run these commands from the Client repository root. The tests use synthetic accounts and require no staging credentials.

```sh
cargo test --locked -p client-mobile -p client-core --lib
cargo build --locked --release -p client-mobile
```

The [account tests](../crates/mobile/src/account/tests.rs) cover interrupted renewal, failed saves and disconnect. The [route tests](../crates/mobile/src/platform/binding_tests.rs) change each byte in turn and require a mismatch. The [coordinator tests](../crates/mobile/src/coordinator/tests.rs) check that old callbacks lose their authority.

The [scene test](../crates/core/src/api/native_reader/scene.rs) uses synthetic server replies to exercise both checks, consent and delivery. It also revokes a selection after approval and verifies that the queued result can no longer navigate. These tests cover parts of the operation separately. Testing a tap through the complete native account store, C interface and device prompt still requires a host integration.

The second command builds a Rust library and a static archive for your host. A phone needs an archive for its own target. Linking that archive alone cannot supply an account, a trusted notification or access to staging. The [Mobile build guide](https://github.com/6529-Collections/6529-mobile/blob/main/docs/release-builds.md) covers the native projects and their tests.
