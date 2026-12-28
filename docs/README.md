# 6529 Client documentation

The [project overview](../README.md) explains why we want Wave members to run their own network. For an inventory of the operations that still require a service, start with [Processes, state and trust](architecture.md#what-still-depends-on-a-service).

To see what Client can already decide on its own, [run the merge test](../README.md#build-and-try-it). It reconstructs the same post from two different delivery orders without connecting to a server.

## Choose a path

| If you are… | Start here | Then check |
| --- | --- | --- |
| Evaluating Client for an application | [Current use and proposals by platform](../README.md#integration-into-6529) | [Implementation limits](../README.md#implementation-limits) |
| Integrating a desktop application | [Processes and state](architecture.md) | [Startup, requests and shutdown](serve.md) |
| Integrating a mobile notification | [Reader and account ownership](mobile.md) | [Route checks](../crates/mobile/src/platform/binding_tests.rs) |
| Implementing a Wave reader | [Sync, missing history and retries](waves.md) | [Delivery conformance tests](../crates/transport/tests/conformance.rs) |
| Connecting a peer or relay | [Current adapters and the P2P proposal](waves.md#delivery-from-several-sources) | [Proposed checks for a change of relay](testing.md#testing-independence-from-a-provider) |
| Designing an account or device flow | [Signing and approvals](architecture.md#signing-and-approvals) | [Enrollment, trust and recovery](mls.md) |
| Working on attachments | [Content addresses and verification](content.md) | [How the test files were made](../crates/content/tests/vectors/PROVENANCE.md) |
| Updating the shared web implementation | [Native and web compatibility](mls.md#test-both-directions) | [Source pins](../vendor/PROVENANCE.md) and [dependency policy](dependencies.md) |
| Reviewing a change | [Review questions](../REVIEWING.md) | [Test selection](testing.md) and [contribution process](../CONTRIBUTING.md) |
| Reporting a problem involving private data | [Confidential reporting](../SECURITY.md) | Keep the report and supporting material in the private channel. |

## Terms used across the guides

- A **profile** identifies the account context for an operation. A host selects a local directory for its state. The presence of a directory alone says nothing about authentication.
- A **device** is a participant with its own keys and state. One person can use several devices.
- A **grant** connects a device key to the authority a wallet gave it. A Wave’s membership rules determine what the holder of that key can do in the conversation.
- A **relay** forwards messages between devices and can hold a copy for an offline recipient. The device that delivers a message can be different from the one that wrote it.
- A **Wave** is a conversation. Each post is a **drop**. An **event** records an action such as editing a drop. Several events can affect the same drop.
- A **cursor** records a position in a source's delivery stream. A **covered range** records which part of a Wave's history the client has fetched. They answer different questions.

## Which version am I reading?

These guides describe the source at the revision you are browsing. For a packaged application, compare the application's own pin with the [version response](serve.md#identify-a-build). A version number alone can describe several builds. [Third-party sources](../THIRD_PARTY.md) records the separately versioned components.
