# Reporting a security issue

Use [Report a vulnerability](https://github.com/6529-Collections/6529-client/security/advisories/new) on GitHub. If that form is unavailable, send a direct message to the project owner, `@punk6529`, on [6529.io](https://6529.io). Keep details out of public issues, pull requests and Waves.

## What to send

- The source revision or application version, operating system and affected command or crate.
- What you expected, what happened and the smallest reproduction you can provide with synthetic data and a disposable profile.
- Which users or records the behavior affects. Say whether you observed it in a packaged application, a standalone command or a test.
- If the issue involves shared code, identify the [upstream component](THIRD_PARTY.md) so maintainers can coordinate disclosure.

**Never send a server startup line.** It contains a bearer token. Omit request headers, cookies, wallet keys, seed phrases, recovery codes, personal identifiers, device exports, profile directories and message history. Describe a failed operation in words if you cannot remove sensitive details from a log.

## Which component is involved?

| Observation | Useful context for the report |
| --- | --- |
| Unexpected access to a local operation | Name the host and [API operation](docs/serve.md#requests-and-responses). |
| A signer accepts a request the user did not intend | Describe the requested action, the prompt and the expected refusal using a synthetic identity. |
| Incorrect message acceptance or loss of confidentiality | Identify the device transition, client versions and whether a restore occurred. |
| A file differs from the expected content | Specify the reference type and the [verification path](docs/content.md#how-core-checks-each-source). |
| A dependency affects an application | Identify the package version, build target and affected feature. |

A source fix and an application release are separate steps. Compare the installed application's selected revision with the fixed source before relying on a change. The [build identification guide](docs/serve.md#identify-a-build) explains the limits of version information.
