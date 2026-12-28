# Reviewing 6529 Core

| Change | Evidence to check |
| --- | --- |
| Host API | Check the ready line, host and origin rules, response format, profile lock and shutdown against the [Desktop contract](docs/serve.md). |
| Signer | Check what the user approves, what the signer refuses, the active account and whether diagnostics reveal sensitive data. |
| Stored records and wire formats | Exercise older records, invalid inputs, restart and recovery. Give new formats a version. |
| Messages and content | Check both directions of [web interoperability](docs/mls.md), handling of unavailable data and rejection of altered bytes. |
| Dependencies and CI | Verify sources, license terms, audit exemptions, action pins and permissions. Keep release infrastructure out of pull requests. |

Review the exact head and CI results. Resolve comments and update the branch before merging. Approve another contributor’s change when you accept it. A maintainer can merge their own pull request without a self-review or second approval. Squash through GitHub only after required checks pass. A merge changes source only.
