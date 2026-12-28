# Reporting a security issue

Use **Report a vulnerability** on the repository’s **Security** tab when available. You can also send a direct message to the project owner, `@punk6529`, on [6529.io](https://6529.io).

Keep reports out of public issues, pull requests and Waves. Include the commit, operating system, affected command or crate, steps to reproduce with synthetic data, observed result and likely impact. Say whether an installed app is affected.

Never send wallet keys, seed phrases, tokens, startup lines, cookies, account records, profile directories, encrypted device state or message history. Use a disposable test profile. If you suspect a shared component is affected, identify the upstream project in your report so maintainers can coordinate disclosure.

## What to report

Report unexpected access to the signer or loopback API, errors in message verification, loss of confidentiality, incorrect acceptance of content or updates to dependencies that put users at risk. A source fix and an app release are separate steps. Check which revision your app bundles before relying on a fix.
