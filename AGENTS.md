# Working on 6529 Client

Read [Contributing](CONTRIBUTING.md) and [Security](SECURITY.md) before editing. Use the [review guide](REVIEWING.md) to choose tests. Run the documented checks. Follow the developer and technical guides in 6529 Writer 0.10.2.

- Check your Git name and email before each commit. Sign off only your own work. Identify agent contributions with a `Co-Authored-By` trailer.
- Use pull requests. Never force-push a shared branch. Verify the reviewed head and current rules before an authorized merge.
- Keep signing, packaging, app pins and release work separate. A request to review or merge does not authorize a release.
- Use synthetic test data and local services. Keep production, real wallets, credentials and internal infrastructure out of development.
- Keep signing keys in the signer. Decode each request, enforce the allowlist and refuse unknown requests. Test refusals, verification and state transitions.
- Version wire formats. Preserve the host contract. Update vendored code by importing a pinned source again and verifying its bytes.
- Pin every direct third-party dependency exactly. Explain changes and track outstanding audits in [Dependencies](docs/dependencies.md).
