# Contributing to 6529 Core

Start a branch from the latest `main`. Describe the behavior you want to change and add a test that shows the problem. [Report security issues in confidence](SECURITY.md). Follow the [code of conduct](CODE_OF_CONDUCT.md).

## Test a change

Use the [build prerequisites](README.md), Python 3.11 or later, Node.js 22.17.1 and the tools pinned in [CI](.github/workflows/ci.yml). The interop script downloads two public test modules and verifies their SHA-256 digests. The vendor check compares all pinned files with GitHub. Neither needs a personal token.

```sh
python scripts/fetch_interop.py
python scripts/check_mls_vendor.py
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --no-fail-fast --workspace --all-features --locked
cargo deny --locked check advisories bans licenses sources
cargo vet --locked
gitleaks git --redact --log-opts=HEAD .
6529-writer check
```

Set `MLS_INTEROP_REQUIRED=1` before testing to require Node as CI does. On Linux install D-Bus, GNOME Keyring and libsecret tools. Run the test command through `bash scripts/with-secret-service.sh` to exercise a temporary keyring. CI also runs the core and transport suites with a limit of 1,024 open files.

The default suite skips live network tests. Kubo and ArLocal integration tests need a local `KUBO_BIN` or `ARLOCAL_URL` respectively. Report whether you ran them. Keep production services and real credentials out of tests.

## Open a pull request

1. Update the relevant docs. Record any new dependency, version and reason in [Dependencies](docs/dependencies.md). Keep the lockfile and review evidence together.
2. Run [6529 Writer](https://github.com/6529-Collections/6529-writer) 0.10.2 and the checks above. Describe any skipped steps and why.
3. Check your Git name and email. Use `git commit -s` to certify the [Developer Certificate of Origin](https://developercertificate.org/) for your own work.
4. Explain the change, tests and risks. Remove account details, local paths and personal data from examples and logs.

A member of the 6529 maintainers team can merge through a pull request after required checks pass and review threads are resolved. See the [review guide](REVIEWING.md).
