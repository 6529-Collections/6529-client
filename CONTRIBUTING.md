# Contributing to 6529 Client

Start from the latest `main` on a branch of your own. Pick one behavior you can demonstrate with a test. If the change involves a security issue, [report it in confidence](SECURITY.md) before opening a public issue or pull request. Follow the [code of conduct](CODE_OF_CONDUCT.md).

## Find the right project

| Change | Where to start |
| --- | --- |
| Local server responses, signing policy, delivery or Rust storage | Use the [workspace crate map](README.md#repository-guide) and [focused tests](docs/testing.md#choose-a-test). |
| Application launch, packaging or engine selection | Check the [Desktop host](https://github.com/6529-Collections/6529-desktop) and its engine pin. |
| Shared MLS device or web fixture | Trace it to the [upstream source](vendor/PROVENANCE.md). Import a reviewed revision and verify the files against it. |
| A new dependency or version | Record the reason, exact version and audit evidence in [Dependencies](docs/dependencies.md). |

## Before you edit

1. Read the [architecture guide](docs/architecture.md). Identify the caller and the state that survives a restart.
2. Use the [test guide](docs/testing.md) to choose a case that fails before your fix. For documentation, reproduce the example or trace the behavior to a test or implementation.
3. Check the effect on an older client. Version a changed wire format. For a storage change, include evidence for opening an existing profile and recovering from an interrupted write.

Use synthetic data, local services and disposable profiles. Keep production services, real keys, account history and release inputs out of the change.

## Run the checks

Install the [build prerequisites](README.md#build-and-try-it) and [prepare the web fixtures](docs/testing.md#prepare-the-web-fixtures). Use the versions of cargo-deny, cargo-vet and Gitleaks pinned in [CI](.github/workflows/ci.yml). Follow the technical and developer guides in [6529 Writer](https://github.com/6529-Collections/6529-writer) 0.10.2.

1. Check formatting and lint the whole workspace.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
```

2. [Run the workspace tests](docs/testing.md#run-the-workspace) for your platform. On Linux use the temporary keyring. Check the [optional coverage](docs/testing.md#understand-optional-coverage) before reporting results.

3. Check dependency policy, audit coverage and writing.

```sh
cargo deny --locked check advisories bans licenses sources
cargo vet --locked
6529-writer check
```

4. Review the diff, including generated files and examples. Before each commit, verify `git config user.name` and `git config user.email`. Sign off your own work with `git commit -s` under the [Developer Certificate of Origin](https://developercertificate.org/). Identify agent contributions with a `Co-Authored-By` trailer.
5. Scan committed history before pushing. This command checks commits reachable from `HEAD`. Inspect uncommitted files separately.

```sh
gitleaks git --redact --log-opts=HEAD .
```

## Open a pull request

Explain what a user or host observes before and after the change. List the revision you tested, commands, platforms, results and skipped cases. Link the test that demonstrates the failure. For documentation, distinguish an implemented interface from an integration proposal. Keep examples reproducible without personal data or local machine paths.

A member of the 6529 maintainers team can merge through a pull request after the required checks pass and review threads are resolved. See the [review guide](REVIEWING.md). A source merge leaves packaging, signing and application distribution to the host project.
