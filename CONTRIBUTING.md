# Contributing

## Where to start

Open issues labeled
[good first issue](https://github.com/workpen/workpen/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22)
or
[help wanted](https://github.com/workpen/workpen/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22).

Security reports go through [SECURITY.md](SECURITY.md), not public
issues.

## Local check

MSRV is 1.95. Edition 2024.

```bash
make check
```

That runs fmt, clippy (`-D warnings`), rustdoc, tests with features
`gc,nono`, the `nono,docker` lib and integration tests (including
`unix_docker`), clippy with `nono,docker,jail-corpus`, the
`jail_corpus` tests, `cargo deny`, the workflow-trigger lock,
`scripts/check_feature_graph.py`, `actionlint`, and
`zizmor --min-severity=high .github/workflows`. On Windows (`OS` is
`Windows_NT`) it also runs
`cargo check -p workpen -p workpen-cli --locked --features gc,nono,mxc,docker --tests`,
`cargo check -p workpen --locked --features nono,mxc,jail-corpus --tests`,
and
`cargo check -p workpen-cli --locked --features wslc --tests`,
with `RUSTFLAGS="-D warnings"` like the other cargo lines. It then
runs the two Windows lib tests the `windows-latest` job runs: the
working-directory fold test, and the four `psec_pool` tests. Linux and
macOS skip that block. The `windows-11-arm` jail stays in CI. CI installs
`cargo-deny` 0.20.2. Install that pin before `make check`:

```bash
cargo install cargo-deny --version 0.20.2 --locked
```

`make check` stops immediately when `cargo-deny` is not on `PATH`.
It also stops when `actionlint`, `shellcheck`, or `zizmor` is missing.
It does not download them. Install the same pins the Workflows job uses:

- `actionlint` 1.7.12 from
  `https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz`
  (sha256 `8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8`).
  This is a Go binary, not a cargo crate.
- `shellcheck` on `PATH` (`apt-get install shellcheck`). `actionlint` runs it.
- `zizmor` 1.16.0, then `zizmor --min-severity=high .github/workflows`.
  CI installs that pin with `taiki-e/install-action` (`zizmor@1.16.0`).

## DCO

Every commit must be signed off:

```bash
git commit -s
```

Use the email from `git config user.email`. CI rejects commits
without `Signed-off-by`.

## Tests

Land a failing corpus test before product-module changes. Corpus
tests live under `crates/workpen/tests/`.

Do not copy source from Bline, Grok, or Codex into this repo. Port
behavior by writing a new test here first.

## Identity

Read [CONSTITUTION.md](CONSTITUTION.md) before changing license, org,
CLI name, or kernel strategy. The CLI name is `workpen`. Do not
vendor bubblewrap.

## nono dependency

`crates/workpen/Cargo.toml` pins nono with `default-features = false`.
The CLI enables the `nono` feature. That feature is the kernel wrap.
Do not drop it, and do not turn nono's default features back on.

Feature `docker` adds no crate and no engine client. Hermetic Docker
tests need `--features nono,docker`. Do not vendor an engine client.

`reqwest` and `aws-lc-sys` are not packages in `Cargo.lock`.
nono 0.84.0 still depends on `sigstore-verify` 0.18.0, and nono has no
feature to omit it. `sigstore-verify` 0.15 dropped `rustls-webpki`'s
`aws-lc-rs` feature, so `aws-lc-sys` left the lock. `rustls-webpki`
0.103.16 stays, through `ring`.
`cargo tree -p workpen-cli -e normal -i reqwest --locked` exits
non-zero. The same command for `aws-lc-sys` exits non-zero.
`cargo tree -p workpen-cli -e normal -i sigstore-verify --locked`
still prints `nono`.

Do not fork nono, vendor a stripped copy, or add a `[patch]`. Upstream
tracking is
[nolabs-ai/nono#2029](https://github.com/nolabs-ai/nono/issues/2029)
and
[nolabs-ai/nono#2030](https://github.com/nolabs-ai/nono/pull/2030).

## Pull requests

Use a Conventional Commits title (`feat:`, `fix:`, `docs:`, `chore:`).
One logical change per commit. Squash-merge is the default. The squash
commit is that title and an empty body. Release Please parses the whole
commit, and a pull request body with nested parentheses makes it skip
the commit and still exit 0. Put `Closes #N` in the pull request
description. GitHub closes the issue from the description.
