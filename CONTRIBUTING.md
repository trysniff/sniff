# Contributing to Sniff

Thank you for helping make Sniff a better structural slop and drift analyzer.

## Before You Start

Read [README.md](README.md), [SECURITY.md](SECURITY.md), and
[TRADEMARKS.md](TRADEMARKS.md). Do not include API keys, `.env` files, private
source code, or generated `sniff-report.md` files in commits.

## Development Setup

Install stable Rust, then run the verification suite from the repository root:

```console
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-targets --locked
python3 -m unittest discover -s tools/action -p 'test_*.py' -v
python3 -m unittest discover -s tools/npm -p 'test_*.py' -v
python3 -m unittest discover -s tools/release -p 'test_*.py' -v
node --check npm/sniff/bin/sniff.js
cargo package --locked --target-dir target/package-check
```

Use local fixtures or mock HTTP servers for tests. Do not add tests that call a
paid model provider or require secrets.

## Pull Requests

- Keep each pull request focused on one change.
- Add or update regression tests for analyzer or CLI behavior changes.
- Run the verification suite locally before opening a pull request.
- For false-positive reports or fixes, include minimal reproducible source
  without private code or secrets.

## Questions and Issues

Use GitHub issues for reproducible bugs, false positives, or feature proposals.
For security vulnerabilities, follow [SECURITY.md](SECURITY.md) instead of
opening a public issue.
