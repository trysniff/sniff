## Summary

<!-- What changed, and why? -->

## Slop-Finder Impact

- [ ] This does not change analyzer behavior.
- [ ] This changes analyzer behavior and includes regression or gold tests.
- [ ] This changes prompts, evidence rules, parsing, retries, or report output.

## Verification

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --all-targets --all-features --locked -- -D warnings`
- [ ] `cargo test --all-targets --locked`
- [ ] `python3 -m unittest discover -s tools/action -p 'test_*.py' -v`
- [ ] `python3 -m unittest discover -s tools/npm -p 'test_*.py' -v`
- [ ] `python3 -m unittest discover -s tools/release -p 'test_*.py' -v`
- [ ] `node --check npm/sniff/bin/sniff.js`
- [ ] `cargo package --locked --target-dir target/package-check`

## Checklist

- [ ] No secrets, `.env` files, private source, or generated reports are included.
- [ ] Documentation is updated when user-visible behavior changes.
- [ ] Online oracle failures and budget caps surface clearly without silently reporting clean.
