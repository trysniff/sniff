# Sniff Development Candidate

This archive contains a development build of Sniff. Read `manifest.json` for
its source commit, version, target, compiler, and file hashes. The version
alone does not identify the candidate; released versions are tagged separately.

Extract the archive and run `bin/sniff --help` (`bin/sniff.exe --help` on
Windows). Put the executable in a directory on your PATH to use `sniff`.

Sniff runs a standalone pure-Rust analyzer across Python, TypeScript/JavaScript,
and Rust with no external compiler indexers or sandbox setup required. Run
`sniff doctor PATH` to verify discovery and provider readiness, or
`sniff --offline PATH` for $0 deterministic analysis without an API key.

A normal scan sends targeted candidate excerpts to the configured model provider
for binary verification. Offline commands (`sniff --offline PATH` and
`sniff doctor PATH`) never contact a provider.

`sbom.spdx.json` inventories the resolved Cargo source dependencies, including
build and development dependencies. It does not claim that each listed
dependency is linked into the executable. License notices are included.

Check SHA256SUMS and verify the archive's GitHub attestation before installing:

```console
gh attestation verify ARCHIVE.zip --repo trysniff/sniff \
  --signer-workflow trysniff/sniff/.github/workflows/release-candidates.yml \
  --source-ref refs/heads/main --source-digest SOURCE_COMMIT \
  --deny-self-hosted-runners
```

Candidate artifacts are available from the `workflow_dispatch` run that built
them. Build provenance is issued for trusted manual runs on `main`; manual runs
on other branches produce unsigned previews.

Use the full source commit from the trusted workflow run for `SOURCE_COMMIT`.
