# Cargo compiler observations

`patches/cargo-command-observations.patch` applies to upstream Cargo commit
`30a34c6821b57de0aaec83a901aca39f88f6778c`, the existing Windows bundle's
Cargo source pin. Upstream Cargo is MIT OR Apache-2.0 licensed; Sniff's
modifications are covered by this repository's AGPL-3.0-only license.

This is an opt-in producer component, not activation in the normal Sniff scan,
the installer, or the compatibility bundle. It reuses Cargo's real unit graph
and prepared compiler processes rather than joining by package, target name,
source path or serialized unit equality.

## Invocation

Build the patched Cargo, set `SNIFF_CARGO_COMPILER_OBSERVATIONS=1`, and request
executing JSON output, for example:

```text
cargo build --locked --offline --workspace --all-targets --message-format=json
cargo test --no-run --locked --offline --workspace --all-targets --message-format=json
cargo doc --no-deps --locked --offline --message-format=json
```

Unset the switch for ordinary upstream behavior. Any value other than exactly
`1` or unset is an error. Observation mode rejects non-JSON, dry-run, unit-graph-only,
compile-time-dependencies-only and extra-verbose (`-vv`) output. Executing
programs, tests, benchmarks or doctests is unsupported: `cargo run`, running
tests/benches and doctest graphs fail instead of silently missing those commands.
Compile tests and benchmarks with `--no-run` when needed. These observations
do not impose `--locked`/`--offline` on callers; producers must declare and enforce
their own dependency/network/input policy.

## Records

The same-session JSON stream carries:

- `sniff-unit-graph`: observation schema version 2 and the full standard Cargo unit graph,
  with original unit indices, roots, dependency edges, features, profiles and
  target data. The sorted serialization must agree with Cargo's actual immutable
  `UnitIndex` mapping. Distinct units are never collapsed by wire-object equality.
  The ordered side table describes the test role and standard-harness setting
  of each unit. The ordinary Cargo unit graph stays at its original version.
- `sniff-compiler-command`: schema version 1, actual unit index, tool (`rustc`
  or `rustdoc`), outer program, flattened wrapper/argument list, optional `arg0`,
  optional working directory and explicit environment set/unset changes.
- `sniff-subprocess-output`: schema version 1, actual unit index, stream
  `stdout` and the raw output line as an escaped string. Compiler or wrapper
  JSON cannot impersonate a Cargo-owned peer record in this stream.
- `sniff-compiler-dependency-inputs`: schema version 2, corresponding unit
  index and working directory, exact rustc dependency-output path, and the
  parsed file list. Each file carries either an emitted `byte_length` and
  `digest` (`algorithm=hex`), or an explicit null `checksum`. Environment
  dependencies give name and presence without including values. Failed
  compiler invocations do not produce this record.

Prepared commands are captured after dynamic build-script, native-library,
plugin and rustdoc example flags are added, immediately before execution.
The internal switch is explicitly removed from compiler/doc and build-script
child environments, including nested Cargo calls. That unset operation is
included in compiler-command environment changes. Non-UTF-8 command values fail;
there is no lossy display-string substitute. Graph validation runs once at
compile entry, not once per compiler unit.

Ordinary Cargo artifact, diagnostic, build-script and build-finished messages
retain their existing shapes. A warm build can emit a graph and fresh artifacts
without any compiler-command record. Missing command records are not proof of
absence or permission to invent a command from metadata.

## Trust And Limits

The contract is `sniff-cargo-prepared-commands-v2-not-world-admission`.
`compiler_execution_proven`, `input_closure_proven` and
`inherited_environment_observed` remain false. The graph header and command
records explicitly preserve their narrower scopes.

This observes prepared `ProcessBuilder` values, not the final OS launch after
jobserver setup or an argument-file retry. It does not capture the full inherited
environment, executable contents, source/input closure, successful execution
attestation or rust-analyzer definition-context binding. Output separation
establishes which records this trusted Cargo writes, not a cryptographic signature
or a trusted arbitrary compiler/wrapper. A failed process or incomplete stream
is not an admitted world, even if some prepared commands were emitted.

Dependency checksums come from rustc's dependency output when the selected
compiler configuration emits them. Missing checksums stay null; command
observations do not enable compiler checksum options. A checksum in this
record does not identify when rustc read the file. Generated or external
inputs, warm units, rustdoc and build-script execution can still lack
matching dependency evidence. Prepared-command rows and raw subprocess
output can contain local data; do not send raw transcripts to a model or
publish them as reports.

The component does not use removed `--build-plan`, static `Executor::init`
commands, best-effort build-analysis logs or a failed-query substitute. Remaining
producer work must bind complete per-unit inputs to backend semantics before
normal scan activation or compiler-world admission can be claimed.

## Qualification

The `Cargo command observations` workflow applies the patch to the exact source
pin and requires fresh compilation on Windows, macOS and Linux. Four helper
cases cover wrappers/arguments/environment, output separation, scoped control
flags and nonrepresentable native strings. Twelve owned offline cases cover
build/test unit identities and dynamic flags, rustdoc, wrapper-output spoofing,
nested Cargo, unsupported modes, failed builds, warm builds, ordinary mode,
compiler-emitted SHA-256 over CRLF source bytes, and harness-free test checks.

The same single native invocation also executes nine unchanged upstream
build-analysis and two unit-graph cases, without reusing fixture directories
between processes. One unrelated upstream compiler timing case requires nightly
Rust and is explicitly excluded, not counted as passed. All selected inventories
and zero-failure/zero-ignore outcomes are checked. Formatting and warning-denying
Clippy cover the changed source and tests. No model/provider call is involved.
These are focused producer regressions, not full Cargo/Sniff-suite, sandbox,
third-party workspace, exhaustive-world or release qualification.
