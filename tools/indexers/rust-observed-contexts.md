# Rust backend observations

`patches/rust-analyzer-observed-contexts.patch` applies to upstream
rust-analyzer commit `b54a82b321c9617c5cf0b07ac0f12c08f7bc5902`
(tag `2026-08-03`). Upstream rust-analyzer is MIT OR Apache-2.0 licensed;
the Sniff modifications are covered by this repository's AGPL-3.0-only license.

The patch adds opt-in SCIP flags:

```text
rust-analyzer scip . --output index.scip --sniff-project-model-output contexts.json
```

To select exactly one loaded backend crate root/name and its actual dependency
closure, provide both selectors:

```text
rust-analyzer scip . --output index.scip --sniff-project-model-output contexts.json --sniff-crate-root src/lib.rs --sniff-crate-name my_crate
```

The root must be inside the repository. Missing or ambiguous backend matches
fail; selection is not a name-based symbol resolver. Unrelated reverse-dependent
crates are removed before analysis snapshots, without rewriting retained inputs.

Selected-context SCIP also indexes workspace files introduced by item-list
`include!` expansions when the file has one unambiguous compiler source
association. Definitions in those files do not need an external caller to
enter the index. Competing associations and other workspace include fragment
kinds are rejected on this path rather than silently omitted. This does not
change ordinary SCIP output or establish a complete compiler-world census.

Both output destinations must be new files in existing directories. The command
refuses degraded primary/sysroot Cargo metadata, stitched sysroots, unavailable
toolchain/target information, and failed build-script context. Invalid SCIP
configuration is an error rather than a logged configuration default.

Observation mode enables strict primary, rustc-source and sysroot Cargo metadata:
there is no `--no-deps` prefetch or failed-full-query substitution, no copied
lockfile, and each full metadata command requires `--locked`. Missing or failed
sysroot metadata cannot be replaced by a stitched graph. Explicit no-deps and
lockfile-redirection arguments or environment settings are rejected. Before
metadata execution, an effective Cargo configuration query using the same
program, working directory, invocation environment and config selectors must succeed;
resolver or config-env lockfile redirection is rejected too.
Strict observations also use Cargo for workspace-root, sysroot, target, cfg,
target-layout and required rustc-source library-directory queries. Query failures
are errors, not triggers for direct-rustc retries, host-target substitution or
an empty cfg/layout. Config selectors have consistent precedence; exactly one
target is required. A host target is used only after a successful effective-config
query establishes that no target was configured. The selected sysroot must match
the same target's Cargo compiler. Rust sources must already exist; no rustup
component installation or alternate source search is attempted.
Cargo feature and target options remain before the single rustc passthrough
delimiter, including when callers already supply compiler arguments.

Config/compiler-print queries set `RUSTC_BOOTSTRAP=1` for their unstable Cargo
interfaces; metadata does not receive that additional override. Ordinary upstream
mode retains its recovery branches. Strict mode is opt-in and does not bypass an
unsupported or failing selected Cargo toolchain.

Compiler cfg identifiers and string values use the pinned Rust lexer and literal
escaper. Target layouts use the pinned Rust ABI parser plus explicit validation
of the supported [LLVM layout components](https://llvm.org/docs/LangRef.html#data-layout)
that parser otherwise ignores. Unknown or unsupported layout extensions fail;
this is not a replacement for LLVM or a guarantee of every target extension.
Non-byte pointer sizes and index widths fail because the pinned ABI backend
rounds them to bytes; they are unsupported here, not necessarily invalid LLVM.
Cargo 1.96 rejects Unicode cfg keys internally even though rustc accepts them.
The cfg parser preserves those identifiers, but an actual Cargo query failure
still fails the observation without a direct-rustc workaround.

The sidecar records the backend's crate roots, editions, effective analysis cfg,
crate environments, dependency contexts, observed module files (including body
and block maps), included files, parser errors, and inactive source ranges.
The source inventory reuses the ownership traversal rather than enumerating only
crate-level modules. Include-call identities retain the backend's item, statement,
expression, type or pattern grammar. Raw included-source lexer/parser errors keep
original byte ranges; shebang prefixes are excluded with offsets preserved.
Expansion parser errors use the backend span mapping. Unmappable include parser
errors and failed include expansions have separate counters, not guessed source
ranges or silent absence. Macro-expansion inactive ranges are counted as unmapped, not
promoted to original-source exclusions. Inline diagnostic traversal is not
repeated. Duplicate context identities fail rather than merging ambiguously.

Output files are staged and synced before no-clobber publication. The sidecar
is published last, only after SCIP publication succeeds. Its byte length and
SHA-256 digest pair it with the exact serialized SCIP output. The legacy TentHash
checksum is retained too. **Neither digest is a signature, authenticated compiler
provenance, or complete input-closure seal.** `cryptographic_seal` therefore remains
false. A sidecar-publication failure can leave a complete SCIP file
and returns an error. It must not be treated as a completed observation pair.

## Source Buffers

The opt-in observed loader retains the exact bytes supplied to its VFS, even
after the changes are applied to analysis. It does not reread source paths to
reconstruct those buffers. Captured bytes follow file updates and are removed
for deleted or excluded files. Capture mode compares bytes as well as the
ordinary fast hash, so a hash collision cannot suppress a changed buffer.

The loader refuses unreadable crate roots rather than silently dropping those
targets from the graph. It reports all unavailable root paths in sorted,
deduplicated order before applying the graph to analysis. It also refuses invalid
UTF-8, missing or mismatched snapshots, and channel closure without a finished
notification before applying source changes or enabling attribute-macro expansion.
Ordinary upstream loading keeps its existing
behavior and does not retain buffers. Retention adds memory overhead only in
observation mode; source bytes are not dumped into the sidecar.

Initial filesystem loading reports read and traversal failures, omitted cyclic
directory links, unrepresentable paths and unsupported source objects through an
opt-in `LoadError` message. Strict consumers reject those messages or unavailable
worker bytes before applying changes to analysis. Explicit files and synchronous
crate-root reads require regular files; configured directory roots must actually
be directories, independent of filename extension. Ordinary upstream loading
does not enable error reporting and preserves its existing omission behavior.

Only the project model's declared optional rust-analyzer config inputs may be
absent. Strict construction omits them only on a `symlink_metadata` NotFound;
present objects, dangling links and other inspection failures still enter strict
loading. This is not a failed-read fallback. Explicit exclusions remain exclusions.
These checks cover initial loading, not runtime watching or race-proof input
sealing: source paths can still change between inspection, opening and loading.

Declared procedural-macro inputs must also load successfully before the observed
database is changed. Missing compiler artifacts, disabled or unavailable required
servers, and failed library loading are errors; ordinary upstream recovery is
unchanged. A project with no declared procedural macros does not require a server.
The same single server query can successfully return zero declarations for a
valid empty library. Observed loading records that known-empty result, without
converting any failed query into success or retrying with another provider.
Native fixtures exercise actual compiler-produced libraries and the selected
toolchain's server, including mixed failures that leave an existing database
unchanged. This is load-result qualification, not an immutable binary/configuration
input seal, macro-expansion completeness, or full compiler-world admission.

Schema 3 adds `source_bindings`: deterministically sorted absolute VFS paths,
raw-buffer and analysis-text byte lengths, and separate `raw_sha256_hex` and
`analysis_sha256_hex` commitments. Existing VFS files and analysis source-root
files must match exactly. Raw bytes must equal the actual analysis text bytes;
missing capture, changed buffers, unbound inputs and unsupported virtual paths
fail rather than reconstructing bytes from analysis or disk. This includes
loaded inactive and unused files, not just files with emitted symbols.

Every emitted SCIP document must have a canonical repository-relative path and
a source binding. Duplicate, escaped or unbound document paths fail before
either output is published. Observed mode converts native Windows document
separators to `/` and resolves binding paths with the VFS's lexical normalization;
ordinary upstream SCIP emission is unchanged.

These are **byte commitments, not complete input-closure proof**. They are not
authenticated independently of the backend that supplies them. Files,
configuration and build-script inputs can still change during loading; there is
no immutable workspace snapshot or complete compiler input census here.

## Selected Contexts

The sidecar uses schema 4 and contract
`sniff-rust-observed-crate-contexts-v4-not-world-admission`.
Selected mode independently traverses compiler-owned module/block maps,
body/signature/field expression stores, associated items and include calls.
Competing source associations fail rather than letting a first-module lookup
silently select one. Inline lexical scopes are not separate whole-file owners.
Missing backend module ownership also fails.

Selected-mode macro indexing retains every distinct supported descended
definition rather than only the first nonempty expansion. Global SCIP symbols
are qualified by each **definition's** retained backend crate context, including
referenced dependencies outside emitted documents. Remaining distinct-definition
symbol aliases fail. Local symbols retain SCIP's document-local semantics.
The sidecar records the selected root, each emitted document's owner and the
namespace-to-context mapping for global symbols. SHA-256 namespace hashes
distinguish observed identities; they are not signatures or compiler-input
closure proof.

Without both selectors, the exporter retains the unselected observation behavior
and marks occurrence-context selection unavailable. It does not claim coherent
selected occurrence facts from that mode.

## Cargo Units

The production observation loader requires both locked workspace/all-targets
build and test [Cargo unit graphs](https://doc.rust-lang.org/cargo/reference/unstable.html#unit-graph)
before loading build-script and analysis state. These queries use the effective
target, Cargo program, working directory, environment, configuration selectors
and feature selection from strict discovery. Their unstable interface requires
`RUSTC_BOOTSTRAP=1`; unsupported or failed queries are errors, not metadata or
host-target substitutions. Arguments that narrow or replace the unit census
are rejected. Graph queries themselves do not execute the owned build scripts.

`cargo_unit_graphs` records the Cargo version, query provenance and both complete
parsed version-1 graphs. Array order, original unit indices, roots, parallel
dependency edges, profiles and additional wire fields are preserved. Identical
wire objects are still distinct units; package/name/root joins cannot collapse
them. Graph validation rejects missing profile settings, blank platform values,
invalid indices, unreachable units and cycles. This is parsed JSON preservation,
not an exact-byte or authenticated commitment to Cargo's stdout.

Pure exporter fixtures can have a null unit observation; native observation
loading only supplies graphs after both queries succeed. These graphs are not
yet bound to rust-analyzer definitions. `compiler_unit_binding_complete` and
`input_closure_proven` remain false, and the captured build/test selection is
not an exhaustive declared feature/target/world domain.

## Explicit Limits

This is **not a qualified compiler-world producer** and is not enabled in
Sniff's normal scan or its released indexer bundles. No manifest URLs or binary
checksums are changed by adding this patch.

- `declared_world_domain_complete` and `input_closure_proven` are always false.
- Effective rust-analyzer cfg includes backend adjustments; it is not proof of
  literal rustc flags, every Cargo target, or every declared feature/target world.
- Context selection covers one uniquely selectable loaded backend crate and its
  dependencies, not an exhaustive declared Cargo target/feature/world domain.
- File/parser inventories now cover observed body/block maps and include calls.
  `block_local_module_file_coverage_complete` remains false: this traversal does
  not prove exhaustive macro/source associations or declared-world coverage.
- Diagnostics are queried only for crates rooted beneath the selected repository
  root, including any local or vendored dependencies there. Crates outside that
  root are explicitly marked as not queried.
- The strict observed Cargo loader bypasses its legacy query-recovery branches;
  other upstream loaders still contain recovery. This does not seal effective
  configuration, compiler inputs or workspace files against concurrent changes.
- Some valid target-layout extensions are unsupported by the pinned backend and
  fail explicitly. Six built-in release-platform layout queries are tested, not
  native execution or exhaustive qualification of every Rust target.
- The sidecar can contain crate environment values. Keep it private unless
  independently checked for secrets. It is not a public benchmark artifact.

Do not interpret empty observations as Clean, complete coverage, a compiler
exclusion census, or permission to reuse compiler results. Complete declared-world
discovery, closure sealing, public/consumer facts, complete source inventories,
and sandboxed native qualification remain necessary before production admission.

## Qualification

The `Rust backend observations` workflow applies the patch to the exact pristine
upstream pin and compiles it with Rust 1.96.0 on Windows, macOS, and Linux. It
requires all nineteen exporter tests, ten selected-context tests, the same-package
symbol-target regression, three sysroot tests, seven strict metadata tests,
twenty-nine strict discovery tests, eight retained-loader tests, eleven native loader
tests, nine common filesystem-worker tests (plus three Unix tests) and five VFS snapshot
tests, nine source-binding tests and the nested native-path publication regression,
checks
that the binaries came from fresh compilation of that checkout, and runs
warning-denying Clippy. The owned metadata fixtures execute offline Cargo queries
and cover failed full queries, argument/config redirection, failed config queries,
missing lockfiles, unchanged locked inputs and missing/failed sysroot metadata.
The strict discovery fixtures cover actual Cargo queries without executing the
owned panic-on-build build script, selector precedence, selected-target sysroot
mismatch, failed workspace/config/compiler queries, rustc-source query failure,
escaped/Unicode cfg parsing, invalid or unsupported target layouts, and compiler
passthrough with selected Cargo features/targets. Built-in layout queries
cover Windows/macOS/Linux x86_64 and aarch64 without compiling those targets.
The owned sysroot fixture uses minimal generated core sources with the real
compiler; it is not qualification of the installed standard library.
Two native CLI fixtures invoke the actual SCIP entrypoint: a successful owned
workspace carries both Cargo graphs into the paired sidecar, while a missing
lockfile fails without publishing either output or creating the lockfile.
Unit-graph fixtures also cover default/no-default/all-feature selections,
virtual workspaces with restricted default members, host procedural-macro
units, custom profiles, unchanged locked inputs and invalid graph structure.
The successful-first-query/failed-second-query transition is not separately
fault-injected by these fixtures; error propagation rejects the pair in code.
Source-inventory regressions cover block modules in bodies, signatures, fields
and discriminants, per-crate ownership, included-source syntax errors, all five
include fragment grammars, and lexer error ranges with and without shebangs.
Source-buffer regressions cover byte-preserving BOM/CRLF/Unicode loading,
rejection of invalid UTF-8 and interrupted loading before source application,
missing or excluded snapshots, collision detection, update/change merging,
deletion/recreation, and ordinary-mode preservation.
Native loader fixtures exercise actual offline Cargo metadata and the filesystem
worker: two metadata-declared missing target roots fail without database mutation,
valid workspace/inactive/owned-core files preserve captured bytes, and invalid
worker UTF-8 fails instead of being silently omitted. A virtual workspace without
the optional config loads successfully. Unavailable non-root inputs fail before
database application: an owned exclusive file lock on Windows and an owned Unix
socket on Unix, without assuming permission denial under privileged execution.
Filesystem-worker fixtures cover actual missing-directory and explicit-read
errors, exclusions, extensionless non-directory roots, unsupported native path
representations and ordinary-mode preservation. Unix additionally requires
owned FIFO rejection for explicit, directory-root and synchronous loads, plus
cyclic-link reporting and explicitly excluded cyclic links. Those platform tests
are required by the native matrix, not inferred from a Windows-only execution.
The launcher uses upstream's
working-directory and no-rustup-auto-install guard. Fixtures reuse the existing
temporary-directory dependency and the local toolchain crate; no new external
package version is required. They use generated minimal core sources with the
real compiler identity, not the installed standard library or build-script proof.
Source-commitment regressions cover SHA-256 vectors, actual retained-byte binding,
stale analysis, missing/extra/deleted/excluded inputs, publication refusal,
inactive/include buffers, sorted output and canonical nested native document paths.
These backend library tests are not third-party workspace, sandbox, release-bundle,
or exhaustive-world proofs. They make no model calls.
