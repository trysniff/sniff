# Recorded Candidate Source Replay V1

Contract: `sniffbench-source-exposure-candidate-source-v1`.
Catalog: `sniffbench-source-exposure-git-object-catalog-v1`.
Requires the opaque, original-page-verified v10 candidate collection. This is
not a collector, historical proof, reuse check, full semantic context or admission.

## Original Inputs

An absolute confined artifact root, original catalog path/SHA256, explicitly
selected absolute trusted native Git executable, and absolute plain scratch root
are mandatory. The OID-sorted catalog binds the exact collection audit, stream
rank/rank commitment, repository ID, PR number and base/head/merge OIDs. It records
original uncompressed commit/tree/blob payload paths/SHA256, object format, merge
parents, complete base/head/merge recursive tree inventories and original patch.
SHA-1 and SHA-256 are supported explicitly; no archive/decoder/runtime fallback.
Original bytes are never normalized or inferred from names/current lookups.

## Native Replay

Native Git operates only in a new owned bare object store, never an original
repository. Clear inherited environment; use empty home, configuration, template,
attributes, hooks and a separate index. No copied refs, hooks, alternates, replace
records, project execution, external diff/textconv or network protocols. The host
and explicitly selected Git executable are trusted runtime prerequisites, not
properties provable from artifact hashes. Runtime qualification is separate from
the portable audit; this is not OS-enforced CPU/memory/disk isolation.

Import bounded original payloads using native `hash-object --no-filters` and
compare every returned OID/type. Native strict fsck checks object validity and
connectivity. Replay commit types, tree OIDs, complete ordered NUL tree listings,
merge parents and base ancestry. Fingerprint all regular six-language source
paths using `checked_bounded_methods_v1`, the same recipe as retained prior files.
Source symlinks/gitlinks, invalid/unsupported required captures, omissions,
substitutions and unavailable originals fail. Non-source entries stay explicit.

Compare the original patch byte-for-byte to native diff: binary/full-index,
no renames, Myers/no-indent-heuristic, context 3, prefixes `a/` and `b/`, no color,
external diff/textconv or relative paths, short submodule format and no ignored
submodules. Apply it to the cached base index, never a checkout; native write-tree
must equal the merge tree. Empty patches use explicit allow-empty and still
require identical base/merge trees. [Native object hashing](https://git-scm.com/docs/git-hash-object),
[tree inventories](https://git-scm.com/docs/git-ls-tree),
[cached patch application](https://git-scm.com/docs/git-apply).

## Bounds And Claims

Catalog 16 MiB; raw object 16 MiB; objects 65536 / aggregate 256 MiB;
patch 32 MiB; tree listing 16 MiB / 16384 entries per snapshot;
parsed source 128 MiB aggregate / 16384 methods per file;
audit 64 MiB including commitment and final newline. Native commands have
600-second deadlines and bounded outputs: 64 KiB for small metadata/application,
16 MiB for inventories/import/fsck, 32 MiB for patch output. Exceeding any bound
fails, never truncates or silently reselects.

Saved JSON reading is structural only. Only full original-input replay and exact
saved-audit equality can issue the opaque source capability. Its scope is
`recorded_candidate_revision_files_only`; historical proof is `not_issued` and
admission/publication remain false. No supported methods does not mean clean.
The full inherited cutoff, exclusions and unresolved historical gaps remain in
the embedded verified collection audit. This does not prove universal non-exposure,
complete dependency/runtime context, fresh blinding or equivalent historical proof.
