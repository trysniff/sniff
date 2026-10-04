# Source-exposure benchmark contracts

The planned historical-v3 protocol v10 is a separate source-exposure track.
The [original prior query byte replay](ORIGINAL_PRIOR_QUERY_REPLAY.md) preserves
the original local commitments without supplying missing historical identities.
It is not historical repository-identity proof and does not reinterpret v9.
The repository creation cutoff remains `2026-08-07T20:46:11Z`; all inherited
population, null-audit, language, ranking and exclusion rules remain required.

## Base ledger v1

`sniffbench-source-exposure-ledger-v1` reconstructs the exact pinned prior
exclusion seal: 1,879 partition memberships, 1,279 unique excluded names,
including both overlapping 600-entry partitions and failed/inaccessible sources.
It retains the six excluded pilot method IDs from the pinned review assignments.
Each membership retains its partition, source artifact commitment and position
in the canonical seal, not a fabricated original source coordinate.

This artifact's scope is `frozen_prior_declarations_only`. It records declarations
of excluded prior sources, not whether their content was received or reviewed.
`not_assessed_by_this_ledger` is not evidence of non-exposure: a failed clone can
already have transferred content. `historical_identity_proof: not_issued` and
`publication_qualified: false` are mandatory. Existing historical witnesses and
unresolved identities are unchanged.

Derivation uses exact pinned frame, exclusions, selection and original partition
artifacts. The pilot assignment bytes must have SHA-256
`b7c1c40b8937b223408b074022aa7231eee804763f998ef335444cc0580c388a`.
Replaying a saved ledger derives the complete expected artifact again and
compares every field, not just its caller-recomputable checksum.

The developer `sniffbench-frame` binary provides separate
`derive-source-exposure-ledger` and `validate-source-exposure-ledger` commands.
Each takes, in order: absolute artifact root, frame path, exclusions path,
selection path, pilot-assignment path, then output/saved-ledger path. Output is
create-new. Neither command collects a candidate, calls a model or admits a score.

## V10 recipe and base binding

`sniffbench-source-exposure-protocol-v10` is an explicit new recipe with a
`source_exposure` policy. It commits the inherited sealed v9 recipe, verified
base-ledger hash and required supplemental-exposure ledger hash. Reconstruction
of the v9 commitment rejects retuned census, cutoff, ranking, sampling, review
or stopping fields. Legacy protocol encodings and commitment recipes remain
unchanged. A supplemental hash is not evidence that supplemental replay passed.

`verify_frozen_source_exposure_ledger` issues an opaque, non-deserializable
verified base only after independent pinned-input replay. The base-binding API
requires that verified value, not a caller-asserted list or seal. Its separate
`sniffbench-source-exposure-base-binding-v1` audit replays the census frames and
null ledger, applying every frozen prior exclusion. The scope remains
`base_prior_exclusions_only`, historical proof remains `not_issued`, and
publication qualification remains false. It cannot be a legacy source audit.

Generic historical stop publication rejects v10 as well as v9. V10 is not an
automatic recovery route for a failed historical run. Sealing a recipe does not
authenticate its public precommit, authorize collection, or authorize scoring.

## Recorded observations v1

The supplemental `sniffbench-source-exposure-observation-ledger-v1` derives from
an exact committed catalog and original recorded-event/receipt/source bytes.
It preserves every verified frozen-base name and pilot method exclusion, then
adds recorded repository/method exclusions and retained-content commitments.
Stages distinguish selection declarations, metadata, received/reviewed source,
observed labels and partial/unknown transfer. An explicit null observation time
is unknown, not omitted evidence of exposure. Unavailable or unassessed source
remains excluded; the ledger cannot claim complete exposure knowledge.

Extensions require the verified predecessor, an unchanged observation prefix,
unchanged base, added events and strictly later catalog closure. Saved-ledger
verification independently replays all bytes; parsing/checksums do not issue
the opaque verified capability. V10 policy must bind that exact verified ledger.

Catalogs/events have closed v1 schemas. Resource bounds:4MiB catalog,
128KiB/event,16MiB/referenced evidence,128MiB total replay,32MiB ledger;
4096events,32source blobs/32receipts/256method exclusions per event. Exceeding a
bound fails, never silently truncates. Confined plain-file IO rejects unsafe
paths/file symlinks/root-escaping aliases/mutations; duplicate JSON keys and ambiguous missing unknown-time
fields fail. References use ASCII relative paths with no Windows-invalid names,
device basenames, stream notation or normalized aliases. This constrains artifact
references, not retained source contents. The receipt kind must match the declared
event stage.

Ledger outputs are bounded before creation (including their final newline) and
created exclusively through a pinned parent directory. Existing outputs are
never overwritten. On persistence or binding failure, any owned partial file
is unqualified and may remain; the writer never deletes by a path that may
now identify somebody else's replacement. Replaying original evidence, not
file presence, is required to issue trust.

This proves replay of recorded declarations, not authentication of original
historical repository identity, semantic method equivalence/reuse, a review
label, completeness of the catalog or public precommit. Those require their
separate gates. Scope stays `frozen_prior_and_recorded_observations_only`,
knowledge `incomplete_known_exposure_only`, historical proof `not_issued`, and
publication qualification false. No universal non-exposure claim is available.

## Census names and population scope

Public-ID census frames contain exact canonical API owner/name values, not clone
URLs. Their binding parser preserves suffix-bearing names (including terminal
`.git`) and requires canonical metadata and increasing numeric IDs. Generic
legacy clone-URL normalization remains separate. Names are never historical
identity or alias witnesses by themselves.

The inherited V2 population remains resolved IDs on retained verified crawl
pages. Probe-only IDs are boundary evidence, not cohort members; even a resolved
in-window probe may be absent from the retained crawl. Original captures remain
retained and committed. Nullable probes keep their explicit unknown-time and
probe-only attribution. This is not all REST IDs, complete retention of every
observed ID, a historical snapshot or proof that boundary metadata was unobserved.
Prior metadata/source observation lineage and blinding disclosure remain required.

## Candidate census and recorded-name binding

The separate candidate-frame audit consumes both opaque verified base and
recorded-observation ledgers; an asserted ledger hash or base-only audit cannot
substitute. It independently replays the original census manifest/captures/
frames/null ledger, applies the complete frozen-plus-recorded name union, and
retains numeric repository IDs, creation timestamps and original frame row
coordinates. `source_row_index` is zero-based within the committed CSV data rows, excluding
the header; filtering earlier rows never renumbers surviving coordinates.
Frozen and additional recorded exclusions are counted separately without overlap
inflation. All pilot/recorded method exclusions carry forward.

Saved audits have a 256 MiB bound including their digest and final newline, use
create-new pinned-parent output, and issue a distinct opaque verified capability
only after comparison of every field against replay. Structural JSON reads,
checksums and persisted asserted flags are not credentials. Missing original
census bytes, wrong ledger commitments, changed inherited recipes and mixed
legacy claim encodings fail without a fallback.

Scope is `census_creation_and_recorded_name_exclusions_only`; candidate admission
and publication remain false, historical proof `not_issued`. IDs and creation
dates here are reconstructed from retained census responses, not independently
signed GitHub/historical testimony. Unknown observations remain excluded; a
surviving name is not proof of no unrecorded exposure, identity/alias disjointness,
no source reuse, observation completeness or correct blinding. Even verified
candidate frames cannot unlock the legacy historical publication path.

## Source-backed known repository IDs

The known-ID ledger requires both verified frozen exclusions and an opaque
temporal-coverage capability issued by original-input replay. Coverage replay
does not mean every historical entity is witnessed. Only retained ID-bearing
witnesses contribute repository IDs; selected-PR witnesses lacking a repository
ID and unresolved-original-entity obligations remain explicit. All original
obligations, partition coordinates, known witness provenance, frozen names and
pilot-method exclusions are preserved, including repeated-ID memberships.

A separate candidate audit checks the exact verified census/observation chain
against those known IDs without using current names as identity evidence. A
known pre-cutoff ID in the post-cutoff census contradicts creation evidence and
fails the binding, even with a different current name. Missing historical IDs
are not recovered by current API lookups, invented from PR identifiers, or
treated as no exposure. Conflicting numeric/node IDs or creation witnesses fail.

Saved ledger/audit replay compares every field. Structural JSON reads, digests,
and asserted publication flags never issue capabilities. Persistence remains
bounded, pinned-parent and create-new. Scope is
`source_backed_known_repository_ids_only`; historical proof is `not_issued`,
candidate admission and publication remain false. This is not proof of alias
continuity, complete identity disjointness, or universal non-exposure.

## Retained-source file index v1

`sniffbench-source-exposure-retained-source-index-v1` requires verified frozen
base/observation ledgers and a committed `sniffbench-source-exposure-retained-file-catalog-v1`.
The catalog supplies repository-relative source paths for every available blob
occurrence, in original observation/blob order. Artifact references, commitments
and recorded repository names come from the verified observations, never an
asserted catalog hash or current-name identity lookup. Omissions, duplicates,
invented coordinates, unsafe paths or missing/changed original bytes fail.

The existing checked six-language parser derives methods from exact retained
UTF-8 source bytes. Unsupported archives/fragments require a separate decoder
contract; no opaque or empty-source fallback is provided. The index retains
file digests, parser-selected method-byte digests/ranges/ordinals, every frozen
membership, all exclusions and complete original observations including unknown
times and unavailable/partial captures. A file without methods is still known
retained source; a catalog with no available blobs is not no-exposure proof.

The fixed rule is `exact_nonempty_file_and_parsed_method_bytes_v1`, not normalized
or semantic equivalence. Resource bounds:4MiB catalog,16MiB/file,128MiB aggregate
replay,16384methods/file,32MiB saved index including digest/newline. Overflow fails
without truncation. Saved outputs use bounded pinned-parent create-new IO; only
independent original-byte derivation and full saved comparison issue a capability.
The method budget is enforced during extraction, before creating an excess
method record/source copy; overflow fails the call, never returns a partial
census. Existing unbounded parser entry points retain their behavior. These
input/extraction bounds are not OS-enforced parser memory or CPU isolation.
The committed parser recipe is `checked_bounded_methods_v1`. Python uses the
same validated RustPython AST and visits nested sync/async definitions; this
does not rewrite legacy unbounded/historical line-scanner censuses. Candidate
method fingerprints must replay this exact versioned recipe, not interchange
it with a legacy census. Original file bytes remain independently committed.

Scope is `recorded_retained_source_files_only`, knowledge remains incomplete,
historical proof `not_issued`, candidate admission/publication false. This index
does not bind candidate source to immutable repository IDs/revisions, adjudicate
reuse, establish capture completeness or satisfy blinding/stop/scoring gates.
An exact match may establish known overlap; no match cannot establish universal
non-exposure. Historical identity gaps remain unchanged.

## Remaining v10 admission

The base ledger alone cannot establish eligibility or authorize publication.
Authenticated
candidate cutoff checks, retained-source reuse checks, complete admission audit, explicit
operator dispatch, stop/scoring gates and claim-labeled publication still need
implementation and qualification before a run. Previously observed source,
metadata and labels need explicit lineage and blinding disclosure; do not claim
retroactive precommit or universal non-exposure. Historical v9 stays closed.
