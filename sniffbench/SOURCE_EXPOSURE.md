# Source-exposure benchmark contracts

The planned historical-v3 protocol v10 is a separate source-exposure track.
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

## Remaining v10 admission

The base ledger alone cannot establish eligibility or authorize publication.
The separate v10 protocol, supplemental exposure observations, authenticated
candidate cutoff checks, retained-source reuse checks, binding audit, explicit
operator dispatch, stop/scoring gates and claim-labeled publication still need
implementation and qualification before a run. Previously observed source,
metadata and labels need explicit lineage and blinding disclosure; do not claim
retroactive precommit or universal non-exposure. Historical v9 stays closed.
