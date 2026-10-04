# Recorded PR Collection Replay V1

Contract: `sniffbench-source-exposure-candidate-collection-v1`.
Scope: `recorded_pull_request_pages_only` under the explicit source-exposure
protocol v10. This is not historical identity proof, candidate-source verification,
source reuse adjudication, fresh blinding, benchmark admission or publication.

## Required Inputs

- An unchanged validated v10 protocol inheriting its sealed v9 recipe.
- Opaque independently verified census-frame and known-ID candidate capabilities
  from the same protocol, base, observation ledger, cutoff and census chain.
- The recorded v2 PR manifest/candidate carrier and original checkpoints at
  `pages/<lowercase-request-SHA256>.json` beneath an absolute plain directory.

The v2 historical-named schemas are data carriers here, not historical
credentials. No legacy historical binding audit is fabricated. Every request
and manifest must bind the exact v10 protocol and known-ID audit. Legacy
historical wrappers retain their own independent evidence requirements.

## Replay And Trust

Replay every required original page, including split probes and continuation
pages. Require exact census order, immutable repository IDs, API names, query
commitment, UTC partitions, split tree, request/cursor order, page counts,
duplicate rejection, candidate base/head/merge revisions and deterministic rank.
The unchanged shared parser permits API-name case differences only; it does not
convert clone URLs, strip suffixes or establish historical aliases.

The audit retains the full verified frame/population and known-ID audit, manifest,
candidates and ordered physical-file/request/raw-response/checkpoint commitments.
Full saved-audit equality after independent original-page replay is required to
issue an opaque verified collection capability. Structural reads and valid
self-checksums are not verification. Even adding whitespace to a checkpoint
changes the recorded physical-file commitment and invalidates a saved audit.

This establishes replay against supplied recorded artifacts, not independent
GitHub server attestation or a simultaneous global API snapshot. Captures are not
relabelled fresh blind observations. Known historical identity gaps remain
unresolved; their original coverage artifacts remain independently identifiable.

## Failure And Resource Policy

There is no fallback, recollection, network transport or partial-census success.
Missing, unsafe, invalid, substituted or oversized required data fails.
Checkpoint and decoded-response JSON reject duplicate keys. Reads are confined
to bounded plain files. SHA256 filenames must use exactly64lowercase hex digits.

Bounds:32MiB per checkpoint,256MiB aggregate checkpoint bytes,16384 page reads
and64MiB audit encoding including its digest and persisted newline. These are
evidence resource limits, not eligibility filters or OS-enforced CPU/memory
isolation. Exceeding a limit fails rather than truncating or dropping candidates.

The result always records `historical_identity_proof=not_issued`,
`candidate_admission_issued=false` and `publication_qualified=false`.

## Provider-Free Qualification

Run the exact14-case synthetic inventory through:

```sh
python tools/ci/temporal_prior_replay.py test source-exposure-collection
```

The fixtures cover all six languages, a1001-PR split with continuation pages,
saved replay, mutated IDs/revisions/chains/order/counts, missing pages, strict
storage and bounds. Existing legacy collection/pagination regressions remain
required after common replay changes. Synthetic evidence does not establish
real corpus eligibility. Own-head three-OS qualification and the separate
candidate Git/source, reuse, disclosure, operator, review, stop and scoring gates
remain required before any benchmark admission or publication claim.
