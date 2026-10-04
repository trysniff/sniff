# Recorded Retained Byte Overlap V1

Contract: `sniffbench-source-exposure-retained-overlap-v1`.
This implements the existing `exact_nonempty_file_and_parsed_method_bytes_v1`
rule using `checked_bounded_methods_v1`. It is benchmark exposure eligibility
evidence, not copying provenance/intent, semantic equivalence or a slop finding.

## Verified Inputs And Complete Comparisons

Require the opaque original-replay-verified candidate source and retained prior
index capabilities, exact v10 protocol and equal base ledger, observation ledger,
cutoff, method exclusions and parser recipe. Saved JSON is never a substitute
for either input capability. Each preceding issuer performs its original-byte
replay; this pure matcher does not claim to reread originals. The final operator
must replay the complete chain before accepting saved evidence.

Whole files match original SHA256 plus nonzero byte count. Parsed methods match
the shared recipe's SHA256 plus nonzero byte count, including across language
labels. Parsed representation is explicit: this adds no parser, normalization,
fuzzy/AST comparison or method-size/role exception. Hash commitments carry the
same cryptographic trust assumptions as the verified inputs. Common tiny helpers
or boilerplate can have recorded overlap; this does not call them copied or slop.

Compare every base/head/merge source file and parsed method against all retained
prior occurrences. Preserve repeated observation/revision coordinates and method
matches even when a whole file also matches. Output order: candidate file, file
matches first, candidate method, retained file, retained method. Coordinates resolve
through the full embedded original input audits; names are not identity witnesses.

## Limits And Result

Use keyed lookups rather than a quadratic full scan. Per-side file inventories:
65536; per-side aggregate methods:262144; overlap pairs:65536; audit:128 MiB including
commitment and newline. Count expansion is checked before append. Exceeding bounds
fails closed: no partial/truncated/deduplicated audit or silent reselection.
Strict bounded absolute/create-new saved IO is structural only; deterministic
rederivation from the verified capabilities plus exact saved equality issues the
opaque overlap capability.

Any pair yields `recorded_exact_overlap`, which the later admission path must
reject. No pair yields only `no_recorded_exact_overlap`. Scope is
`recorded_retained_byte_fingerprints_only`, knowledge remains incomplete,
historical proof `not_issued`, admission/publication false. Unknown/unavailable
content, inherited cutoff/exclusions and all unresolved historical commitments
remain explicit in the full input audits. No match proves neither clean code nor
universal non-exposure, historical disjointness, fresh blinding or admission.
Full capture/export, context closure, operator, review/stop/scoring/publication
and product/comparative qualification remain separate requirements.
