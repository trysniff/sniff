# Original prior query byte replay v1

Contract: `sniffbench-original-prior-query-crlf-replay-v1`.

This input recipe reconstructs the locally committed original Windows query
representation used by the prior blind/research/synthetic temporal proofs.
It does not authenticate query transmission or add historical identity evidence.
The original proof schemas, serialized commitments and coverage remain unchanged.

## Exact inputs and transformation

The two existing GraphQL source files retain their exact Git LF content.
Their checkout format is now explicitly LF on every platform. The recipe rejects
changed bytes, CRLF/mixed inputs, missing final newlines and interchanged query
kinds. There is no platform-dependent hash selection or tolerant input fallback.

After verifying the canonical LF input hash, replace every LF byte with CRLF.
Verify the resulting original-byte hash before using those bytes in the unchanged
proof commitment recipe. The transform is prescribed evidence replay, not a
normalization applied to arbitrary source artifacts.

| Input | Canonical Git LF SHA256 | Original Windows CRLF SHA256 |
| --- | --- | --- |
| `src/benchmark_assets/historical-v3-blind-prior-identities.graphql` | `96723c84daed0a43ecfa13429df743eb5450c09dbe28ad8add76c42479a5cd5f` | `e29d0d9053b28564a2ad656a211f4d493b03af6dc2bc831537c7284786591fa8` |
| `src/benchmark_assets/historical-v3-small-prior-identities.graphql` | `dec9c61f12d1870a7656d1d59645af309c1cddee9442ad991f01d07613a04941` | `2d62d877331f246bdd1804975b69af7ce952eaab05df17b78005ba4a75eddd50` |

Original blind proof commitment:
`df76797191a4181ff3bc979bb73de55189d8b2cd0abeb00a58a50742acd1514b`.
Original research/synthetic proof commitment:
`25facb072a2cb96bb52a69fd456541ec93fdc08e7ba939ff9953b895bcc76e18`.
Original aggregate coverage commitment:
`e10d4184bf9026d39074ab3426f5d6ce485bf891a79ef23688379caea603865d`.

## Lineage and limitations

The prior recipe at commit `a2d807f70aa935553aecf69d0247a6228692cfb6`
hashed query checkout bytes directly. Windows CRLF and Linux/macOS LF produced
different query/proof commitments despite identical witnesses. Replacing only
the two original query hashes with their LF hashes changes15 component proof
references and reproduces the failed LF-derived coverage commitment
`b6511125c2c5221d746cafdd53d0ab0bd30195ba3a110c8def4404a412f5311e`.
That failed alternative is not accepted as a second historical commitment.

The existing public query constants describe canonical LF source. Live API
queries need not share the reconstructed original-byte representation; response
replay and original local query commitments are distinct evidence. This recipe
does not claim original wire-byte provenance or continuous historical ownership.

The cutoff remains `2026-08-07T20:46:11Z`. All1879 prior memberships,1279
excluded names and6pilot method exclusions remain unchanged. All1200 unresolved
obligations across600names stay unresolved. Historical publication stays closed;
this recipe is not full source-exposure benchmark admission or qualification.

## Required qualification

`python tools/ci/temporal_prior_replay.py test prior-query-bytes` requires all6
positive/adversarial byte-replay tests by exact name and observed pass result.
The existing small, blind and actual aggregate coverage tests assert the original
unchanged commitments after independent replay. The own-head three-OS temporal
matrix and packaged source inputs must qualify; merely listing these tests or
passing a parent job is insufficient.
