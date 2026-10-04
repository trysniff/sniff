use sha2::{Digest, Sha256};

const CONTRACT: &str = "sniffbench-original-prior-query-crlf-replay-v1";

#[derive(Clone, Copy)]
pub(super) enum OriginalPriorQuery {
    Blind,
    Small,
}

impl OriginalPriorQuery {
    fn commitments(self) -> (&'static str, &'static str) {
        match self {
            Self::Blind => (
                "96723c84daed0a43ecfa13429df743eb5450c09dbe28ad8add76c42479a5cd5f",
                "e29d0d9053b28564a2ad656a211f4d493b03af6dc2bc831537c7284786591fa8",
            ),
            Self::Small => (
                "dec9c61f12d1870a7656d1d59645af309c1cddee9442ad991f01d07613a04941",
                "2d62d877331f246bdd1804975b69af7ce952eaab05df17b78005ba4a75eddd50",
            ),
        }
    }
}

pub(super) fn replay_original_query_bytes(
    kind: OriginalPriorQuery,
    canonical_lf: &str,
) -> Result<Vec<u8>, String> {
    let (canonical_sha256, original_sha256) = kind.commitments();
    if canonical_lf.contains('\r') || sha256(canonical_lf.as_bytes()) != canonical_sha256 {
        return Err(format!("{CONTRACT}: canonical LF query input changed"));
    }
    // Replay the pinned original Windows commitment, not a tolerant normalization.
    let original = canonical_lf.replace('\n', "\r\n").into_bytes();
    if sha256(&original) != original_sha256 {
        return Err(format!(
            "{CONTRACT}: original CRLF query bytes do not replay"
        ));
    }
    Ok(original)
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BLIND: &str =
        include_str!("benchmark_assets/historical-v3-blind-prior-identities.graphql");
    const SMALL: &str =
        include_str!("benchmark_assets/historical-v3-small-prior-identities.graphql");

    #[test]
    fn replays_exact_original_blind_query_commitment() {
        let original = replay_original_query_bytes(OriginalPriorQuery::Blind, BLIND).unwrap();
        assert_eq!(
            sha256(&original),
            "e29d0d9053b28564a2ad656a211f4d493b03af6dc2bc831537c7284786591fa8"
        );
        assert_eq!(original, BLIND.replace('\n', "\r\n").as_bytes());
    }

    #[test]
    fn replays_exact_original_small_query_commitment() {
        let original = replay_original_query_bytes(OriginalPriorQuery::Small, SMALL).unwrap();
        assert_eq!(
            sha256(&original),
            "2d62d877331f246bdd1804975b69af7ce952eaab05df17b78005ba4a75eddd50"
        );
        assert_eq!(original, SMALL.replace('\n', "\r\n").as_bytes());
    }

    #[test]
    fn pins_canonical_lf_input_bytes_separately_from_original_bytes() {
        for (kind, input) in [
            (OriginalPriorQuery::Blind, BLIND),
            (OriginalPriorQuery::Small, SMALL),
        ] {
            assert!(!input.contains('\r'));
            assert!(input.ends_with('\n'));
            let (canonical, original) = kind.commitments();
            assert_eq!(sha256(input.as_bytes()), canonical);
            assert_ne!(canonical, original);
        }
    }

    #[test]
    fn rejects_alternate_line_endings_without_a_fallback() {
        for (kind, input) in [
            (OriginalPriorQuery::Blind, BLIND),
            (OriginalPriorQuery::Small, SMALL),
        ] {
            for changed in [
                input.replace('\n', "\r\n"),
                input.replacen('\n', "\r\n", 1),
                input.replace('\n', "\r"),
            ] {
                assert!(replay_original_query_bytes(kind, &changed).is_err());
            }
        }
    }

    #[test]
    fn rejects_missing_changed_or_extended_query_bytes() {
        for (kind, input) in [
            (OriginalPriorQuery::Blind, BLIND),
            (OriginalPriorQuery::Small, SMALL),
        ] {
            for changed in [
                String::new(),
                input.trim_end().to_string(),
                format!("{input} "),
                input.replacen("id", "changedId", 1),
            ] {
                assert!(replay_original_query_bytes(kind, &changed).is_err());
            }
        }
    }

    #[test]
    fn refuses_interchanged_query_kinds() {
        assert!(replay_original_query_bytes(OriginalPriorQuery::Blind, SMALL).is_err());
        assert!(replay_original_query_bytes(OriginalPriorQuery::Small, BLIND).is_err());
    }
}
