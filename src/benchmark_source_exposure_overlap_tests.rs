use super::*;
use crate::benchmark::release::*;
use std::fs;

#[path = "benchmark_source_exposure_overlap_fixtures.rs"]
mod fixtures;
use fixtures::{Fixture, SOURCES, rehash};

#[path = "benchmark_source_exposure_overlap_boundary_tests.rs"]
mod boundaries;

fn positive(format: SourceExposureGitObjectFormat) {
    let fixture = Fixture::new(format, &SOURCES);
    let audit = fixture.derive();
    assert_eq!(
        audit.disposition,
        SourceExposureOverlapDisposition::RecordedExactOverlap
    );
    assert_eq!(audit.matches.len(), 36);
    assert_eq!(audit.candidate_source, *fixture.candidate.audit());
    assert_eq!(audit.retained_index, *fixture.prior.index());
    assert_eq!(fixture.verify(&audit).unwrap().audit(), &audit);
    for (file_index, file) in audit.candidate_source.files.iter().enumerate() {
        let prior = audit
            .retained_index
            .files
            .iter()
            .position(|prior| prior.language == file.language)
            .unwrap();
        assert_eq!(
            audit.matches[file_index * 2],
            SourceExposureExactOverlap::File {
                candidate_file_index: file_index,
                retained_file_index: prior
            }
        );
        assert_eq!(
            audit.matches[file_index * 2 + 1],
            SourceExposureExactOverlap::ParsedMethod {
                candidate_file_index: file_index,
                candidate_method_index: 0,
                retained_file_index: prior,
                retained_method_index: 0
            }
        );
        assert_ne!(
            file.repository_path,
            audit.retained_index.files[prior].descriptor.repository_path
        );
    }
    assert!(!audit.candidate_admission_issued && !audit.publication_qualified);
    assert_eq!(
        audit.historical_identity_proof,
        SourceExposureHistoricalProof::NotIssued
    );
}

#[test]
fn sha1_full_original_chain_matches_all_six_languages_and_three_revisions() {
    positive(SourceExposureGitObjectFormat::Sha1);
}

#[test]
fn sha256_full_original_chain_matches_all_six_languages_and_three_revisions() {
    positive(SourceExposureGitObjectFormat::Sha256);
}

#[test]
fn method_only_overlap_in_large_different_files_is_not_size_exempted() {
    let fixture = Fixture::new(
        SourceExposureGitObjectFormat::Sha1,
        &[(
            "other/large.rs",
            b"// different module context\nfn value() -> i32 { 1 }\nfn another() {}\n",
        )],
    );
    let audit = fixture.derive();
    assert_eq!(audit.matches.len(), 3);
    assert!(audit.matches.iter().all(|m| matches!(
        m,
        SourceExposureExactOverlap::ParsedMethod {
            candidate_method_index: 0,
            retained_method_index: 0,
            ..
        }
    )));
}

#[test]
fn duplicate_prior_occurrences_preserve_complete_pair_order_and_coordinates() {
    let fixture = Fixture::new(
        SourceExposureGitObjectFormat::Sha1,
        &[SOURCES[4], ("another/value.rs", SOURCES[4].1)],
    );
    let audit = fixture.derive();
    assert_eq!(audit.matches.len(), 12);
    let (groups, remainder) = audit.matches.as_chunks::<4>();
    assert!(remainder.is_empty());
    for rows in groups {
        let SourceExposureExactOverlap::File {
            candidate_file_index,
            retained_file_index: 0,
        } = rows[0]
        else {
            panic!("first original prior file")
        };
        assert_eq!(
            rows[1],
            SourceExposureExactOverlap::File {
                candidate_file_index,
                retained_file_index: 1
            }
        );
        assert_eq!(
            rows[2],
            SourceExposureExactOverlap::ParsedMethod {
                candidate_file_index,
                candidate_method_index: 0,
                retained_file_index: 0,
                retained_method_index: 0
            }
        );
        assert_eq!(
            rows[3],
            SourceExposureExactOverlap::ParsedMethod {
                candidate_file_index,
                candidate_method_index: 0,
                retained_file_index: 1,
                retained_method_index: 0
            }
        );
    }
    assert_ne!(
        audit.retained_index.files[0].descriptor.retained_blob_index,
        audit.retained_index.files[1].descriptor.retained_blob_index
    );
}

#[test]
fn repeated_observation_events_remain_distinct_even_with_the_same_original_blob() {
    let fixture =
        Fixture::with_occurrences(SourceExposureGitObjectFormat::Sha1, &[SOURCES[4]], true);
    let audit = fixture.derive();
    assert_eq!(audit.matches.len(), 12);
    assert_eq!(audit.retained_index.files.len(), 2);
    assert_eq!(
        audit.retained_index.files[0].artifact,
        audit.retained_index.files[1].artifact
    );
    assert_eq!(
        audit.retained_index.files[0].descriptor.observation_index,
        0
    );
    assert_eq!(
        audit.retained_index.files[1].descriptor.observation_index,
        1
    );
    assert!(
        audit.retained_index.observations[0]
            .record
            .observed_at_utc
            .is_none()
    );
}

#[test]
fn exact_cross_language_file_and_method_bytes_still_record_overlap() {
    let fixture = Fixture::new(
        SourceExposureGitObjectFormat::Sha1,
        &[("other/value.ts", SOURCES[1].1)],
    );
    let audit = fixture.derive();
    assert_eq!(audit.matches.len(), 6);
    assert!(audit.matches.iter().all(|m| match m {
        SourceExposureExactOverlap::File {
            candidate_file_index,
            ..
        }
        | SourceExposureExactOverlap::ParsedMethod {
            candidate_file_index,
            ..
        } => audit.candidate_source.files[*candidate_file_index].language == "javascript",
    }));
    assert_eq!(audit.retained_index.files[0].language, "typescript");
}

#[test]
fn no_matches_and_unavailable_prior_content_never_issue_clean_or_admission() {
    for sources in [
        &[][..],
        &[("other/other.rs", b"fn entirely_different() {}\n".as_slice())][..],
    ] {
        let fixture = Fixture::new(SourceExposureGitObjectFormat::Sha1, sources);
        let audit = fixture.derive();
        assert_eq!(
            audit.disposition,
            SourceExposureOverlapDisposition::NoRecordedExactOverlap
        );
        assert!(audit.matches.is_empty());
        assert_eq!(
            audit.exposure_knowledge,
            SourceExposureKnowledge::IncompleteKnownExposureOnly
        );
        assert_eq!(
            audit.retained_index.observations,
            fixture.retained.observations.ledger().observations
        );
        assert_eq!(
            audit.retained_index.observations[0]
                .record
                .retained_source_state,
            SourceExposureRetainedSourceState::Unavailable
        );
        assert!(!audit.publication_qualified && !audit.candidate_admission_issued);
    }
}

#[test]
fn changed_original_prior_bytes_cannot_refresh_verified_inputs() {
    let fixture = Fixture::new(SourceExposureGitObjectFormat::Sha1, &SOURCES);
    let index = fixture.prior.index();
    let path = fixture
        .retained
        .fixture
        .root
        .path()
        .join(&index.files[0].artifact.artifact_path);
    fs::write(&path, b"changed original source").unwrap();
    assert!(
        verify_source_exposure_retained_index(
            &fixture.retained.base,
            &fixture.retained.observations,
            &fixture.retained.inputs(),
            index
        )
        .is_err()
    );
    fs::remove_file(path).unwrap();
    assert!(
        verify_source_exposure_retained_index(
            &fixture.retained.base,
            &fixture.retained.observations,
            &fixture.retained.inputs(),
            index
        )
        .is_err()
    );
    // Already-issued immutable capabilities describe their verified snapshot, not a new live read.
    assert_eq!(fixture.derive().retained_index, *index);
}

#[test]
fn different_verified_observation_chain_and_legacy_protocol_fail() {
    let first = Fixture::new(SourceExposureGitObjectFormat::Sha1, &SOURCES);
    let second = Fixture::new(SourceExposureGitObjectFormat::Sha1, &[]);
    assert!(
        derive_source_exposure_retained_overlap(
            &first.source.collection.protocol,
            &first.candidate,
            &second.prior
        )
        .is_err()
    );
    let mut protocol = first.source.collection.protocol.clone();
    protocol.schema_version = 9;
    assert!(
        derive_source_exposure_retained_overlap(&protocol, &first.candidate, &first.prior).is_err()
    );
}

#[test]
fn rehashed_saved_matches_coordinates_lineage_and_claims_cannot_issue_trust() {
    let fixture = Fixture::new(SourceExposureGitObjectFormat::Sha1, &SOURCES);
    let original = fixture.derive();
    for mutation in 0..9 {
        let mut audit = original.clone();
        match mutation {
            0 => audit.matches.clear(),
            1 => audit.matches.swap(0, 1),
            2 => {
                audit.matches[0] = SourceExposureExactOverlap::File {
                    candidate_file_index: 999,
                    retained_file_index: 0,
                }
            }
            3 => audit.disposition = SourceExposureOverlapDisposition::NoRecordedExactOverlap,
            4 => audit.retained_index.files[0].descriptor.observation_index += 1,
            5 => audit.candidate_source.catalog.identity.repository_id += 1,
            6 => audit.candidate_admission_issued = true,
            7 => audit.publication_qualified = true,
            _ => audit.retained_index.excluded_repositories.clear(),
        }
        rehash(&mut audit);
        assert!(fixture.verify(&audit).is_err(), "mutation {mutation}");
    }
}
