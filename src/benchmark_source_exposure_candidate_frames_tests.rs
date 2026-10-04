use super::*;
use crate::benchmark::release::{
    HistoricalV3Language, SourceExposureObservationKind, SourceExposureRetainedSourceState,
    prepare_source_exposure_protocol,
};
use std::fs;

#[path = "benchmark_source_exposure_candidate_frames_fixtures.rs"]
mod fixtures;
pub(crate) use fixtures::exercise_verified_base;
use fixtures::fixture;

#[path = "benchmark_source_exposure_candidate_frames_storage_tests.rs"]
mod storage;

#[test]
fn six_language_replay_retains_identity_coordinates_and_nonclaims() {
    let fixture = fixture(&[], &[], false);
    let audit = fixture.bind();
    assert_eq!(audit.frames.len(), 6);
    assert_eq!(audit.resolvable_population.resolved_in_window_count, 6);
    assert_eq!(audit.resolvable_population.crawled_null_count, 1);
    for (frame, language) in audit.frames.iter().zip(&fixture.protocol.languages) {
        assert_eq!(&frame.language, language);
        assert_eq!(frame.repository_count, 1);
        assert_eq!(frame.candidates.len(), 1);
        assert_eq!(frame.candidates[0].source_row_index, 0);
        assert!(frame.candidates[0].repository_id > 0);
        assert_eq!(frame.candidates[0].created_at_utc, "2026-08-08T00:00:00Z");
        assert!(!frame.source_frame_artifact_sha256.is_empty());
    }
    assert_eq!(audit.cutoff_utc, "2026-08-07T20:46:11Z");
    assert_eq!(
        audit.historical_identity_proof,
        SourceExposureHistoricalProof::NotIssued
    );
    assert!(!audit.candidate_admission_issued);
    assert!(!audit.publication_qualified);
    assert_eq!(fixture.verify(&audit).unwrap().audit(), &audit);
}

#[test]
fn frozen_and_recorded_exclusions_are_additive_without_double_counting() {
    let fixture = fixture(&["go/repo"], &["go/repo", "rust/repo"], false);
    let audit = fixture.bind();
    let go = audit
        .frames
        .iter()
        .find(|frame| frame.language == HistoricalV3Language::Go)
        .unwrap();
    assert_eq!(go.excluded_frozen_name_count, 1);
    assert_eq!(go.excluded_recorded_name_count, 0);
    assert!(go.candidates.is_empty());
    let rust = audit
        .frames
        .iter()
        .find(|frame| frame.language == HistoricalV3Language::Rust)
        .unwrap();
    assert_eq!(rust.excluded_frozen_name_count, 0);
    assert_eq!(rust.excluded_recorded_name_count, 1);
    assert!(rust.candidates.is_empty());
    for frame in &audit.frames {
        assert_eq!(
            frame.repository_count,
            frame.excluded_frozen_name_count
                + frame.excluded_recorded_name_count
                + frame.candidates.len()
        );
    }
    assert_eq!(
        audit.excluded_method_ids,
        vec!["b".repeat(64), "c".repeat(64), "d".repeat(64)]
    );
    fixture.verify(&audit).unwrap();
}

#[test]
fn unknown_partial_transfer_stays_excluded_with_all_method_exclusions() {
    let fixture = fixture(&[], &["go/repo"], false);
    let record = &fixture.observed_inputs.records[0];
    assert_eq!(
        record.kind,
        SourceExposureObservationKind::PartialOrUnknownTransfer
    );
    assert!(record.observed_at_utc.is_none());
    assert_eq!(
        record.retained_source_state,
        SourceExposureRetainedSourceState::Unavailable
    );
    let audit = fixture.bind();
    let go = audit
        .frames
        .iter()
        .find(|frame| frame.language == HistoricalV3Language::Go)
        .unwrap();
    assert!(go.candidates.is_empty());
    assert_eq!(go.excluded_recorded_name_count, 1);
    assert_eq!(
        audit.excluded_method_ids,
        fixture.observations.ledger().excluded_method_ids
    );
}

#[test]
fn raw_suffix_names_are_not_bare_name_exclusion_aliases() {
    let bare = fixture(&["go/repo"], &["go/repo"], true);
    let audit = bare.bind();
    let go = audit
        .frames
        .iter()
        .find(|frame| frame.language == HistoricalV3Language::Go)
        .unwrap();
    assert_eq!(go.candidates[0].name_with_owner, "go/repo.git");
    assert_eq!(go.candidates[0].repository_id, 3);
    assert_eq!(
        go.excluded_frozen_name_count + go.excluded_recorded_name_count,
        0
    );
    assert_eq!(audit.resolvable_population.name_disagreement_count, 1);
    bare.verify(&audit).unwrap();
    let suffix = fixture(&[], &["go/repo.git"], true);
    let audit = suffix.bind();
    let go = audit
        .frames
        .iter()
        .find(|frame| frame.language == HistoricalV3Language::Go)
        .unwrap();
    assert!(go.candidates.is_empty());
    assert_eq!(go.excluded_recorded_name_count, 1);
}

#[test]
fn mismatched_verified_ledgers_and_legacy_recipes_cannot_bind() {
    let fixture = fixture(&[], &[], false);
    let other = fixtures::fixture(&["go/repo"], &["go/repo"], false);
    assert!(
        bind_source_exposure_candidate_frames(
            &fixture.protocol,
            &other.base,
            &fixture.observations,
            &fixture.artifact(),
        )
        .is_err()
    );
    assert!(
        bind_source_exposure_candidate_frames(
            &fixture.protocol,
            &fixture.base,
            &other.observations,
            &fixture.artifact(),
        )
        .is_err()
    );
    assert!(
        bind_source_exposure_candidate_frames(
            &fixture.inherited,
            &fixture.base,
            &fixture.observations,
            &fixture.artifact(),
        )
        .is_err()
    );
    let wrong = prepare_source_exposure_protocol(
        &fixture.inherited,
        &fixture.base,
        &"f".repeat(64),
        "synthetic-wrong-observations",
    )
    .unwrap();
    assert!(
        bind_source_exposure_candidate_frames(
            &wrong,
            &fixture.base,
            &fixture.observations,
            &fixture.artifact(),
        )
        .is_err()
    );
}

#[test]
fn rehashed_audit_field_mutations_are_not_original_replay() {
    let fixture = fixture(&[], &[], false);
    let audit = fixture.bind();
    let mutations: &[fn(&mut SourceExposureCandidateFrameAudit)] = &[
        |a| a.schema_version += 1,
        |a| a.contract.push_str("-changed"),
        |a| a.protocol_sha256 = "f".repeat(64),
        |a| a.base_ledger_sha256 = "f".repeat(64),
        |a| a.observation_ledger_sha256 = "f".repeat(64),
        |a| a.cutoff_utc = "2026-08-08T00:00:00Z".to_string(),
        |a| a.source_manifest_sha256 = "f".repeat(64),
        |a| a.resolvable_population.null_ledger_artifact_sha256 = "f".repeat(64),
        |a| a.resolvable_population.crawled_null_count = 0,
        |a| a.frames[0].candidates[0].repository_id += 1,
        |a| a.frames[0].candidates[0].name_with_owner = "other/name".to_string(),
        |a| a.frames[0].candidates[0].created_at_utc = "2026-08-14T00:00:00Z".to_string(),
        |a| a.frames[0].candidates[0].source_row_index = 1,
        |a| a.frames[0].source_frame_artifact_path = "other.csv".to_string(),
        |a| a.frames[0].source_frame_artifact_sha256 = "f".repeat(64),
        |a| a.frames[0].repository_count += 1,
        |a| a.frames[0].excluded_frozen_name_count += 1,
        |a| a.frames[0].excluded_recorded_name_count += 1,
        |a| a.frames.reverse(),
        |a| a.excluded_method_ids.clear(),
        |a| a.candidate_admission_issued = true,
        |a| a.publication_qualified = true,
    ];
    for mutation in mutations {
        let mut changed = audit.clone();
        mutation(&mut changed);
        commit_audit(&mut changed, MAX_AUDIT_BYTES).unwrap();
        assert!(fixture.verify(&changed).is_err());
    }
}

#[test]
fn missing_changed_original_census_evidence_has_no_fallback() {
    let fixture = fixture(&[], &[], false);
    for relative in [
        &fixture.manifest.exchanges[0].artifact_path,
        &fixture.manifest.frames[0].artifact_path,
        &fixture.manifest.null_ledger_artifact_path,
        &fixture.manifest.contract_preflight_artifact_path,
    ] {
        let path = fixture.root.path().join(relative);
        let original = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        assert!(
            bind_source_exposure_candidate_frames(
                &fixture.protocol,
                &fixture.base,
                &fixture.observations,
                &fixture.artifact(),
            )
            .is_err()
        );
        fs::write(&path, b"{}").unwrap();
        assert!(
            bind_source_exposure_candidate_frames(
                &fixture.protocol,
                &fixture.base,
                &fixture.observations,
                &fixture.artifact(),
            )
            .is_err()
        );
        fs::write(path, original).unwrap();
    }
    fixture.bind();
}

#[test]
fn strict_creation_requires_the_unchanged_cutoff_and_window() {
    let fixture = fixture(&[], &[], false);
    for time in [
        "unknown",
        "",
        "2026-08-07T20:46:11Z",
        "2026-08-07T20:46:12Z",
        "2026-08-15T00:00:00Z",
        "2026-02-30T00:00:00Z",
        "2026-08-08T00:00:00+00:00",
    ] {
        assert!(require_creation(time, &fixture.protocol, &fixture.artifact()).is_err());
    }
    for time in ["2026-08-08T00:00:00Z", "2026-08-14T23:59:59Z"] {
        require_creation(time, &fixture.protocol, &fixture.artifact()).unwrap();
    }
    let relative = HistoricalV3PublicIdCensusV2Artifact {
        manifest: &fixture.manifest,
        artifact_root: Path::new("relative"),
    };
    assert!(
        bind_source_exposure_candidate_frames(
            &fixture.protocol,
            &fixture.base,
            &fixture.observations,
            &relative,
        )
        .is_err()
    );
}

#[test]
fn empty_candidate_sets_preserve_six_frames_exclusions_and_unknown_population() {
    let fixture = fixture(
        &[
            "go/repo",
            "javascript/repo",
            "kotlin/repo",
            "python/repo",
            "rust/repo",
            "typescript/repo",
        ],
        &[],
        false,
    );
    let audit = fixture.bind();
    assert_eq!(audit.frames.len(), 6);
    assert!(audit.frames.iter().all(|frame| frame.candidates.is_empty()
        && frame.excluded_frozen_name_count == 1
        && frame.repository_count == 1));
    assert_eq!(audit.resolvable_population.crawled_null_count, 1);
    assert_eq!(audit.excluded_method_ids.len(), 3);
    assert!(
        !fixture
            .verify(&audit)
            .unwrap()
            .audit()
            .candidate_admission_issued
    );
}

#[test]
fn excluding_earlier_rows_never_renumbers_surviving_source_coordinates() {
    let mut fixture = fixture(&["go/repo-00"], &["go/repo-01"], false);
    let (root, manifest) =
        crate::benchmark::release::public_id_census_v2::capacity_census_v2_fixture();
    fixture.root = root;
    fixture.manifest = manifest;
    for (binding, frame) in fixture
        .inherited
        .source_frames
        .iter_mut()
        .zip(&fixture.manifest.frames)
    {
        binding.frame_id = frame.frame_id.clone();
        binding.policy_sha256 = fixture.manifest.policy_sha256.clone();
        binding.manifest_sha256 = fixture.manifest.manifest_sha256.clone();
        binding.frame_sha256 = frame.artifact_sha256.clone();
        binding.repository_count = frame.repository_count;
    }
    fixture.inherited =
        crate::benchmark::release::seal_historical_v3_protocol(fixture.inherited).unwrap();
    fixture.protocol = prepare_source_exposure_protocol(
        &fixture.inherited,
        &fixture.base,
        &fixture.observations.ledger().ledger_sha256,
        "synthetic-capacity-candidate-coordinates-v10",
    )
    .unwrap();
    let audit = fixture.bind();
    assert_eq!(audit.resolvable_population.resolved_in_window_count, 120);
    let go = audit
        .frames
        .iter()
        .find(|frame| frame.language == HistoricalV3Language::Go)
        .unwrap();
    assert_eq!(go.repository_count, 20);
    assert_eq!(go.excluded_frozen_name_count, 1);
    assert_eq!(go.excluded_recorded_name_count, 1);
    assert_eq!(go.candidates.len(), 18);
    for (index, candidate) in go.candidates.iter().enumerate() {
        assert_eq!(candidate.source_row_index, index + 2);
        assert_eq!(candidate.repository_id, index as u64 + 5);
        assert_eq!(
            candidate.name_with_owner,
            format!("go/repo-{:02}", index + 2)
        );
    }
    fixture.verify(&audit).unwrap();
}
