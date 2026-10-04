use super::*;
use crate::benchmark::release::history_v3_temporal_coverage::synthetic_verified_coverage;
use crate::benchmark::release::{
    HistoricalV3Protocol, SourceExposureKnownIdCandidateAudit,
    read_source_exposure_known_id_candidates, write_source_exposure_known_id_candidates_new,
};
use std::fs;

#[path = "benchmark_source_exposure_known_ids_fixtures.rs"]
mod fixtures;
pub(crate) use fixtures::exercise_real_coverage;
use fixtures::{bind, fixture, pipeline, verify};
pub(crate) use fixtures::{fixture as coverage_fixture, pipeline_with_recorded};

pub(crate) fn synthetic_verified_candidate_pipeline() -> (
    HistoricalV3Protocol,
    crate::benchmark::release::VerifiedSourceExposureCandidateFrames,
    crate::benchmark::release::VerifiedSourceExposureKnownIdCandidates,
) {
    let (base, coverage) = fixture();
    let ledger = derive_source_exposure_known_ids(&base, &coverage).unwrap();
    let known = verify_source_exposure_known_ids(&base, &coverage, &ledger).unwrap();
    let pipeline = pipeline(&base);
    let saved = bind(&base, &coverage, &known, &pipeline).unwrap();
    let verified = verify(&base, &coverage, &known, &pipeline, &saved).unwrap();
    (pipeline.protocol, pipeline.frames, verified)
}

#[test]
fn known_ids_preserve_all_obligations_and_no_id_unknowns_without_historical_claims() {
    let (base, coverage) = fixture();
    let ledger = derive_source_exposure_known_ids(&base, &coverage).unwrap();
    assert_eq!(ledger.obligations, coverage.coverage().obligations);
    assert_eq!(ledger.known_repository_ids.len(), 2);
    assert_eq!(ledger.known_repository_ids[0].repository_id, 123);
    assert_eq!(ledger.known_repository_ids[1].repository_id, 456);
    assert_eq!(
        ledger.known_repository_ids[1]
            .coverage_obligation_indices
            .len(),
        3
    );
    assert_eq!(ledger.replayed_without_repository_id_indices.len(), 1);
    assert_eq!(ledger.unresolved_original_entity_indices.len(), 2);
    assert_eq!(
        ledger.excluded_repositories,
        base.ledger().excluded_repositories
    );
    assert_eq!(
        ledger.excluded_pilot_method_ids,
        base.ledger().excluded_pilot_method_ids
    );
    assert_eq!(
        ledger.historical_identity_proof,
        SourceExposureHistoricalProof::NotIssued
    );
    assert!(!ledger.publication_qualified);
    assert_eq!(
        verify_source_exposure_known_ids(&base, &coverage, &ledger)
            .unwrap()
            .ledger(),
        &ledger
    );
}

#[test]
fn known_ids_reject_mismatched_base_and_original_membership_coordinates() {
    let (base, coverage) = fixture();
    let mut variants = Vec::new();
    let mut row = coverage.coverage().clone();
    row.prior_seal_sha256 = "f".repeat(64);
    variants.push(row);
    let mut row = coverage.coverage().clone();
    row.cutoff_utc = "2026-08-08T00:00:00Z".into();
    variants.push(row);
    let mut row = coverage.coverage().clone();
    row.publication_qualified = true;
    variants.push(row);
    let mut row = coverage.coverage().clone();
    row.obligations.remove(0);
    variants.push(row);
    let mut row = coverage.coverage().clone();
    row.obligations[0].seal_entry_index += 1;
    variants.push(row);
    let mut row = coverage.coverage().clone();
    row.obligations[0].source_artifact_sha256 = "f".repeat(64);
    variants.push(row);
    let mut row = coverage.coverage().clone();
    row.obligations[0].prior_name = "other/name".into();
    variants.push(row);
    let mut row = coverage.coverage().clone();
    row.obligations.swap(0, 1);
    variants.push(row);
    let mut row = coverage.coverage().clone();
    row.unresolved_obligation_count += 1;
    variants.push(row);
    for changed in variants {
        assert!(
            derive_source_exposure_known_ids(&base, &synthetic_verified_coverage(changed)).is_err()
        );
    }
}

fn change_id_witness(
    coverage: &mut super::super::HistoricalV3PriorTemporalCoverage,
    id: u64,
    node: &str,
    date: &str,
) {
    for row in &mut coverage.obligations {
        if let Status::SourceReplayed {
            witness: Witness::ResearchOrSyntheticRepository(witness),
            ..
        } = &mut row.evidence
        {
            witness.github_repository_id = id;
            witness.github_node_id = node.into();
            witness.created_at_utc = date.into();
            break;
        }
    }
}

#[test]
fn known_ids_reject_zero_future_or_conflicting_numeric_node_and_creation_witnesses() {
    let (base, coverage) = fixture();
    for (id, node, date) in [
        (0, "original-small-node", "2026-01-01T00:00:00Z"),
        (456, "", "2026-01-01T00:00:00Z"),
        (456, "original-small-node", "2026-08-08T00:00:00Z"),
        (456, "different-node", "2026-01-01T00:00:00Z"),
        (456, "original-small-node", "2026-01-02T00:00:00Z"),
        (999, "original-node", "2026-01-01T00:00:00Z"),
        (456, "original-small-node", "unknown"),
    ] {
        let mut changed = coverage.coverage().clone();
        change_id_witness(&mut changed, id, node, date);
        assert!(
            derive_source_exposure_known_ids(&base, &synthetic_verified_coverage(changed)).is_err()
        );
    }
}

#[test]
fn rehashed_known_id_ledger_omissions_substitutions_and_flags_never_issue_trust() {
    let (base, coverage) = fixture();
    let ledger = derive_source_exposure_known_ids(&base, &coverage).unwrap();
    let value = serde_json::to_value(&ledger).unwrap();
    for (key, changed) in [
        ("schema_version", serde_json::json!(2)),
        ("contract", serde_json::json!("historical-proof")),
        ("base_ledger_sha256", serde_json::json!("f".repeat(64))),
        ("coverage_sha256", serde_json::json!("f".repeat(64))),
        ("prior_seal_sha256", serde_json::json!("f".repeat(64))),
        ("cutoff_utc", serde_json::json!("2026-08-08T00:00:00Z")),
        ("obligations", serde_json::json!([])),
        ("known_repository_ids", serde_json::json!([])),
        (
            "replayed_without_repository_id_indices",
            serde_json::json!([]),
        ),
        ("unresolved_original_entity_indices", serde_json::json!([])),
        ("excluded_repositories", serde_json::json!([])),
        ("excluded_pilot_method_ids", serde_json::json!([])),
        ("publication_qualified", serde_json::json!(true)),
    ] {
        let mut changed_value = value.clone();
        changed_value[key] = changed;
        let mut changed: SourceExposureKnownIdLedger =
            serde_json::from_value(changed_value).unwrap();
        changed.ledger_sha256.clear();
        changed.ledger_sha256 = bounded_commit(&changed, MAX_LEDGER_BYTES).unwrap();
        assert!(
            verify_source_exposure_known_ids(&base, &coverage, &changed).is_err(),
            "{key}"
        );
    }
}

#[test]
fn six_language_id_binding_preserves_frames_methods_unknowns_and_nonadmission() {
    let (base, coverage) = fixture();
    let ledger = derive_source_exposure_known_ids(&base, &coverage).unwrap();
    let known = verify_source_exposure_known_ids(&base, &coverage, &ledger).unwrap();
    let pipeline = pipeline(&base);
    let audit = bind(&base, &coverage, &known, &pipeline).unwrap();
    assert_eq!(audit.frames, pipeline.frames.audit().frames);
    assert_eq!(audit.frames.len(), 6);
    assert_eq!(
        audit.excluded_method_ids,
        pipeline.frames.audit().excluded_method_ids
    );
    assert_eq!(audit.coverage_sha256, coverage.coverage().coverage_sha256);
    assert_eq!(
        audit.historical_identity_proof,
        SourceExposureHistoricalProof::NotIssued
    );
    assert!(!audit.candidate_admission_issued);
    assert!(!audit.publication_qualified);
    assert_eq!(
        verify(&base, &coverage, &known, &pipeline, &audit)
            .unwrap()
            .audit(),
        &audit
    );
}

#[test]
fn different_current_name_cannot_hide_a_known_id_creation_contradiction() {
    let (base, coverage) = fixture();
    let pipeline = pipeline(&base);
    let candidate = &pipeline.frames.audit().frames[0].candidates[0];
    let mut original = coverage.coverage().clone();
    for row in &mut original.obligations {
        if let Status::SourceReplayed {
            witness: Witness::BlindRepository(witness),
            ..
        } = &mut row.evidence
        {
            assert_ne!(witness.canonical_repository, candidate.name_with_owner);
            witness.github_repository_id = candidate.repository_id;
        }
    }
    let coverage = synthetic_verified_coverage(original);
    let ledger = derive_source_exposure_known_ids(&base, &coverage).unwrap();
    let known = verify_source_exposure_known_ids(&base, &coverage, &ledger).unwrap();
    let error = bind(&base, &coverage, &known, &pipeline).unwrap_err();
    assert!(error.contains("known prior repository ID"));
    assert!(error.contains("contradicts post-cutoff"));
    assert!(error.contains(&format!("row {}", candidate.source_row_index)));
}

#[test]
fn candidate_binding_rejects_mismatched_capabilities_and_legacy_protocol() {
    let (base, coverage) = fixture();
    let ledger = derive_source_exposure_known_ids(&base, &coverage).unwrap();
    let known = verify_source_exposure_known_ids(&base, &coverage, &ledger).unwrap();
    let mut pipeline = pipeline(&base);
    let mut other = coverage.coverage().clone();
    other.coverage_sha256 = "f".repeat(64);
    assert!(
        bind(
            &base,
            &synthetic_verified_coverage(other),
            &known,
            &pipeline
        )
        .is_err()
    );
    pipeline.protocol.schema_version = 9;
    assert!(bind(&base, &coverage, &known, &pipeline).is_err());
}

#[test]
fn rehashed_candidate_audit_fields_cannot_issue_admission_or_publication() {
    let (base, coverage) = fixture();
    let ledger = derive_source_exposure_known_ids(&base, &coverage).unwrap();
    let known = verify_source_exposure_known_ids(&base, &coverage, &ledger).unwrap();
    let pipeline = pipeline(&base);
    let audit = bind(&base, &coverage, &known, &pipeline).unwrap();
    let value = serde_json::to_value(&audit).unwrap();
    for (key, changed) in [
        ("schema_version", serde_json::json!(2)),
        ("protocol_sha256", serde_json::json!("f".repeat(64))),
        ("base_ledger_sha256", serde_json::json!("f".repeat(64))),
        (
            "observation_ledger_sha256",
            serde_json::json!("f".repeat(64)),
        ),
        ("coverage_sha256", serde_json::json!("f".repeat(64))),
        ("known_id_ledger_sha256", serde_json::json!("f".repeat(64))),
        (
            "candidate_frame_audit_sha256",
            serde_json::json!("f".repeat(64)),
        ),
        ("frames", serde_json::json!([])),
        ("excluded_method_ids", serde_json::json!([])),
        ("candidate_admission_issued", serde_json::json!(true)),
        ("publication_qualified", serde_json::json!(true)),
    ] {
        let mut changed_value = value.clone();
        changed_value[key] = changed;
        let mut changed: SourceExposureKnownIdCandidateAudit =
            serde_json::from_value(changed_value).unwrap();
        changed.audit_sha256.clear();
        changed.audit_sha256 = bounded_commit(&changed, 256 * 1024 * 1024).unwrap();
        assert!(
            verify(&base, &coverage, &known, &pipeline, &changed).is_err(),
            "{key}"
        );
    }
}

#[test]
fn strict_structural_storage_is_create_new_and_never_a_credential() {
    let (base, coverage) = fixture();
    let ledger = derive_source_exposure_known_ids(&base, &coverage).unwrap();
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("ledger.json");
    write_source_exposure_known_ids_new(&path, &ledger).unwrap();
    assert_eq!(read_source_exposure_known_ids(&path).unwrap(), ledger);
    assert!(write_source_exposure_known_ids_new(&path, &ledger).is_err());
    assert!(read_source_exposure_known_ids(Path::new("relative.json")).is_err());
    assert!(write_source_exposure_known_ids_new(Path::new("relative.json"), &ledger).is_err());
    let known = verify_source_exposure_known_ids(&base, &coverage, &ledger).unwrap();
    let pipeline = pipeline(&base);
    let audit = bind(&base, &coverage, &known, &pipeline).unwrap();
    let audit_path = root.path().join("audit.json");
    write_source_exposure_known_id_candidates_new(&audit_path, &audit).unwrap();
    assert_eq!(
        read_source_exposure_known_id_candidates(&audit_path).unwrap(),
        audit
    );
    assert!(write_source_exposure_known_id_candidates_new(&audit_path, &audit).is_err());
    let json = serde_json::to_string(&ledger).unwrap();
    for invalid in [
        json.replacen('{', "{\"schema_version\":1,", 1),
        json.replacen('{', "{\"unknown\":1,", 1),
        json.replace("source_exposure", "historical_identity"),
    ] {
        fs::write(&path, invalid).unwrap();
        assert!(read_source_exposure_known_ids(&path).is_err());
    }
    let mut changed = ledger.clone();
    changed.publication_qualified = true;
    fs::write(&path, serde_json::to_vec(&changed).unwrap()).unwrap();
    let structural = read_source_exposure_known_ids(&path).unwrap();
    assert!(verify_source_exposure_known_ids(&base, &coverage, &structural).is_err());
}

#[test]
fn known_id_commit_bound_reserves_hash_and_final_newline() {
    let (base, coverage) = fixture();
    let mut ledger = derive_source_exposure_known_ids(&base, &coverage).unwrap();
    let size = serde_json::to_vec(&ledger).unwrap().len() as u64 + 1;
    ledger.ledger_sha256.clear();
    let digest = bounded_commit(&ledger, size).unwrap();
    assert!(bounded_commit(&ledger, size - 1).is_err());
    ledger.ledger_sha256 = digest;
    assert_eq!(encode_bounded(&ledger, size).unwrap().len() as u64, size);
}
