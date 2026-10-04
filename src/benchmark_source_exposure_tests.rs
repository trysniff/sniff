use super::super::{HistoricalV3PriorArtifactBinding, prepare_historical_v3_prior_identity_seal};
use super::*;

fn fixture() -> SourceExposureLedger {
    let seal = prepare_historical_v3_prior_identity_seal(
        [
            ("historical-v1", vec!["old/failed-clone", "old/received"]),
            ("intentional-boundary-v1", vec!["old/failed-clone"]),
        ]
        .into_iter()
        .map(|(id, names)| HistoricalV3PriorArtifactBinding {
            artifact_id: id.to_string(),
            artifact_sha256: "a".repeat(64),
            repositories: names.into_iter().map(str::to_string).collect(),
        })
        .collect(),
    )
    .unwrap();
    assemble_ledger(&seal, &["b".repeat(64)]).unwrap()
}

fn rehash(ledger: &mut SourceExposureLedger) {
    ledger.ledger_sha256.clear();
    ledger.ledger_sha256 = sha256(&serde_json::to_vec(ledger).unwrap());
}

#[test]
fn retains_overlapping_declarations_without_asserting_received_content_or_identity() {
    let ledger = fixture();
    assert_eq!(ledger.prior_memberships.len(), 3);
    assert_eq!(
        ledger.excluded_repositories,
        ["old/failed-clone", "old/received"]
    );
    assert_eq!(
        ledger
            .prior_memberships
            .iter()
            .filter(|row| row.prior_name == "old/failed-clone")
            .count(),
        2
    );
    assert!(ledger.prior_memberships.iter().all(|row| {
        row.content_knowledge == SourceExposureContentKnowledge::NotAssessedByThisLedger
    }));
    assert_eq!(
        ledger.historical_identity_proof,
        SourceExposureHistoricalProof::NotIssued
    );
    assert!(!ledger.publication_qualified);
    assert_eq!(ledger.cutoff_utc, "2026-08-07T20:46:11Z");
}

#[test]
fn original_membership_coordinates_and_commitment_are_stable() {
    let mut ledger = fixture();
    assert_eq!(ledger, fixture());
    assert_eq!(ledger.prior_memberships[0].seal_entry_index, 0);
    assert_eq!(ledger.prior_memberships[1].seal_entry_index, 1);
    assert_eq!(ledger.prior_memberships[2].seal_entry_index, 0);
    assert!(
        ledger
            .prior_memberships
            .iter()
            .all(|row| row.source_artifact_sha256 == "a".repeat(64))
    );
    let hash = std::mem::take(&mut ledger.ledger_sha256);
    assert_eq!(hash, sha256(&serde_json::to_vec(&ledger).unwrap()));
}

#[test]
fn rehashed_omissions_substitutions_and_coordinate_changes_are_not_replay() {
    let expected = fixture();
    for mutation in 0..6 {
        let mut ledger = expected.clone();
        match mutation {
            0 => {
                ledger.prior_memberships.remove(0);
            }
            1 => {
                ledger.excluded_repositories.remove(0);
            }
            2 => ledger.prior_memberships[0].prior_name = "current/reused-name".to_string(),
            3 => ledger.prior_memberships[0].partition = "historical-v2".to_string(),
            4 => ledger.prior_memberships[0].seal_entry_index = 42,
            _ => ledger.prior_memberships[0].source_artifact_sha256 = "c".repeat(64),
        }
        rehash(&mut ledger);
        assert!(require_ledger_match(&ledger, &expected).is_err());
    }
}

#[test]
fn rehashed_policy_pilot_and_publication_changes_are_not_replay() {
    let expected = fixture();
    for mutation in 0..7 {
        let mut ledger = expected.clone();
        match mutation {
            0 => ledger.cutoff_utc = "2026-08-08T00:00:00Z".to_string(),
            1 => ledger.publication_qualified = true,
            2 => ledger.excluded_pilot_method_ids.clear(),
            3 => ledger.pilot_assignments_sha256 = "c".repeat(64),
            4 => ledger.prior_seal_sha256 = "c".repeat(64),
            5 => ledger.contract = "historical-v9".to_string(),
            _ => ledger.schema_version = 10,
        }
        rehash(&mut ledger);
        assert!(require_ledger_match(&ledger, &expected).is_err());
    }
}

#[test]
fn cannot_deserialize_historical_proof_or_non_exposure_claims() {
    assert!(
        serde_json::from_value::<super::super::HistoricalV3SourceBindingAudit>(
            serde_json::to_value(fixture()).unwrap()
        )
        .is_err()
    );
    for (field, value) in [
        ("claim_kind", "historical_identity_disjointness"),
        ("scope", "complete_v10_admission"),
        ("historical_identity_proof", "proved"),
    ] {
        let mut json = serde_json::to_value(fixture()).unwrap();
        json[field] = serde_json::Value::String(value.to_string());
        assert!(serde_json::from_value::<SourceExposureLedger>(json).is_err());
    }
    let mut json = serde_json::to_value(fixture()).unwrap();
    json["prior_memberships"][0]["content_knowledge"] = "no_source_received".into();
    assert!(serde_json::from_value::<SourceExposureLedger>(json).is_err());
}

#[test]
fn rejects_inconsistent_original_seal_even_with_saved_names() {
    let mut seal =
        prepare_historical_v3_prior_identity_seal(vec![HistoricalV3PriorArtifactBinding {
            artifact_id: "historical-v1".to_string(),
            artifact_sha256: "a".repeat(64),
            repositories: vec!["old/failed-clone".to_string()],
        }])
        .unwrap();
    seal.repositories.clear();
    assert!(assemble_ledger(&seal, &[]).is_err());
    assert!(require_frozen_shape(&seal).is_err());
}

#[test]
fn wrong_or_reformatted_assignment_bytes_cannot_issue_pilot_exclusions() {
    for bytes in [b"{}".as_slice(), b"{\"excluded_method_ids\":[]}", b"null"] {
        assert!(
            read_pilot_exclusions(bytes)
                .unwrap_err()
                .contains("pinned artifact")
        );
    }
}

#[test]
fn output_is_create_new_and_not_a_publication_credential() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("ledger.json");
    let ledger = fixture();
    write_source_exposure_ledger_new(&path, &ledger).unwrap();
    assert_eq!(read_source_exposure_ledger(&path).unwrap(), ledger);
    let bytes = std::fs::read(&path).unwrap();
    assert!(write_source_exposure_ledger_new(&path, &ledger).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert!(write_source_exposure_ledger_new(Path::new("ledger.json"), &ledger).is_err());
}

#[test]
fn rejects_malformed_duplicate_unknown_or_oversized_stored_json() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("ledger.json");
    let ledger = fixture();
    let valid = serde_json::to_string(&ledger).unwrap();
    for bytes in [
        "{}".to_string(),
        format!("{{\"schema_version\":99,{}", &valid[1..]),
        format!("{{\"unknown\":true,{}", &valid[1..]),
        format!("{valid} {valid}"),
    ] {
        std::fs::write(&path, bytes).unwrap();
        assert!(read_source_exposure_ledger(&path).is_err());
    }
    std::fs::File::create(&path)
        .unwrap()
        .set_len(MAX_LEDGER_BYTES + 1)
        .unwrap();
    assert!(read_source_exposure_ledger(&path).is_err());
    assert!(read_source_exposure_ledger(root.path()).is_err());
}

#[test]
fn unavailable_input_is_an_error_not_an_empty_success() {
    let root = tempfile::tempdir().unwrap();
    let missing = root.path().join("missing");
    let inputs = FrozenSourceExposureInputs {
        artifact_root: root.path(),
        frame: &missing,
        exclusions: &missing,
        selection: &missing,
        pilot_assignments: &missing,
    };
    assert!(derive_frozen_source_exposure_ledger(&inputs).is_err());
    assert!(validate_frozen_source_exposure_ledger(&inputs, &fixture()).is_err());
}

#[test]
#[ignore = "requires the exact frozen prior frame and source artifacts"]
fn verifies_real_frozen_source_exposure_ledger() {
    let frame = std::env::var_os("SNIFF_HISTORICAL_V2_FRAME_DIR").expect("set frame directory");
    let source = std::env::var_os("SNIFF_HISTORICAL_V2_SOURCE_ROOT").expect("set source root");
    let pilots = std::env::var_os("SNIFF_PILOT_ASSIGNMENTS_PATH").expect("set pinned assignments");
    let inputs = FrozenSourceExposureInputs {
        artifact_root: Path::new(&source),
        frame: &Path::new(&frame).join("frame.json"),
        exclusions: &Path::new(&frame).join("exclusions.json"),
        selection: &Path::new(&frame).join("selection.json"),
        pilot_assignments: Path::new(&pilots),
    };
    let ledger = derive_frozen_source_exposure_ledger(&inputs).unwrap();
    assert_eq!(ledger.prior_memberships.len(), 1879);
    assert_eq!(ledger.excluded_repositories.len(), 1279);
    assert_eq!(ledger.excluded_pilot_method_ids.len(), 6);
    let historical = ledger
        .prior_memberships
        .iter()
        .filter(|row| row.partition == "historical-v1")
        .collect::<Vec<_>>();
    let boundary = ledger
        .prior_memberships
        .iter()
        .filter(|row| row.partition == "intentional-boundary-v1")
        .collect::<Vec<_>>();
    assert_eq!(historical.len(), 600);
    assert_eq!(boundary.len(), 600);
    assert_eq!(
        historical
            .iter()
            .map(|row| &row.prior_name)
            .collect::<Vec<_>>(),
        boundary
            .iter()
            .map(|row| &row.prior_name)
            .collect::<Vec<_>>()
    );
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("ledger.json");
    write_source_exposure_ledger_new(&path, &ledger).unwrap();
    let saved = read_source_exposure_ledger(&path).unwrap();
    let verified = verify_frozen_source_exposure_ledger(&inputs, &saved).unwrap();
    assert_eq!(verified.ledger(), &saved);
    assert_eq!(verified.prior_seal().seal_sha256, saved.prior_seal_sha256);
    super::super::source_exposure_retained_sources::tests::exercise_verified_base(&verified);
    assert_eq!(
        saved.ledger_sha256,
        "4c4074893e06756917df011108ed57823214d1b0c84d400d1faea91c94105d03"
    );
    // Real frozen prior replay, synthetic census/recipe and supplemental hash.
    // This exercises the binder without asserting complete v10 admission.
    let (census_root, manifest, _fixture_prior, mut inherited) =
        super::super::history_v3_census_v2_binding::tests::fixture();
    inherited.prior_benchmark_identity_seal_sha256 = saved.prior_seal_sha256.clone();
    let inherited = super::super::seal_historical_v3_protocol(inherited).unwrap();
    super::super::source_exposure_observations::tests::exercise_verified_base(
        &verified, &inherited,
    );
    let protocol = super::super::prepare_source_exposure_protocol(
        &inherited,
        &verified,
        &"d".repeat(64),
        "offline-real-base-synthetic-census-v10",
    )
    .unwrap();
    let artifact = super::super::HistoricalV3PublicIdCensusV2Artifact {
        manifest: &manifest,
        artifact_root: census_root.path(),
    };
    super::super::source_exposure_candidate_frames::tests::exercise_verified_base(
        &verified, &inherited, &artifact,
    );
    let audit =
        super::super::bind_source_exposure_base_frames(&protocol, &verified, &artifact).unwrap();
    super::super::validate_source_exposure_base_binding_audit(
        &protocol, &verified, &artifact, &audit,
    )
    .unwrap();
    assert!(!audit.publication_qualified);
    assert_eq!(
        audit.historical_identity_proof,
        SourceExposureHistoricalProof::NotIssued
    );
    assert!(!saved.publication_qualified);
    assert_eq!(
        saved.historical_identity_proof,
        SourceExposureHistoricalProof::NotIssued
    );
    let mut changed = saved.clone();
    changed.excluded_repositories.remove(0);
    rehash(&mut changed);
    validate_frozen_source_exposure_ledger(&inputs, &changed).unwrap_err();
}
