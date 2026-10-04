use super::super::source_exposure::synthetic_verified_base;
use super::super::{
    HistoricalV3PriorArtifactBinding, HistoricalV3SourceBindingAudit, PublicIdCensusV2Manifest,
    bind_historical_v3_public_id_census_v2_frames, prepare_historical_v3_prior_identity_seal,
    prepare_historical_v3_stop_artifact, prepare_source_exposure_protocol,
    seal_historical_v3_protocol,
};
use super::*;

fn fixture() -> (
    tempfile::TempDir,
    PublicIdCensusV2Manifest,
    VerifiedSourceExposureBaseLedger,
    HistoricalV3Protocol,
    HistoricalV3Protocol,
) {
    let (root, manifest, prior, inherited) =
        super::super::history_v3_census_v2_binding::tests::fixture();
    let base = synthetic_verified_base(prior);
    let protocol = prepare_source_exposure_protocol(
        &inherited,
        &base,
        &"d".repeat(64),
        "synthetic-source-exposure-v10",
    )
    .unwrap();
    (root, manifest, base, inherited, protocol)
}

#[test]
fn explicit_v10_preserves_the_sealed_v9_recipe_and_distinct_claim() {
    let (_root, _manifest, base, inherited, protocol) = fixture();
    validate_historical_v3_protocol(&protocol).unwrap();
    assert_eq!(protocol.schema_version, 10);
    assert_eq!(
        protocol.repository_created_after_utc,
        "2026-08-07T20:46:11Z"
    );
    let policy = protocol.source_exposure_policy.as_ref().unwrap();
    assert_eq!(policy.claim_kind, SourceExposureClaimKind::SourceExposure);
    assert_eq!(policy.base_ledger_sha256, base.ledger().ledger_sha256);
    assert_eq!(
        policy.inherited_v9_protocol_sha256,
        inherited.protocol_sha256
    );
    let mut restored = protocol;
    restored.schema_version = 9;
    restored.protocol_contract = inherited.protocol_contract.clone();
    restored.protocol_id = inherited.protocol_id.clone();
    restored.protocol_sha256 = inherited.protocol_sha256.clone();
    restored.source_exposure_policy = None;
    assert_eq!(restored, inherited);
    let stored = serde_json::to_value(&inherited).unwrap();
    assert!(stored.get("source_exposure_policy").is_none());
    let roundtrip: HistoricalV3Protocol = serde_json::from_value(stored).unwrap();
    assert_eq!(roundtrip, inherited);
    validate_historical_v3_protocol(&roundtrip).unwrap();
}

#[test]
fn rehashing_v10_cannot_retune_its_inherited_recipe() {
    let (_root, _manifest, _base, _inherited, protocol) = fixture();
    for mutation in 0..14 {
        let mut changed = protocol.clone();
        match mutation {
            0 => changed.ranking_seed = "e".repeat(64),
            1 => changed.candidate_window.merged_before_utc = "2026-02-01T00:00:00Z".to_string(),
            2 => changed.mechanical_policy.production_method_maximum = 499,
            3 => changed.source_frames[0].repository_count += 1,
            4 => {
                changed
                    .model_review_policy
                    .as_mut()
                    .unwrap()
                    .approved_prompt_sha256 = "e".repeat(64)
            }
            5 => changed.prior_benchmark_identity_seal_sha256 = "e".repeat(64),
            6 => changed.repository_created_after_utc = "2026-08-08T00:00:00Z".to_string(),
            7 => changed.languages.reverse(),
            8 => changed.stop_rule.adjudication_cap_per_language += 1,
            9 => changed.test_recipe_policy.selectors.reverse(),
            10 => {
                changed.test_recipe_policy.environments[0].dependency_store_sha256 = "e".repeat(64)
            }
            11 => changed.identical_test_policy.retained_output_bytes += 1,
            12 => {
                changed
                    .identical_test_policy
                    .network_disabled_during_all_commands = false
            }
            _ => {
                changed.test_recipe_policy.environments[0].image_digest =
                    format!("sha256:{}", "e".repeat(64))
            }
        }
        assert!(
            seal_historical_v3_protocol(changed).is_err(),
            "mutation {mutation}"
        );
    }
}

#[test]
fn requires_explicit_policy_and_no_historical_or_unknown_clean_claims() {
    let (_root, _manifest, _base, inherited, protocol) = fixture();
    let mut missing = protocol.clone();
    missing.source_exposure_policy = None;
    assert!(seal_historical_v3_protocol(missing).is_err());
    for mutation in 0..7 {
        let mut changed = protocol.clone();
        let policy = changed.source_exposure_policy.as_mut().unwrap();
        match mutation {
            0 => policy.historical_identity_disjointness_claim_forbidden = false,
            1 => policy.unknown_exposure_is_not_clean = false,
            2 => policy.retained_source_reuse_check_required = false,
            3 => policy.prior_observation_disclosure_required = false,
            4 => policy.inherited_v9_protocol_sha256 = "e".repeat(64),
            5 => policy.supplemental_exposure_ledger_sha256.clear(),
            _ => policy.contract = "historical-proof".to_string(),
        }
        assert!(seal_historical_v3_protocol(changed).is_err());
    }
    let mut legacy = inherited;
    legacy.source_exposure_policy = protocol.source_exposure_policy;
    assert!(seal_historical_v3_protocol(legacy).is_err());
}

#[test]
fn source_exposure_policy_denies_mixed_claims_and_unknown_fields() {
    let (_root, _manifest, _base, _inherited, protocol) = fixture();
    for claim in ["historical_identity", "non_exposure", "clean"] {
        let mut value = serde_json::to_value(&protocol).unwrap();
        value["source_exposure_policy"]["claim_kind"] = claim.into();
        assert!(serde_json::from_value::<HistoricalV3Protocol>(value).is_err());
    }
    let mut value = serde_json::to_value(&protocol).unwrap();
    value["source_exposure_policy"]["historical_proof"] = true.into();
    assert!(serde_json::from_value::<HistoricalV3Protocol>(value).is_err());
}

#[test]
fn legacy_versions_roundtrip_without_exposure_fields_and_reject_exposure_authority() {
    let (_root, _manifest, _base, v9, v10) = fixture();
    let (_v8_root, _v8_manifest, _v8_prior, v8) =
        super::super::history_v3_census_binding::tests::fixture();
    let mut v7 = v9.clone();
    v7.schema_version = 7;
    v7.protocol_contract = "sniffbench-historical-v3-model-judged-protocol-v7".to_string();
    v7.source_kind = None;
    let v7 = seal_historical_v3_protocol(v7).unwrap();
    let mut v6 = v7.clone();
    v6.schema_version = 6;
    v6.protocol_contract = "sniffbench-historical-v3-protocol-v6".to_string();
    v6.model_review_policy = None;
    v6.model_access_forbidden = true;
    v6.human_review_policy =
        Some(super::super::historical_v3_source_fixture::human_review_policy());
    let v6 = seal_historical_v3_protocol(v6).unwrap();
    for protocol in [v6, v7, v8, v9] {
        let bytes = serde_json::to_vec(&protocol).unwrap();
        assert!(
            !std::str::from_utf8(&bytes)
                .unwrap()
                .contains("source_exposure_policy")
        );
        let stored: HistoricalV3Protocol = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(serde_json::to_vec(&stored).unwrap(), bytes);
        assert_eq!(
            seal_historical_v3_protocol(stored.clone()).unwrap(),
            protocol
        );
        validate_historical_v3_protocol(&stored).unwrap();
        let mut mixed = protocol;
        mixed.source_exposure_policy = v10.source_exposure_policy.clone();
        assert!(seal_historical_v3_protocol(mixed).is_err());
    }
}

#[test]
fn binds_census_and_null_ledger_without_issuing_admission_or_historical_proof() {
    let (root, manifest, base, inherited, protocol) = fixture();
    let artifact = HistoricalV3PublicIdCensusV2Artifact {
        manifest: &manifest,
        artifact_root: root.path(),
    };
    let audit = bind_source_exposure_base_frames(&protocol, &base, &artifact).unwrap();
    validate_source_exposure_base_binding_audit(&protocol, &base, &artifact, &audit).unwrap();
    assert_eq!(audit.frames.len(), 6);
    assert_eq!(audit.resolvable_population.crawled_null_count, 1);
    assert_eq!(audit.resolvable_population.resolved_in_window_count, 6);
    assert_eq!(
        audit.scope,
        SourceExposureBindingScope::BasePriorExclusionsOnly
    );
    assert_eq!(
        audit.historical_identity_proof,
        SourceExposureHistoricalProof::NotIssued
    );
    assert!(!audit.publication_qualified);
    let legacy =
        bind_historical_v3_public_id_census_v2_frames(&inherited, base.prior_seal(), &artifact)
            .unwrap();
    assert_eq!(legacy.frames, audit.frames);
    assert_eq!(
        legacy.resolvable_population.as_ref(),
        Some(&audit.resolvable_population)
    );
    assert!(
        bind_historical_v3_public_id_census_v2_frames(&protocol, base.prior_seal(), &artifact)
            .is_err()
    );
    assert!(bind_source_exposure_base_frames(&inherited, &base, &artifact).is_err());
    assert!(
        super::super::bind_historical_v3_source_frames(&protocol, base.prior_seal(), &[]).is_err()
    );
    assert!(
        super::super::validate_historical_v3_source_binding_audit(
            &protocol,
            base.prior_seal(),
            &[],
            &legacy
        )
        .is_err()
    );
    assert!(
        serde_json::from_value::<HistoricalV3SourceBindingAudit>(
            serde_json::to_value(&audit).unwrap()
        )
        .is_err()
    );
    assert!(
        serde_json::from_value::<SourceExposureBaseBindingAudit>(
            serde_json::to_value(&legacy).unwrap()
        )
        .is_err()
    );
}

#[test]
fn retains_overlapping_failed_clone_declarations_as_exclusions() {
    let (root, manifest, _base, mut inherited, _protocol) = fixture();
    let bytes = super::super::read_public_id_census_artifact(
        root.path(),
        &manifest.frames[0].artifact_path,
        1024 * 1024,
    )
    .unwrap();
    let name = super::super::parse_historical_v3_source_frame(&bytes).unwrap()[0]
        .name_with_owner
        .clone();
    let prior = prepare_historical_v3_prior_identity_seal(
        ["historical-v1", "intentional-boundary-v1"]
            .into_iter()
            .map(|partition| HistoricalV3PriorArtifactBinding {
                artifact_id: partition.to_string(),
                artifact_sha256: "a".repeat(64),
                repositories: vec![name.clone()],
            })
            .collect(),
    )
    .unwrap();
    inherited.prior_benchmark_identity_seal_sha256 = prior.seal_sha256.clone();
    let inherited = seal_historical_v3_protocol(inherited).unwrap();
    // Synthetic declaration has no received-content or successful-clone claim.
    let base = synthetic_verified_base(prior);
    let protocol = prepare_source_exposure_protocol(
        &inherited,
        &base,
        &"d".repeat(64),
        "synthetic-excluded-v10",
    )
    .unwrap();
    let audit = bind_source_exposure_base_frames(
        &protocol,
        &base,
        &HistoricalV3PublicIdCensusV2Artifact {
            manifest: &manifest,
            artifact_root: root.path(),
        },
    )
    .unwrap();
    assert_eq!(base.ledger().prior_memberships.len(), 2);
    assert_eq!(base.ledger().excluded_repositories, [name]);
    assert_eq!(audit.frames[0].excluded_prior_repository_count, 1);
    assert_eq!(audit.frames[0].eligible_repository_count, 0);
}

#[test]
fn rehashed_base_audit_mutations_are_not_replay() {
    let (root, manifest, base, _inherited, protocol) = fixture();
    let artifact = HistoricalV3PublicIdCensusV2Artifact {
        manifest: &manifest,
        artifact_root: root.path(),
    };
    let expected = bind_source_exposure_base_frames(&protocol, &base, &artifact).unwrap();
    for mutation in 0..10 {
        let mut audit = expected.clone();
        match mutation {
            0 => audit.publication_qualified = true,
            1 => audit.base_ledger_sha256 = "e".repeat(64),
            2 => audit.protocol_sha256 = "e".repeat(64),
            3 => audit.source_manifest_sha256 = "e".repeat(64),
            4 => audit.resolvable_population.crawled_null_count = 0,
            5 => audit.resolvable_population.null_ledger_artifact_sha256 = "e".repeat(64),
            6 => {
                audit.frames.remove(0);
            }
            7 => audit.frames[0].eligible_repository_count = 0,
            8 => audit.contract = "historical-source-proof".to_string(),
            _ => audit.schema_version = 9,
        }
        audit.audit_sha256 = audit_sha256(&audit).unwrap();
        assert!(
            validate_source_exposure_base_binding_audit(&protocol, &base, &artifact, &audit)
                .is_err()
        );
    }
}

#[test]
fn rejects_asserted_base_commitment_and_wrong_inherited_prior() {
    let (root, manifest, base, mut inherited, mut protocol) = fixture();
    protocol
        .source_exposure_policy
        .as_mut()
        .unwrap()
        .base_ledger_sha256 = "e".repeat(64);
    let protocol = seal_historical_v3_protocol(protocol).unwrap();
    assert!(
        bind_source_exposure_base_frames(
            &protocol,
            &base,
            &HistoricalV3PublicIdCensusV2Artifact {
                manifest: &manifest,
                artifact_root: root.path()
            }
        )
        .unwrap_err()
        .contains("verified base ledger")
    );
    inherited.prior_benchmark_identity_seal_sha256 = "e".repeat(64);
    let inherited = seal_historical_v3_protocol(inherited).unwrap();
    assert!(
        prepare_source_exposure_protocol(&inherited, &base, &"d".repeat(64), "wrong-prior-v10")
            .is_err()
    );
}

#[test]
fn rejects_missing_or_changed_census_evidence_without_a_fallback() {
    for mutation in 0..4 {
        let (root, mut manifest, base, _inherited, protocol) = fixture();
        let path = match mutation {
            0 => root.path().join(&manifest.null_ledger_artifact_path),
            1 => root.path().join(&manifest.frames[0].artifact_path),
            2 => root.path().join(&manifest.contract_preflight_artifact_path),
            _ => root.path().join(&manifest.null_ledger_artifact_path),
        };
        if mutation == 3 {
            std::fs::remove_file(&path).unwrap();
            manifest.crawled_null_count = 0;
        } else {
            std::fs::write(&path, b"{}").unwrap();
        }
        assert!(
            bind_source_exposure_base_frames(
                &protocol,
                &base,
                &HistoricalV3PublicIdCensusV2Artifact {
                    manifest: &manifest,
                    artifact_root: root.path()
                }
            )
            .is_err()
        );
    }
}

#[test]
fn v10_cannot_bypass_the_legacy_stop_publication_guard() {
    let (_root, _manifest, _base, _inherited, protocol) = fixture();
    let git = super::super::history_v3_semantic_census::tests::fixture();
    let collection = super::super::history_v3_semantic_census::tests::collection(&protocol, &git);
    let error = prepare_historical_v3_stop_artifact(
        &protocol,
        &collection,
        super::super::HistoricalV3Language::Rust,
        &[],
    )
    .unwrap_err();
    assert_eq!(
        error,
        "source-exposure v10 cannot publish a historical stop: separate complete exposure admission is required"
    );
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("asserted-stop.json");
    let asserted = super::super::HistoricalV3StopArtifact {
        schema_version: 2,
        contract: "sniffbench-historical-v3-model-ordered-stop-v2".to_string(),
        protocol_sha256: protocol.protocol_sha256.clone(),
        candidate_manifest_sha256: collection.manifest.manifest_sha256.clone(),
        stream_task_sha256: collection.manifest.stream_task.task_sha256.clone(),
        language: super::super::HistoricalV3Language::Rust,
        entries: Vec::new(),
        status: super::super::HistoricalV3OrderedStopStatus::FailedSourceExhausted {
            processed_ranks: 0,
            reviewed: 0,
            accepted: 0,
            distinct_accepted_repositories: 0,
        },
        stop_sha256: "e".repeat(64),
    };
    super::super::write_historical_v3_stop_artifact_new(&path, &asserted).unwrap();
    let error = super::super::verify_historical_v3_stop_artifact(
        &protocol,
        &collection,
        super::super::HistoricalV3Language::Rust,
        &[],
        &path,
    )
    .unwrap_err();
    assert!(error.contains("cannot publish a historical stop"));
}
