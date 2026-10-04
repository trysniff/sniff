use super::super::source_exposure::synthetic_verified_base;
use super::super::source_exposure_observation_records::RECORD_CONTRACT;
use super::super::{
    SourceExposureObservationKind as Kind, SourceExposureObservationReceipt,
    SourceExposureReceiptKind as Receipt, SourceExposureRetainedSourceState as State,
    prepare_source_exposure_protocol, seal_historical_v3_protocol,
};
use super::*;
use std::fs;

pub(crate) struct Fixture {
    pub(crate) root: tempfile::TempDir,
    pub(crate) catalog: SourceExposureObservationCatalog,
    pub(crate) hash: String,
    pub(crate) records: Vec<SourceExposureObservationRecord>,
}

impl Fixture {
    pub(crate) fn inputs(&self) -> SourceExposureObservationInputs<'_> {
        SourceExposureObservationInputs {
            artifact_root: self.root.path(),
            catalog_artifact_path: "catalog.json",
            catalog_sha256: &self.hash,
        }
    }

    pub(crate) fn rewrite(&mut self) {
        self.catalog.observations = self
            .records
            .iter()
            .enumerate()
            .map(|(index, record)| {
                write_bytes(
                    self.root.path(),
                    &format!("record-{index}.json"),
                    &serde_json::to_vec(record).unwrap(),
                )
            })
            .collect();
        self.hash = write_bytes(
            self.root.path(),
            "catalog.json",
            &serde_json::to_vec(&self.catalog).unwrap(),
        )
        .artifact_sha256;
    }
}

fn write_bytes(root: &Path, relative: &str, bytes: &[u8]) -> SourceExposureObservationArtifact {
    fs::write(root.join(relative), bytes).unwrap();
    SourceExposureObservationArtifact {
        artifact_path: relative.to_string(),
        artifact_sha256: sha256(bytes),
    }
}

pub(crate) fn fixture() -> Fixture {
    let root = tempfile::tempdir().unwrap();
    let transfer = write_bytes(
        root.path(),
        "transfer.log",
        b"synthetic failed clone: possible partial source transfer",
    );
    let review = write_bytes(
        root.path(),
        "review.log",
        b"synthetic recorded source review, not a benchmark label",
    );
    let source = write_bytes(
        root.path(),
        "source.rs",
        b"fn synthetic_exposed() { retained(); }",
    );
    let records = vec![
        SourceExposureObservationRecord {
            schema_version: 1,
            contract: RECORD_CONTRACT.to_string(),
            observation_id: "failed-clone".to_string(),
            repository_name: "observed/failed-clone".to_string(),
            kind: Kind::PartialOrUnknownTransfer,
            observed_at_utc: None,
            retained_source_state: State::Unavailable,
            excluded_method_ids: vec!["c".repeat(64)],
            retained_source_blobs: Vec::new(),
            receipts: vec![SourceExposureObservationReceipt {
                kind: Receipt::TransferRecord,
                artifact: transfer,
            }],
        },
        SourceExposureObservationRecord {
            schema_version: 1,
            contract: RECORD_CONTRACT.to_string(),
            observation_id: "source-review".to_string(),
            repository_name: "observed/reviewed".to_string(),
            kind: Kind::SourceReviewed,
            observed_at_utc: Some("2026-09-30T12:00:00Z".to_string()),
            retained_source_state: State::Available,
            excluded_method_ids: vec!["d".repeat(64)],
            retained_source_blobs: vec![source],
            receipts: vec![SourceExposureObservationReceipt {
                kind: Receipt::ReviewRecord,
                artifact: review,
            }],
        },
    ];
    let mut fixture = Fixture {
        root,
        catalog: SourceExposureObservationCatalog {
            schema_version: 1,
            contract: CATALOG_CONTRACT.to_string(),
            closed_at_utc: "2026-10-04T08:00:00Z".to_string(),
            observations: Vec::new(),
        },
        hash: String::new(),
        records,
    };
    fixture.rewrite();
    fixture
}

fn base() -> VerifiedSourceExposureBaseLedger {
    synthetic_verified_base(super::super::history_v3_source_binding::tests::prior_identity_seal())
}

pub(crate) fn exercise_verified_base(
    base: &VerifiedSourceExposureBaseLedger,
    inherited: &HistoricalV3Protocol,
) {
    let fixture = fixture();
    let ledger = derive_source_exposure_observation_ledger(base, &fixture.inputs(), None).unwrap();
    let path = fixture.root.path().join("saved.json");
    write_source_exposure_observation_ledger_new(&path, &ledger).unwrap();
    let saved = read_source_exposure_observation_ledger(&path).unwrap();
    let verified =
        verify_source_exposure_observation_ledger(base, &fixture.inputs(), None, &saved).unwrap();
    for name in &base.ledger().excluded_repositories {
        assert!(saved.excluded_repositories.contains(name));
    }
    for method in &base.ledger().excluded_pilot_method_ids {
        assert!(saved.excluded_method_ids.contains(method));
    }
    let protocol = prepare_source_exposure_protocol(
        inherited,
        base,
        &saved.ledger_sha256,
        "offline-real-base-synthetic-observations-v10",
    )
    .unwrap();
    validate_source_exposure_observation_policy(&protocol, base, &verified).unwrap();
    assert!(!saved.publication_qualified);
    let mut changed = saved;
    changed.excluded_repositories.remove(0);
    rehash(&mut changed);
    assert!(
        verify_source_exposure_observation_ledger(base, &fixture.inputs(), None, &changed).is_err()
    );
}

fn rehash(ledger: &mut SourceExposureObservationLedger) {
    ledger.ledger_sha256.clear();
    ledger.ledger_sha256 = sha256(&serde_json::to_vec(ledger).unwrap());
}

#[test]
fn derives_exact_evidence_union_without_losing_frozen_exclusions_or_unknowns() {
    let base = base();
    let fixture = fixture();
    let ledger = derive_source_exposure_observation_ledger(&base, &fixture.inputs(), None).unwrap();
    let verified =
        verify_source_exposure_observation_ledger(&base, &fixture.inputs(), None, &ledger).unwrap();
    assert_eq!(verified.ledger(), &ledger);
    for name in &base.ledger().excluded_repositories {
        assert!(ledger.excluded_repositories.contains(name));
    }
    for method in &base.ledger().excluded_pilot_method_ids {
        assert!(ledger.excluded_method_ids.contains(method));
    }
    assert!(
        ledger
            .excluded_repositories
            .contains(&"observed/failed-clone".to_string())
    );
    assert_eq!(ledger.unknown_observation_time_count, 1);
    assert_eq!(
        ledger.observations[0].record.retained_source_state,
        State::Unavailable
    );
    assert_eq!(ledger.retained_source_sha256s.len(), 1);
    assert_eq!(
        ledger.exposure_knowledge,
        SourceExposureKnowledge::IncompleteKnownExposureOnly
    );
    assert_eq!(
        ledger.historical_identity_proof,
        SourceExposureHistoricalProof::NotIssued
    );
    assert!(!ledger.publication_qualified);
    assert_eq!(ledger.cutoff_utc, "2026-08-07T20:46:11Z");
}

#[test]
fn rehashed_ledger_omissions_and_policy_changes_are_not_original_evidence_replay() {
    let base = base();
    let fixture = fixture();
    let expected =
        derive_source_exposure_observation_ledger(&base, &fixture.inputs(), None).unwrap();
    for mutation in 0..10 {
        let mut ledger = expected.clone();
        match mutation {
            0 => {
                ledger.observations.remove(0);
            }
            1 => {
                ledger.excluded_repositories.remove(0);
            }
            2 => {
                ledger.excluded_method_ids.clear();
            }
            3 => ledger.retained_source_sha256s.clear(),
            4 => ledger.publication_qualified = true,
            5 => ledger.cutoff_utc = "2026-08-08T00:00:00Z".to_string(),
            6 => ledger.catalog_sha256 = "e".repeat(64),
            7 => ledger.unknown_observation_time_count = 0,
            8 => ledger.previous_ledger_sha256 = Some("e".repeat(64)),
            _ => ledger.observations[0].record.repository_name = "substituted/name".to_string(),
        }
        rehash(&mut ledger);
        assert!(
            verify_source_exposure_observation_ledger(&base, &fixture.inputs(), None, &ledger)
                .is_err()
        );
    }
}

#[test]
fn rejects_missing_changed_or_empty_catalog_record_receipt_and_source_bytes() {
    for relative in ["catalog.json", "record-0.json", "transfer.log", "source.rs"] {
        for mode in 0..3 {
            let base = base();
            let fixture = fixture();
            let path = fixture.root.path().join(relative);
            match mode {
                0 => fs::remove_file(path).unwrap(),
                1 => fs::write(path, b"changed").unwrap(),
                _ => fs::write(path, b"").unwrap(),
            }
            assert!(
                derive_source_exposure_observation_ledger(&base, &fixture.inputs(), None).is_err()
            );
        }
    }
}

#[test]
fn rejects_duplicate_catalog_paths_ids_and_method_or_receipt_entries() {
    let base = base();
    for mode in 0..4 {
        let mut fixture = fixture();
        match mode {
            0 => fixture.records[1].observation_id = fixture.records[0].observation_id.clone(),
            1 => fixture.records[0].excluded_method_ids.push("c".repeat(64)),
            2 => {
                let duplicate = fixture.records[0].receipts[0].clone();
                fixture.records[0].receipts.push(duplicate);
            }
            _ => {
                fixture
                    .catalog
                    .observations
                    .push(fixture.catalog.observations[0].clone());
                fixture.hash = write_bytes(
                    fixture.root.path(),
                    "catalog.json",
                    &serde_json::to_vec(&fixture.catalog).unwrap(),
                )
                .artifact_sha256;
            }
        }
        if mode != 3 {
            fixture.rewrite();
        }
        assert!(derive_source_exposure_observation_ledger(&base, &fixture.inputs(), None).is_err());
    }
}

#[test]
fn each_stage_requires_its_own_receipt_and_explicit_source_state() {
    let base = base();
    for (kind, receipt) in [
        (Kind::SelectionDeclared, Receipt::SelectionRecord),
        (Kind::MetadataObserved, Receipt::MetadataRecord),
        (Kind::SourceReceived, Receipt::TransferRecord),
        (Kind::SourceReviewed, Receipt::ReviewRecord),
        (Kind::LabelsObserved, Receipt::LabelRecord),
        (Kind::PartialOrUnknownTransfer, Receipt::TransferRecord),
    ] {
        let mut fixture = fixture();
        fixture.records.truncate(1);
        fixture.records[0].kind = kind;
        fixture.records[0].receipts[0].kind = receipt;
        fixture.records[0].retained_source_state =
            if matches!(kind, Kind::SourceReceived | Kind::SourceReviewed) {
                State::Unavailable
            } else {
                State::NotAssessed
            };
        fixture.rewrite();
        derive_source_exposure_observation_ledger(&base, &fixture.inputs(), None).unwrap();
        fixture.records[0].receipts[0].kind = if receipt == Receipt::MetadataRecord {
            Receipt::LabelRecord
        } else {
            Receipt::MetadataRecord
        };
        fixture.rewrite();
        assert!(derive_source_exposure_observation_ledger(&base, &fixture.inputs(), None).is_err());
    }
}

#[test]
fn rejects_inconsistent_source_knowledge_and_future_or_invalid_observation_times() {
    let base = base();
    for mode in 0..6 {
        let mut fixture = fixture();
        match mode {
            0 => fixture.records[0].retained_source_state = State::Available,
            1 => fixture.records[1].retained_source_state = State::Unavailable,
            2 => fixture.records[1].retained_source_state = State::NotAssessed,
            3 => fixture.records[0].observed_at_utc = Some("2026-10-04T08:00:01Z".to_string()),
            4 => fixture.records[0].observed_at_utc = Some("2026-02-30T00:00:00Z".to_string()),
            _ => fixture.records[0].repository_name = "Observed/Not-Canonical".to_string(),
        }
        fixture.rewrite();
        assert!(derive_source_exposure_observation_ledger(&base, &fixture.inputs(), None).is_err());
    }
}

#[test]
fn extensions_only_append_and_preserve_all_previous_exclusions_and_content() {
    let base = base();
    let mut fixture = fixture();
    let first = derive_source_exposure_observation_ledger(&base, &fixture.inputs(), None).unwrap();
    let previous =
        verify_source_exposure_observation_ledger(&base, &fixture.inputs(), None, &first).unwrap();
    let mut added = fixture.records[0].clone();
    added.observation_id = "later-failure".to_string();
    added.repository_name = "later/exposed".to_string();
    fixture.records.push(added);
    fixture.catalog.closed_at_utc = "2026-10-04T08:00:01Z".to_string();
    fixture.rewrite();
    let ledger =
        derive_source_exposure_observation_ledger(&base, &fixture.inputs(), Some(&previous))
            .unwrap();
    assert_eq!(
        ledger.previous_ledger_sha256.as_deref(),
        Some(first.ledger_sha256.as_str())
    );
    assert!(ledger.observations.starts_with(&first.observations));
    for name in &first.excluded_repositories {
        assert!(ledger.excluded_repositories.contains(name));
    }
    assert_eq!(
        ledger.retained_source_sha256s,
        first.retained_source_sha256s
    );
    verify_source_exposure_observation_ledger(&base, &fixture.inputs(), Some(&previous), &ledger)
        .unwrap();
    assert!(
        verify_source_exposure_observation_ledger(&base, &fixture.inputs(), None, &ledger).is_err()
    );
}

#[test]
fn extension_rejects_removal_reordering_mutation_and_stale_closure() {
    let base = base();
    for mode in 0..4 {
        let mut fixture = fixture();
        let first =
            derive_source_exposure_observation_ledger(&base, &fixture.inputs(), None).unwrap();
        let previous =
            verify_source_exposure_observation_ledger(&base, &fixture.inputs(), None, &first)
                .unwrap();
        let mut added = fixture.records[0].clone();
        added.observation_id = "later-failure".to_string();
        fixture.records.push(added);
        fixture.catalog.closed_at_utc = "2026-10-04T08:00:01Z".to_string();
        match mode {
            0 => {
                fixture.records.remove(0);
            }
            1 => fixture.records.swap(0, 1),
            2 => fixture.records[0].excluded_method_ids.clear(),
            _ => fixture.catalog.closed_at_utc = first.closed_at_utc.clone(),
        }
        fixture.rewrite();
        assert!(
            derive_source_exposure_observation_ledger(&base, &fixture.inputs(), Some(&previous))
                .is_err()
        );
    }
}

#[test]
fn verified_observations_bind_only_the_explicit_v10_policy_and_exact_base() {
    let (_root, _manifest, prior, inherited) =
        super::super::history_v3_census_v2_binding::tests::fixture();
    let base = synthetic_verified_base(prior);
    let fixture = fixture();
    let ledger = derive_source_exposure_observation_ledger(&base, &fixture.inputs(), None).unwrap();
    let verified =
        verify_source_exposure_observation_ledger(&base, &fixture.inputs(), None, &ledger).unwrap();
    let protocol = prepare_source_exposure_protocol(
        &inherited,
        &base,
        &ledger.ledger_sha256,
        "observations-v10",
    )
    .unwrap();
    validate_source_exposure_observation_policy(&protocol, &base, &verified).unwrap();
    assert!(validate_source_exposure_observation_policy(&inherited, &base, &verified).is_err());
    let mut other_parent = inherited.clone();
    other_parent.prior_benchmark_identity_seal_sha256 = "e".repeat(64);
    let other_parent = seal_historical_v3_protocol(other_parent).unwrap();
    let mut mismatched_prior = protocol.clone();
    mismatched_prior.prior_benchmark_identity_seal_sha256 =
        other_parent.prior_benchmark_identity_seal_sha256;
    mismatched_prior
        .source_exposure_policy
        .as_mut()
        .unwrap()
        .inherited_v9_protocol_sha256 = other_parent.protocol_sha256;
    let mismatched_prior = seal_historical_v3_protocol(mismatched_prior).unwrap();
    assert!(
        validate_source_exposure_observation_policy(&mismatched_prior, &base, &verified).is_err()
    );
    let mut changed = protocol;
    changed
        .source_exposure_policy
        .as_mut()
        .unwrap()
        .supplemental_exposure_ledger_sha256 = "e".repeat(64);
    let changed = seal_historical_v3_protocol(changed).unwrap();
    assert!(validate_source_exposure_observation_policy(&changed, &base, &verified).is_err());
}

#[test]
fn storage_is_create_new_and_structural_read_does_not_issue_trust() {
    let base = base();
    let fixture = fixture();
    let ledger = derive_source_exposure_observation_ledger(&base, &fixture.inputs(), None).unwrap();
    let path = fixture.root.path().join("saved.json");
    write_source_exposure_observation_ledger_new(&path, &ledger).unwrap();
    assert_eq!(
        read_source_exposure_observation_ledger(&path).unwrap(),
        ledger
    );
    assert!(write_source_exposure_observation_ledger_new(&path, &ledger).is_err());
    assert!(read_source_exposure_observation_ledger(Path::new("saved.json")).is_err());
}

#[test]
fn strict_json_denies_missing_unknowns_duplicate_keys_and_historical_claims() {
    let fixture = fixture();
    let mut value = serde_json::to_value(&fixture.records[0]).unwrap();
    value.as_object_mut().unwrap().remove("observed_at_utc");
    assert!(
        parse::<SourceExposureObservationRecord>(&serde_json::to_vec(&value).unwrap()).is_err()
    );
    for bytes in [
        b"{} {}".as_slice(),
        b"{\"schema_version\":1,\"schema_version\":1}",
        b"{\"x\":NaN}",
    ] {
        assert!(parse::<SourceExposureObservationCatalog>(bytes).is_err());
    }
    for state in ["clean", "no_transfer", "none"] {
        let mut value = serde_json::to_value(&fixture.records[0]).unwrap();
        value["retained_source_state"] = state.into();
        assert!(
            parse::<SourceExposureObservationRecord>(&serde_json::to_vec(&value).unwrap()).is_err()
        );
    }
    let base = base();
    let ledger = derive_source_exposure_observation_ledger(&base, &fixture.inputs(), None).unwrap();
    for field in [
        "historical_identity_proof",
        "exposure_knowledge",
        "claim_kind",
    ] {
        let mut value = serde_json::to_value(&ledger).unwrap();
        value[field] = "historical_proof_complete".into();
        assert!(
            parse::<SourceExposureObservationLedger>(&serde_json::to_vec(&value).unwrap()).is_err()
        );
    }
}

#[test]
fn confined_io_rejects_unsafe_paths_and_small_limit_overflow() {
    let fixture = fixture();
    for path in [
        "../catalog.json",
        "/catalog.json",
        "C:/catalog.json",
        "record-0.json:stream",
        "./catalog.json",
        "dir/../catalog.json",
        "dir//catalog.json",
        "dir\\catalog.json",
    ] {
        let mut remaining = MAX_REPLAY_BYTES;
        assert!(
            read_committed(
                fixture.root.path(),
                &SourceExposureObservationArtifact {
                    artifact_path: path.to_string(),
                    artifact_sha256: fixture.hash.clone()
                },
                MAX_CATALOG_BYTES,
                &mut remaining
            )
            .is_err()
        );
    }
    assert!(read_artifact_with_limit(fixture.root.path(), "catalog.json", 1).is_err());
    assert!(read_artifact_with_limit(fixture.root.path(), "catalog.json", 0).is_err());
    assert!(
        read_artifact_with_limit(fixture.root.path(), "catalog.json", 257 * 1024 * 1024).is_err()
    );
    let mut remaining = 1;
    assert!(
        read_committed(
            fixture.root.path(),
            &SourceExposureObservationArtifact {
                artifact_path: "catalog.json".to_string(),
                artifact_sha256: fixture.hash.clone()
            },
            MAX_CATALOG_BYTES,
            &mut remaining
        )
        .is_err()
    );
}

#[test]
fn ledger_commit_reserves_hash_and_persisted_newline_at_exact_boundary() {
    let base = base();
    let fixture = fixture();
    let mut ledger =
        derive_source_exposure_observation_ledger(&base, &fixture.inputs(), None).unwrap();
    ledger.ledger_sha256.clear();
    let exact = serde_json::to_vec(&ledger).unwrap().len() as u64 + 65;
    assert!(commit_ledger(&mut ledger, exact - 1).is_err());
    assert!(ledger.ledger_sha256.is_empty());
    commit_ledger(&mut ledger, exact).unwrap();
    let path = fixture.root.path().join("exact.json");
    write_compact_json_new(&path, &ledger, exact).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().len(), exact);
    assert_eq!(
        read_source_exposure_observation_ledger(&path).unwrap(),
        ledger
    );
}

#[test]
fn extension_rejects_byte_only_record_reserialization_even_with_new_hashes() {
    let base = base();
    let mut fixture = fixture();
    let first = derive_source_exposure_observation_ledger(&base, &fixture.inputs(), None).unwrap();
    let previous =
        verify_source_exposure_observation_ledger(&base, &fixture.inputs(), None, &first).unwrap();
    let mut added = fixture.records[0].clone();
    added.observation_id = "later-transfer".to_string();
    fixture.records.push(added);
    fixture.catalog.closed_at_utc = "2026-10-04T08:00:01Z".to_string();
    fixture.rewrite();
    fixture.catalog.observations[0] = write_bytes(
        fixture.root.path(),
        "record-0.json",
        &serde_json::to_vec_pretty(&fixture.records[0]).unwrap(),
    );
    fixture.hash = write_bytes(
        fixture.root.path(),
        "catalog.json",
        &serde_json::to_vec(&fixture.catalog).unwrap(),
    )
    .artifact_sha256;
    assert!(
        derive_source_exposure_observation_ledger(&base, &fixture.inputs(), Some(&previous))
            .is_err()
    );
}

#[test]
fn replay_budget_is_shared_across_successive_artifacts() {
    let fixture = fixture();
    let first = &fixture.records[0].receipts[0].artifact;
    let second = &fixture.records[1].receipts[0].artifact;
    let first_len = fs::metadata(fixture.root.path().join(&first.artifact_path))
        .unwrap()
        .len();
    let second_len = fs::metadata(fixture.root.path().join(&second.artifact_path))
        .unwrap()
        .len();
    let mut remaining = first_len + second_len - 1;
    read_committed(
        fixture.root.path(),
        first,
        MAX_EVIDENCE_BYTES,
        &mut remaining,
    )
    .unwrap();
    assert_eq!(remaining, second_len - 1);
    assert!(
        read_committed(
            fixture.root.path(),
            second,
            MAX_EVIDENCE_BYTES,
            &mut remaining
        )
        .is_err()
    );
    let mut remaining = first_len + second_len;
    read_committed(
        fixture.root.path(),
        first,
        MAX_EVIDENCE_BYTES,
        &mut remaining,
    )
    .unwrap();
    read_committed(
        fixture.root.path(),
        second,
        MAX_EVIDENCE_BYTES,
        &mut remaining,
    )
    .unwrap();
    assert_eq!(remaining, 0);
    assert!(
        read_committed(
            fixture.root.path(),
            first,
            MAX_EVIDENCE_BYTES,
            &mut remaining
        )
        .is_err()
    );
}

#[test]
fn record_count_limits_are_exact_and_never_truncate_exclusions() {
    let fixture = fixture();
    let closed_at = parse_utc_second(&fixture.catalog.closed_at_utc).unwrap();
    let mut record = fixture.records[1].clone();
    record.excluded_method_ids = (0..256).map(|index| format!("{index:064x}")).collect();
    record.retained_source_blobs = (0..32)
        .map(|index| SourceExposureObservationArtifact {
            artifact_path: format!("sources/{index}.rs"),
            artifact_sha256: "a".repeat(64),
        })
        .collect();
    record.receipts = (0..32)
        .map(|index| SourceExposureObservationReceipt {
            kind: Receipt::ReviewRecord,
            artifact: SourceExposureObservationArtifact {
                artifact_path: format!("receipts/{index}.log"),
                artifact_sha256: "b".repeat(64),
            },
        })
        .collect();
    validate_record(&record, closed_at).unwrap();
    for mode in 0..3 {
        let mut changed = record.clone();
        match mode {
            0 => changed.excluded_method_ids.push(format!("{:064x}", 256)),
            1 => changed
                .retained_source_blobs
                .push(SourceExposureObservationArtifact {
                    artifact_path: "sources/32.rs".into(),
                    artifact_sha256: "a".repeat(64),
                }),
            _ => changed.receipts.push(SourceExposureObservationReceipt {
                kind: Receipt::ReviewRecord,
                artifact: SourceExposureObservationArtifact {
                    artifact_path: "receipts/32.log".into(),
                    artifact_sha256: "b".repeat(64),
                },
            }),
        }
        assert!(validate_record(&changed, closed_at).is_err());
    }
}
