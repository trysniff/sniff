use super::*;
use crate::benchmark::release::{
    HistoricalV3CandidatePartitionRecord, seal_historical_v3_protocol,
};
use base64::Engine as _;
use std::fs;

use crate::benchmark::release::source_exposure_collection_fixtures as fixtures;
use fixtures::Fixture;

#[path = "benchmark_source_exposure_collection_pagination_tests.rs"]
mod pagination;

#[test]
fn six_language_raw_page_replay_preserves_census_revisions_and_nonclaims() {
    let fixture = Fixture::new();
    let audit = fixture.derive().unwrap();
    assert_eq!(audit.frame_audit.frames.len(), 6);
    assert_eq!(audit.candidates.len(), 6);
    assert_eq!(audit.pages.len(), 6);
    assert_eq!(audit.frame_audit, *fixture.frames.audit());
    assert_eq!(audit.known_id_audit, *fixture.known.audit());
    assert_eq!(audit.candidates, fixture.collection.candidates);
    assert_eq!(
        audit.historical_identity_proof,
        SourceExposureHistoricalProof::NotIssued
    );
    assert!(!audit.candidate_admission_issued);
    assert!(!audit.publication_qualified);
    assert_eq!(fixture.verify(&audit).unwrap().audit(), &audit);
}

#[test]
fn rehashed_audit_mutations_cannot_issue_capabilities_or_historical_claims() {
    let fixture = Fixture::new();
    let audit = fixture.derive().unwrap();
    let mut variants = Vec::new();
    let mut row = audit.clone();
    row.candidate_admission_issued = true;
    variants.push(row);
    let mut row = audit.clone();
    row.publication_qualified = true;
    variants.push(row);
    let mut row = audit.clone();
    row.pages.remove(0);
    variants.push(row);
    let mut row = audit.clone();
    row.known_id_audit.coverage_sha256 = "f".repeat(64);
    variants.push(row);
    let mut row = audit.clone();
    row.frame_audit.excluded_method_ids.push("f".repeat(64));
    variants.push(row);
    let mut row = audit.clone();
    row.candidates[0].base_commit = "d".repeat(40);
    variants.push(row);
    let mut row = audit.clone();
    row.contract = "sniffbench-historical-v3-candidate-collection-v1".into();
    variants.push(row);
    for mut row in variants {
        row.audit_sha256.clear();
        row.audit_sha256 = bounded_commit(&row, MAX_AUDIT_BYTES).unwrap();
        assert!(fixture.verify(&row).is_err());
    }
}

#[test]
fn rehashed_identity_revision_and_order_changes_do_not_replace_raw_pages() {
    let mut fixture = Fixture::new();
    let original = fixture.collection.clone();
    fixture.collection.manifest.repositories[0].repository_id += 9000;
    fixture.reseal();
    assert!(fixture.derive().is_err());
    fixture.collection = original.clone();
    fixture.collection.candidates[0].head_commit = "d".repeat(40);
    fixture.reseal();
    assert!(fixture.derive().is_err());
    fixture.collection = original.clone();
    fixture.collection.candidates.swap(0, 1);
    fixture.reseal();
    assert!(fixture.derive().is_err());
    fixture.collection = original.clone();
    fixture.collection.manifest.partitions.swap(0, 1);
    fixture.reseal();
    assert!(fixture.derive().is_err());
    fixture.collection = original;
    fixture.collection.manifest.partitions.pop();
    fixture.reseal();
    assert!(fixture.derive().is_err());
}

#[test]
fn mixed_binding_protocol_and_capture_chains_fail_closed() {
    let mut fixture = Fixture::new();
    let original = fixture.collection.clone();
    fixture.collection.manifest.source_binding_audit_sha256 = "f".repeat(64);
    fixture.reseal();
    assert!(fixture.derive().is_err());
    fixture.collection = original;
    let protocol = fixture.protocol.clone();
    fixture.protocol.protocol_id = "different-v10-capture".into();
    fixture.protocol = seal_historical_v3_protocol(fixture.protocol).unwrap();
    assert!(fixture.derive().is_err());
    fixture.protocol = protocol;
    let policy = fixture.protocol.source_exposure_policy.take().unwrap();
    fixture.protocol.schema_version = 9;
    fixture.protocol.protocol_contract =
        "sniffbench-historical-v3-public-id-census-v2-protocol-v9".into();
    fixture.protocol.protocol_id = policy.inherited_v9_protocol_id;
    fixture.protocol = seal_historical_v3_protocol(fixture.protocol).unwrap();
    assert_eq!(
        fixture.protocol.protocol_sha256,
        policy.inherited_v9_protocol_sha256
    );
    assert!(fixture.derive().is_err());
}

#[test]
fn page_counts_cursors_duplicates_and_split_substitutions_fail() {
    let mut fixture = Fixture::new();
    let original = fixture.collection.clone();
    if let HistoricalV3CandidatePartitionRecord::Complete { issue_count, .. } =
        &mut fixture.collection.manifest.partitions[0]
    {
        *issue_count = 2;
    }
    fixture.reseal();
    assert!(fixture.derive().is_err());
    fixture.collection = original.clone();
    if let HistoricalV3CandidatePartitionRecord::Complete {
        page_request_sha256s,
        ..
    } = &mut fixture.collection.manifest.partitions[0]
    {
        page_request_sha256s.push(page_request_sha256s[0].clone());
    }
    fixture.reseal();
    assert!(fixture.derive().is_err());
    fixture.collection = original;
    let HistoricalV3CandidatePartitionRecord::Complete {
        partition,
        page_request_sha256s,
        ..
    } = fixture.collection.manifest.partitions[0].clone()
    else {
        panic!("complete fixture")
    };
    fixture.collection.manifest.partitions[0] = HistoricalV3CandidatePartitionRecord::Split {
        partition: partition.clone(),
        issue_count: 1001,
        probe_request_sha256: page_request_sha256s[0].clone(),
        left: Box::new(partition.clone()),
        right: Box::new(partition),
    };
    fixture.reseal();
    assert!(fixture.derive().is_err());
}

#[test]
fn missing_changed_raw_response_and_duplicate_json_never_replay() {
    let fixture = Fixture::new();
    let saved = fixture.derive().unwrap();
    let path = fixture.first_path();
    let original = fs::read(&path).unwrap();
    let mut checkpoint: HistoricalV3CandidatePageCheckpoint =
        serde_json::from_slice(&original).unwrap();
    let response = base64::engine::general_purpose::STANDARD
        .decode(&checkpoint.response_base64)
        .unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&response).unwrap();
    value["data"]["repository"]["databaseId"] = serde_json::json!(99999);
    checkpoint.response_base64 =
        base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&value).unwrap());
    fs::write(&path, serde_json::to_vec(&checkpoint).unwrap()).unwrap();
    assert!(fixture.verify(&saved).is_err());
    fs::write(&path, b"{\"schema_version\":2,\"schema_version\":2}").unwrap();
    assert!(fixture.derive().is_err());
    fs::remove_file(&path).unwrap();
    assert!(fixture.derive().is_err());
}

#[test]
fn structural_roundtrip_is_create_new_and_requires_original_replay() {
    let fixture = Fixture::new();
    let audit = fixture.derive().unwrap();
    let path = fixture.root.path().join("audit.json");
    write_source_exposure_candidate_collection_new(&path, &audit).unwrap();
    assert!(write_source_exposure_candidate_collection_new(&path, &audit).is_err());
    let saved = read_source_exposure_candidate_collection(&path).unwrap();
    assert_eq!(fixture.verify(&saved).unwrap().audit(), &audit);
    fs::remove_file(fixture.first_path()).unwrap();
    assert!(fixture.verify(&saved).is_err());
    assert!(read_source_exposure_candidate_collection(Path::new("audit.json")).is_err());
    fs::write(&path, b"{\"schema_version\":1,\"schema_version\":1}").unwrap();
    assert!(read_source_exposure_candidate_collection(&path).is_err());
}

#[test]
fn physical_page_bytes_are_bound_even_when_decoded_content_is_unchanged() {
    let fixture = Fixture::new();
    let saved = fixture.derive().unwrap();
    let path = fixture.first_path();
    let mut bytes = fs::read(&path).unwrap();
    bytes.push(b'\n');
    fs::write(&path, &bytes).unwrap();
    let replay = fixture.derive().unwrap();
    assert_eq!(replay.candidates, saved.candidates);
    assert_ne!(replay.pages, saved.pages);
    assert!(fixture.verify(&saved).is_err());
}

#[test]
fn carrier_page_count_limit_is_enforced_before_replay() {
    let mut fixture = Fixture::new();
    fixture
        .collection
        .manifest
        .page_checkpoint_sha256s
        .resize(reader::MAX_PAGE_READS + 1, "f".repeat(64));
    assert!(fixture.derive().unwrap_err().contains("count bound"));
}

#[test]
fn audit_commit_reserves_digest_and_persisted_newline_exactly() {
    let fixture = Fixture::new();
    let mut audit = fixture.derive().unwrap();
    audit.audit_sha256.clear();
    let empty = encode_bounded(&audit, MAX_AUDIT_BYTES).unwrap();
    let exact = empty.len() as u64 + 64;
    let hash = bounded_commit(&audit, exact).unwrap();
    assert!(bounded_commit(&audit, exact - 1).is_err());
    audit.audit_sha256 = hash;
    assert_eq!(encode_bounded(&audit, exact).unwrap().len() as u64, exact);
    assert!(encode_bounded(&audit, exact - 1).is_err());
}
