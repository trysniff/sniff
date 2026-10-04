use super::*;
use crate::benchmark::release::*;
use std::fs;

#[path = "benchmark_source_exposure_source_fixtures.rs"]
mod fixtures;
use fixtures::SourceFixture;

#[path = "benchmark_source_exposure_source_boundary_tests.rs"]
mod boundaries;

fn positive(format: SourceExposureGitObjectFormat) {
    let mut fixture = SourceFixture::new(format);
    let audit = fixture.derive().unwrap();
    assert_eq!(audit.collection_audit, *fixture.verified.audit());
    assert_eq!(audit.catalog, fixture.catalog);
    assert_eq!(audit.files.len(), 18);
    assert!(audit.files.iter().all(|file| file.methods.len() == 1));
    let languages = audit
        .files
        .iter()
        .map(|file| file.language.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(languages.len(), 6);
    assert!(audit.patch_byte_count > 0);
    assert_eq!(
        audit.historical_identity_proof,
        SourceExposureHistoricalProof::NotIssued
    );
    assert!(!audit.candidate_admission_issued && !audit.publication_qualified);
    assert_eq!(fixture.verify(&audit).unwrap().audit(), &audit);
    let first = fixture.catalog.identity.clone();
    let tasks = fixture
        .verified
        .audit()
        .manifest
        .stream_task
        .candidates
        .clone();
    for task in tasks {
        assert_eq!(task.identity.base_commit, first.base_commit);
        assert_eq!(task.identity.merge_commit, first.merge_commit);
        fixture.catalog.stream_rank = task.stream_rank;
        fixture.catalog.rank_sha256 = task.rank_sha256;
        fixture.catalog.identity = task.identity;
        fixture.reseal();
        let audit = fixture.derive().unwrap();
        assert_eq!(fixture.verify(&audit).unwrap().audit(), &audit);
    }
}

#[test]
fn sha1_original_objects_binary_patch_and_six_language_methods_replay() {
    positive(SourceExposureGitObjectFormat::Sha1);
}

#[test]
fn sha256_original_objects_binary_patch_and_six_language_methods_replay() {
    positive(SourceExposureGitObjectFormat::Sha256);
}

#[test]
fn rehashed_rank_identity_chain_and_recipe_substitutions_fail() {
    let mut fixture = SourceFixture::new(SourceExposureGitObjectFormat::Sha1);
    let original = fixture.catalog.clone();
    for change in 0..7 {
        fixture.catalog = original.clone();
        match change {
            0 => fixture.catalog.stream_rank = 999,
            1 => fixture.catalog.identity.repository_id += 1,
            2 => fixture.catalog.identity.pull_request_number += 1,
            3 => fixture.catalog.rank_sha256 = "0".repeat(64),
            4 => fixture.catalog.collection_audit_sha256 = "0".repeat(64),
            5 => fixture.catalog.contract.push_str("-alternate"),
            _ => fixture.catalog.schema_version += 1,
        }
        fixture.reseal();
        assert!(fixture.derive().is_err(), "mutation {change}");
    }
}

#[test]
fn missing_changed_rehashed_or_mistyped_original_objects_fail() {
    let mut fixture = SourceFixture::new(SourceExposureGitObjectFormat::Sha1);
    let original = fixture.catalog.clone();
    let object = original
        .objects
        .iter()
        .find(|o| o.kind == SourceExposureGitObjectKind::Blob)
        .unwrap()
        .clone();
    let path = fixture
        .collection
        .root
        .path()
        .join(&object.artifact.artifact_path);
    let bytes = fs::read(&path).unwrap();
    fs::remove_file(&path).unwrap();
    assert!(fixture.derive().is_err());
    fs::write(&path, b"changed original").unwrap();
    assert!(fixture.derive().is_err());
    let selected = fixture
        .catalog
        .objects
        .iter_mut()
        .find(|o| o.oid == object.oid)
        .unwrap();
    selected.artifact.artifact_sha256 = io::sha256(b"changed original");
    fixture.reseal();
    assert!(fixture.derive().is_err());
    fs::write(path, bytes).unwrap();
    fixture.catalog = original;
    fixture
        .catalog
        .objects
        .iter_mut()
        .find(|o| o.kind == SourceExposureGitObjectKind::Blob)
        .unwrap()
        .kind = SourceExposureGitObjectKind::Tree;
    fixture.reseal();
    assert!(fixture.derive().is_err());
}

#[test]
fn incomplete_duplicate_and_unordered_graph_catalogs_fail() {
    let mut fixture = SourceFixture::new(SourceExposureGitObjectFormat::Sha1);
    let original = fixture.catalog.clone();
    let commit = original
        .objects
        .iter()
        .position(|o| o.oid == original.identity.base_commit)
        .unwrap();
    fixture.catalog.objects.remove(commit);
    fixture.reseal();
    assert!(fixture.derive().is_err());
    fixture.catalog = original.clone();
    fixture
        .catalog
        .objects
        .insert(0, original.objects[0].clone());
    fixture.reseal();
    assert!(fixture.derive().is_err());
    fixture.catalog = original;
    fixture.catalog.objects.swap(0, 1);
    fixture.reseal();
    assert!(fixture.derive().is_err());
}

#[test]
fn complete_native_tree_coordinates_and_merge_parents_are_mandatory() {
    let mut fixture = SourceFixture::new(SourceExposureGitObjectFormat::Sha1);
    let original = fixture.catalog.clone();
    for change in 0..7 {
        fixture.catalog = original.clone();
        match change {
            0 => {
                fixture.catalog.snapshots[0].entries.pop();
            }
            1 => fixture.catalog.snapshots[0].entries[0].mode = "100755".into(),
            2 => fixture.catalog.snapshots[0].entries[0].repository_path = "different.dat".into(),
            3 => fixture.catalog.snapshots.swap(0, 1),
            4 => fixture.catalog.snapshots[0].tree_oid = "0".repeat(40),
            5 => fixture.catalog.merge_parents.clear(),
            _ => {
                fixture.catalog.merge_parents = vec![fixture.catalog.identity.merge_commit.clone()]
            }
        }
        fixture.reseal();
        assert!(fixture.derive().is_err(), "mutation {change}");
    }
}

#[test]
fn original_patch_is_required_and_rehashed_alternatives_fail() {
    let mut fixture = SourceFixture::new(SourceExposureGitObjectFormat::Sha1);
    let path = fixture.collection.root.path().join("patch.diff");
    fs::remove_file(&path).unwrap();
    assert!(fixture.derive().is_err());
    fixture.catalog.original_patch = fixtures::save(
        fixture.collection.root.path(),
        "patch.diff",
        b"different patch\n",
    );
    fixture.reseal();
    assert!(fixture.derive().is_err());
}

#[test]
fn source_symlinks_have_no_regular_file_or_parser_fallback() {
    let fixture = SourceFixture::with_mode(SourceExposureGitObjectFormat::Sha1, "120000", false);
    assert!(fixture.derive().unwrap_err().contains("symlink/gitlink"));
}

#[test]
fn empty_canonical_patch_replays_without_claiming_clean_or_admission() {
    let fixture = SourceFixture::with_mode(SourceExposureGitObjectFormat::Sha1, "100644", true);
    let audit = fixture.derive().unwrap();
    assert_eq!(audit.patch_byte_count, 0);
    assert!(!audit.candidate_admission_issued && !audit.publication_qualified);
}

#[test]
fn rehashed_saved_outputs_are_not_original_replay_credentials() {
    let fixture = SourceFixture::new(SourceExposureGitObjectFormat::Sha1);
    let original = fixture.derive().unwrap();
    for change in 0..5 {
        let mut saved = original.clone();
        match change {
            0 => saved.publication_qualified = true,
            1 => saved.candidate_admission_issued = true,
            2 => {
                saved.files.pop();
            }
            3 => saved.files[0].methods[0].source_sha256 = "0".repeat(64),
            _ => saved.collection_audit.known_id_audit.coverage_sha256 = "0".repeat(64),
        }
        saved.audit_sha256.clear();
        saved.audit_sha256 = bounded_commit(&saved, io::MAX_AUDIT).unwrap();
        assert!(fixture.verify(&saved).is_err(), "mutation {change}");
    }
}

#[test]
fn structural_storage_is_strict_create_new_and_never_verification() {
    let fixture = SourceFixture::new(SourceExposureGitObjectFormat::Sha1);
    let audit = fixture.derive().unwrap();
    let path = fixture.collection.root.path().join("audit.json");
    write_source_exposure_candidate_source_new(&path, &audit).unwrap();
    let saved = read_source_exposure_candidate_source(&path).unwrap();
    assert_eq!(saved, audit);
    assert!(write_source_exposure_candidate_source_new(&path, &audit).is_err());
    let bytes = fs::read(&path).unwrap();
    let mut duplicate = b"{\"schema_version\":1,".to_vec();
    duplicate.extend_from_slice(&bytes[1..]);
    fs::write(&path, duplicate).unwrap();
    assert!(read_source_exposure_candidate_source(&path).is_err());
    let mut value = serde_json::to_value(audit).unwrap();
    value["unknown"] = true.into();
    fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
    assert!(read_source_exposure_candidate_source(&path).is_err());
}
