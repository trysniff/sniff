use super::super::fixtures::SourceFixture;
use super::{MAX_AUDIT, bounded_commit};
use crate::benchmark::release::SourceExposureGitObjectFormat;
use crate::benchmark::release::{SourceExposureHistoricalProof, SourceExposureRevisionKind};
use crate::benchmark::{
    SourceExposureExportModeFidelity, VerifiedSourceExposureCandidateExport,
    export_source_exposure_candidate, read_source_exposure_candidate_export,
    verify_source_exposure_candidate_export, write_source_exposure_candidate_export_new,
};
use std::fs;

pub(super) fn export(fixture: &SourceFixture) -> VerifiedSourceExposureCandidateExport {
    let source = fixture.verify(&fixture.derive().unwrap()).unwrap();
    export_source_exposure_candidate(
        &fixture.collection.protocol,
        &fixture.verified,
        &source,
        &fixture.inputs(),
    )
    .unwrap()
}

fn positive(format: SourceExposureGitObjectFormat) {
    let fixture = SourceFixture::new(format);
    let exported = export(&fixture);
    let audit = exported.audit();
    assert_eq!(audit.snapshots.len(), 3);
    assert_eq!(
        audit
            .snapshots
            .iter()
            .map(|snapshot| snapshot.files.len())
            .sum::<usize>(),
        21
    );
    assert!(!audit.candidate_admission_issued && !audit.publication_qualified);
    assert_eq!(exported.require_posix_modes().is_ok(), cfg!(unix));
    assert_eq!(
        audit.mode_fidelity,
        if cfg!(unix) {
            SourceExposureExportModeFidelity::PosixPermissionsEnforced
        } else {
            SourceExposureExportModeFidelity::GitModesRecordedOnly
        }
    );
    assert_eq!(
        audit.historical_identity_proof,
        SourceExposureHistoricalProof::NotIssued
    );
    for snapshot in &audit.snapshots {
        let root = exported.revision_root(snapshot.revision).unwrap();
        for file in &snapshot.files {
            assert_eq!(
                fs::read(root.join(&file.repository_path)).unwrap(),
                fs::read(
                    fixture
                        .collection
                        .root
                        .path()
                        .join(&file.original_artifact.artifact_path)
                )
                .unwrap()
            );
        }
        assert_eq!(
            fs::read(root.join("note.dat")).unwrap(),
            if snapshot.revision == SourceExposureRevisionKind::Base {
                b"\0\x01"
            } else {
                b"\0\x02"
            }
        );
    }
    let source = fixture.verify(&fixture.derive().unwrap()).unwrap();
    let replayed = verify_source_exposure_candidate_export(
        &fixture.collection.protocol,
        &fixture.verified,
        &source,
        &fixture.inputs(),
        audit,
    )
    .unwrap();
    assert_eq!(replayed.audit(), audit);
    assert_ne!(
        replayed
            .revision_root(SourceExposureRevisionKind::Base)
            .unwrap(),
        exported
            .revision_root(SourceExposureRevisionKind::Base)
            .unwrap()
    );
}

#[test]
fn sha1_complete_six_language_and_binary_tree_exports_replay() {
    positive(SourceExposureGitObjectFormat::Sha1);
}

#[test]
fn sha256_complete_six_language_and_binary_tree_exports_replay() {
    positive(SourceExposureGitObjectFormat::Sha256);
}

#[test]
fn rehashed_saved_chain_scope_and_coordinates_cannot_issue_roots() {
    let fixture = SourceFixture::new(SourceExposureGitObjectFormat::Sha1);
    let source = fixture.verify(&fixture.derive().unwrap()).unwrap();
    let original = export(&fixture).audit().clone();
    for change in 0..14 {
        let mut saved = original.clone();
        match change {
            0 => saved.source_audit_sha256 = "0".repeat(64),
            1 => saved.protocol_sha256 = "0".repeat(64),
            2 => saved.collection_audit_sha256 = "0".repeat(64),
            3 => saved.rank_sha256 = "0".repeat(64),
            4 => saved.stream_rank += 1,
            5 => saved.identity.repository_id += 1,
            6 => saved.contract.push_str("-alternate"),
            7 => saved.snapshots[0].files.pop().map(|_| ()).unwrap(),
            8 => saved.snapshots[0].files[0]
                .repository_path
                .push_str(".changed"),
            9 => saved.snapshots.reverse(),
            10 => saved.exported_byte_count += 1,
            11 => {
                saved.candidate_admission_issued = true;
                saved.publication_qualified = true;
            }
            12 => saved.schema_version += 1,
            _ => {
                saved.mode_fidelity = if cfg!(unix) {
                    SourceExposureExportModeFidelity::GitModesRecordedOnly
                } else {
                    SourceExposureExportModeFidelity::PosixPermissionsEnforced
                }
            }
        }
        saved.audit_sha256.clear();
        saved.audit_sha256 = bounded_commit(&saved, MAX_AUDIT).unwrap();
        assert!(
            verify_source_exposure_candidate_export(
                &fixture.collection.protocol,
                &fixture.verified,
                &source,
                &fixture.inputs(),
                &saved
            )
            .is_err(),
            "mutation {change}"
        );
    }
}

#[test]
fn original_source_drift_cannot_refresh_verified_capability() {
    let fixture = SourceFixture::new(SourceExposureGitObjectFormat::Sha1);
    let source = fixture.verify(&fixture.derive().unwrap()).unwrap();
    let object = &fixture.catalog.objects[0];
    fs::write(
        fixture
            .collection
            .root
            .path()
            .join(&object.artifact.artifact_path),
        b"drift",
    )
    .unwrap();
    assert!(
        export_source_exposure_candidate(
            &fixture.collection.protocol,
            &fixture.verified,
            &source,
            &fixture.inputs()
        )
        .is_err()
    );
}

#[test]
fn changed_extra_missing_and_empty_directory_content_fail() {
    let fixture = SourceFixture::new(SourceExposureGitObjectFormat::Sha1);
    for mutation in 0..4 {
        let exported = export(&fixture);
        let root = exported
            .revision_root(SourceExposureRevisionKind::Head)
            .unwrap();
        match mutation {
            0 => fs::write(root.join("note.dat"), b"\0\x03").unwrap(),
            1 => fs::write(root.join("extra.dat"), b"extra").unwrap(),
            2 => fs::remove_file(root.join("note.dat")).unwrap(),
            _ => fs::create_dir(root.join("empty")).unwrap(),
        }
        assert!(exported.require_intact().is_err());
        assert!(
            exported
                .revision_root(SourceExposureRevisionKind::Base)
                .is_err(),
            "all revisions must remain intact"
        );
    }
}

#[test]
fn snapshot_link_redirection_never_issues_intact_roots() {
    let fixture = SourceFixture::new(SourceExposureGitObjectFormat::Sha1);
    let exported = export(&fixture);
    let path = exported
        .revision_root(SourceExposureRevisionKind::Base)
        .unwrap()
        .join("note.dat");
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("note.dat");
    fs::write(&target, b"\0\x01").unwrap();
    fs::remove_file(&path).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, &path).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(&target, &path).unwrap();
    assert!(exported.require_intact().is_err());
    assert_eq!(fs::read(target).unwrap(), b"\0\x01");
}

#[test]
fn non_source_symlinks_require_evidence_not_regular_file_fallback() {
    let fixture = SourceFixture::with_extra("source.link", "120000", b"src/value.py");
    let source = fixture.verify(&fixture.derive().unwrap()).unwrap();
    let error = export_source_exposure_candidate(
        &fixture.collection.protocol,
        &fixture.verified,
        &source,
        &fixture.inputs(),
    )
    .err()
    .unwrap();
    assert!(error.contains("non-regular") && error.contains("no partial"));
}

#[test]
fn non_source_gitlinks_require_evidence_not_empty_directory_fallback() {
    let fixture = SourceFixture::with_extra("dependency", "160000", b"");
    let source = fixture.verify(&fixture.derive().unwrap()).unwrap();
    let error = export_source_exposure_candidate(
        &fixture.collection.protocol,
        &fixture.verified,
        &source,
        &fixture.inputs(),
    )
    .err()
    .unwrap();
    assert!(error.contains("non-regular") && error.contains("no partial"));
}

#[test]
fn strict_saved_storage_is_create_new_and_structural_only() {
    let fixture = SourceFixture::new(SourceExposureGitObjectFormat::Sha1);
    let exported = export(&fixture);
    let path = fixture.collection.root.path().join("export.json");
    write_source_exposure_candidate_export_new(&path, exported.audit()).unwrap();
    let original = fs::read(&path).unwrap();
    assert!(write_source_exposure_candidate_export_new(&path, exported.audit()).is_err());
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(
        read_source_exposure_candidate_export(&path).unwrap(),
        *exported.audit()
    );
    fs::write(&path, b"{\"schema_version\":1,\"schema_version\":1}").unwrap();
    assert!(read_source_exposure_candidate_export(&path).is_err());
    let mut value = serde_json::to_value(exported.audit()).unwrap();
    value["extra"] = true.into();
    fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
    assert!(read_source_exposure_candidate_export(&path).is_err());
}

#[test]
fn executable_and_crlf_bytes_are_preserved_without_checkout_filters() {
    let bytes = b"package value\r\nfunc Value() int { return 1 }\r\n";
    let fixture = SourceFixture::with_mode_and_source("100755", bytes);
    let exported = export(&fixture);
    let path = exported
        .revision_root(SourceExposureRevisionKind::Base)
        .unwrap()
        .join("src/value.go");
    assert_eq!(fs::read(&path).unwrap(), bytes);
    assert_eq!(
        exported.audit().snapshots[0]
            .files
            .iter()
            .find(|file| file.repository_path == "src/value.go")
            .unwrap()
            .mode,
        "100755"
    );
    let attributes = SourceFixture::with_extra(
        ".gitattributes",
        "100644",
        b"* text eol=crlf export-ignore\n",
    );
    let exported = export(&attributes);
    let root = exported
        .revision_root(SourceExposureRevisionKind::Merge)
        .unwrap();
    assert_eq!(
        fs::read(root.join(".gitattributes")).unwrap(),
        b"* text eol=crlf export-ignore\n"
    );
    assert_eq!(
        fs::read(root.join("src/value.py")).unwrap(),
        b"def value():\n    return 1\n"
    );
}
