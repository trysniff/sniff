use super::*;
use crate::benchmark::release::SourceExposureGitObjectFormat;
use crate::benchmark::release::source_exposure_source::fixtures::SourceFixture;
use crate::benchmark::{
    derive_source_exposure_review_census, export_source_exposure_candidate,
    verify_source_exposure_review_census,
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
    let census = derive_source_exposure_review_census(&exported).unwrap();
    let audit = census.audit();
    assert_eq!(audit.source_file_count, 18);
    assert_eq!(audit.method_count, 18);
    assert_eq!(audit.snapshots.len(), 3);
    assert_eq!(audit.export_audit_sha256, exported.audit().audit_sha256);
    assert!(
        !audit.compiler_context_complete
            && !audit.candidate_admission_issued
            && !audit.publication_qualified
    );
    assert_eq!(
        audit.historical_identity_proof,
        SourceExposureHistoricalProof::NotIssued
    );
    for snapshot in &audit.snapshots {
        let records = census.file_records(snapshot.revision).unwrap();
        assert_eq!(records.len(), 6);
        let mut languages = snapshot
            .files
            .iter()
            .map(|file| file.language.as_str())
            .collect::<Vec<_>>();
        languages.sort_unstable();
        assert_eq!(
            languages,
            ["go", "javascript", "kotlin", "python", "rust", "typescript"]
        );
        for (file, record) in snapshot.files.iter().zip(records) {
            assert_eq!(
                exported
                    .read_file(snapshot.revision, &file.repository_path)
                    .unwrap(),
                record.source.as_bytes()
            );
            assert_eq!(file.source_sha256, sha256(record.source.as_bytes()));
            assert_eq!(file.methods.len(), record.methods.len());
            assert_eq!(
                file.methods[0].source_sha256,
                sha256(record.methods[0].source.as_bytes())
            );
        }
    }
    assert_eq!(
        verify_source_exposure_review_census(&exported, audit)
            .unwrap()
            .audit(),
        audit
    );
}

#[test]
fn sha1_complete_parser_census_has_no_compiler_or_historical_credit() {
    positive(SourceExposureGitObjectFormat::Sha1);
}

#[test]
fn sha256_complete_parser_census_has_no_compiler_or_historical_credit() {
    positive(SourceExposureGitObjectFormat::Sha256);
}

#[test]
fn conditional_and_nested_python_units_are_not_legacy_fingerprints() {
    let bytes = b"match value:\n    case _:\n        def selected():\n            async def nested(): return 1\n            return nested\n";
    let fixture = SourceFixture::with_extra("src/nested.py", "100644", bytes);
    let source = fixture.derive().unwrap();
    assert!(
        source
            .files
            .iter()
            .filter(|f| f.repository_path == "src/nested.py")
            .all(|f| f.methods.is_empty())
    );
    let exported = export(&fixture);
    let census = derive_source_exposure_review_census(&exported).unwrap();
    assert_eq!(census.audit().method_count, 24);
    for snapshot in &census.audit().snapshots {
        let file = snapshot
            .files
            .iter()
            .find(|f| f.repository_path == "src/nested.py")
            .unwrap();
        assert_eq!(
            file.methods
                .iter()
                .map(|m| (m.name.as_str(), m.start_line))
                .collect::<Vec<_>>(),
            [("selected", 3), ("nested", 4)]
        );
    }
}

#[test]
fn same_line_identical_units_preserve_occurrence_identity() {
    let fixture = SourceFixture::with_extra(
        "src/repeated.js",
        "100644",
        b"function same() {} function same() {}\n",
    );
    let exported = export(&fixture);
    let census = derive_source_exposure_review_census(&exported).unwrap();
    let file = census.audit().snapshots[0]
        .files
        .iter()
        .find(|f| f.repository_path == "src/repeated.js")
        .unwrap();
    assert_eq!(file.methods.len(), 2);
    assert_eq!(file.methods[0].name, file.methods[1].name);
    assert_eq!(file.methods[0].source_sha256, file.methods[1].source_sha256);
    assert_eq!(file.methods[0].start_line, file.methods[1].start_line);
    assert_ne!(
        file.methods[0].parser_unit_id,
        file.methods[1].parser_unit_id
    );
    assert_eq!(
        file.methods
            .iter()
            .map(|m| m.method_index)
            .collect::<Vec<_>>(),
        [0, 1]
    );
    let merge = census.audit().snapshots[2]
        .files
        .iter()
        .find(|f| f.repository_path == "src/repeated.js")
        .unwrap();
    assert_ne!(
        file.methods[0].parser_unit_id,
        merge.methods[0].parser_unit_id
    );
}

#[test]
fn ignored_sources_and_stub_contracts_remain_explicit() {
    let fixture = SourceFixture::with_extra(".sniffignore", "100644", b"src/*.py\n");
    let exported = export(&fixture);
    let census = derive_source_exposure_review_census(&exported).unwrap();
    assert_eq!(census.audit().source_file_count, 18);
    assert_eq!(census.audit().method_count, 18);
    for (path, bytes) in [
        ("src/interface.pyi", &b"def value() -> int: ...\n"[..]),
        ("src/constants.py", &b"VALUE = 1\n"[..]),
    ] {
        let fixture = SourceFixture::with_extra(path, "100644", bytes);
        let exported = export(&fixture);
        let census = derive_source_exposure_review_census(&exported).unwrap();
        assert_eq!(census.audit().source_file_count, 21);
        assert_eq!(census.audit().method_count, 18);
        let file = census.audit().snapshots[0]
            .files
            .iter()
            .find(|f| f.repository_path == path)
            .unwrap();
        assert!(file.methods.is_empty());
        assert_eq!(file.source_sha256, sha256(bytes));
    }
}

#[test]
fn raw_crlf_and_executable_source_bytes_remain_exact() {
    let bytes = b"package value\r\nfunc Value() int { return 1 }\r\n";
    let fixture = SourceFixture::with_mode_and_source("100755", bytes);
    let exported = export(&fixture);
    let census = derive_source_exposure_review_census(&exported).unwrap();
    let file = census
        .file_records(SourceExposureRevisionKind::Base)
        .unwrap()
        .iter()
        .find(|f| f.file_path == "src/value.go")
        .unwrap();
    assert_eq!(file.source.as_bytes(), bytes);
    assert_eq!(
        census.audit().snapshots[0].files[0].source_sha256,
        sha256(bytes)
    );
}

#[test]
fn root_drift_blocks_fresh_saved_and_borrowed_record_access() {
    let fixture = SourceFixture::new(SourceExposureGitObjectFormat::Sha1);
    let exported = export(&fixture);
    let census = derive_source_exposure_review_census(&exported).unwrap();
    let saved = census.audit().clone();
    let root = exported
        .revision_root(SourceExposureRevisionKind::Merge)
        .unwrap();
    fs::write(root.join("note.dat"), b"\0\x03").unwrap();
    assert!(derive_source_exposure_review_census(&exported).is_err());
    assert!(verify_source_exposure_review_census(&exported, &saved).is_err());
    assert!(
        census
            .file_records(SourceExposureRevisionKind::Base)
            .is_err()
    );
}

#[test]
fn pinned_read_rejects_parent_redirection_even_for_matching_bytes() {
    let fixture = SourceFixture::new(SourceExposureGitObjectFormat::Sha1);
    let exported = export(&fixture);
    let root = exported
        .revision_root(SourceExposureRevisionKind::Base)
        .unwrap();
    fs::rename(root.join("src"), root.join("original-src")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(root.join("original-src"), root.join("src")).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_dir(root.join("original-src"), root.join("src")).unwrap();
    assert!(
        exported
            .read_file(SourceExposureRevisionKind::Base, "src/value.py")
            .is_err()
    );
    assert_eq!(
        fs::read(root.join("original-src/value.py")).unwrap(),
        b"def value():\n    return 1\n"
    );
}

#[path = "benchmark_source_exposure_review_boundaries.rs"]
mod boundaries;
