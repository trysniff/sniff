use super::*;
use crate::benchmark::release::SourceExposureGitObjectFormat;
use crate::benchmark::release::source_exposure_source::fixtures::SourceFixture;

fn entry(path: &str) -> SourceExposureGitTreeEntry {
    SourceExposureGitTreeEntry {
        mode: "100644".into(),
        kind: "blob".into(),
        oid: "a".repeat(40),
        repository_path: path.into(),
    }
}

#[test]
fn portable_casefold_prefix_and_unsupported_entries_fail_before_writes() {
    for entries in [
        vec![entry("A/value"), entry("a/other")],
        vec![entry("file"), entry("file/child")],
        vec![entry("file"), entry("file")],
        vec![entry("../escape")],
        vec![entry("NUL.txt")],
        vec![entry("data\\file")],
    ] {
        assert!(require_paths(&entries).is_err());
    }
    let mut link = entry("opaque.link");
    link.mode = "120000".into();
    assert!(require_paths(&[link]).is_err());
    assert!(require_paths(&[entry("src/one"), entry("src/two")]).is_ok());
}

#[test]
fn tree_and_export_byte_bounds_fail_instead_of_truncating() {
    assert!(require_paths(&vec![entry("x"); io::MAX_TREE_ENTRIES + 1]).is_err());
    let fixture = SourceFixture::new(SourceExposureGitObjectFormat::Sha1);
    let mut source = fixture.derive().unwrap();
    let blob = source.catalog.snapshots[0].entries[0].oid.clone();
    source
        .objects
        .iter_mut()
        .find(|receipt| receipt.object.oid == blob)
        .unwrap()
        .original_byte_count = io::MAX_OBJECT as usize + 1;
    assert!(plan(&source).is_err());
    // Exercise cumulative multiplicity, not only per-object bounds.
    let mut source = fixture.derive().unwrap();
    for receipt in &mut source.objects {
        receipt.original_byte_count = io::MAX_OBJECT as usize;
    }
    source.catalog.snapshots[0].entries = (0..49)
        .map(|index| {
            let mut entry = entry(&format!("file{index}"));
            entry.oid = blob.clone();
            entry
        })
        .collect();
    assert!(plan(&source).unwrap_err().contains("aggregate"));
}

#[test]
fn audit_digest_and_newline_limit_is_reserved() {
    let fixture = SourceFixture::new(SourceExposureGitObjectFormat::Sha1);
    let exported = super::super::tests::export(&fixture);
    let audit = exported.audit();
    let size = serde_json::to_vec(audit).unwrap().len() as u64 + 1;
    let mut unsealed = audit.clone();
    unsealed.audit_sha256.clear();
    assert_eq!(
        super::super::bounded_commit(&unsealed, size).unwrap(),
        audit.audit_sha256
    );
    assert!(super::super::bounded_commit(&unsealed, size - 1).is_err());
}

#[test]
fn replacement_race_rejects_non_regular_files_without_blocking() {
    use crate::benchmark::release::source_seal::artifact_io::open_plain_file_after_inspection_for_test;
    use cap_std::ambient_authority;
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("original");
    std::fs::write(&path, b"x").unwrap();
    let directory = Dir::open_ambient_dir(root.path(), ambient_authority()).unwrap();
    let started = std::time::Instant::now();
    let result = open_plain_file_after_inspection_for_test(
        &directory,
        Path::new("original"),
        1,
        "export race",
        || {
            std::fs::remove_file(&path).unwrap();
            #[cfg(unix)]
            {
                let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
                // The NUL-terminated path remains live for the native FIFO creation.
                assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
            }
            #[cfg(windows)]
            std::fs::create_dir(&path).unwrap();
        },
    );
    assert!(result.is_err());
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}
