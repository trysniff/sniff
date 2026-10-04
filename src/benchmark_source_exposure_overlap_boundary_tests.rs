use super::*;

#[test]
fn inventory_pair_overflow_and_digest_newline_bounds_are_exact() {
    assert!(
        matching::check_inventory(matching::MAX_FILES, [matching::MAX_METHODS].into_iter()).is_ok()
    );
    assert!(matching::check_inventory(matching::MAX_FILES + 1, [0].into_iter()).is_err());
    assert!(matching::check_inventory(0, [matching::MAX_METHODS, 1].into_iter()).is_err());
    assert!(matching::check_inventory(0, [usize::MAX, 1].into_iter()).is_err());
    assert!(matching::require_capacity(matching::MAX_PAIRS - 1, 1).is_ok());
    assert!(matching::require_capacity(matching::MAX_PAIRS, 1).is_err());
    assert!(matching::require_capacity(usize::MAX, 1).is_err());
    let bytes =
        crate::benchmark::release::source_exposure_output::encode_bounded(&"value", 100).unwrap();
    assert!(bounded_commit(&"value", bytes.len() as u64 + 64).is_ok());
    assert!(bounded_commit(&"value", bytes.len() as u64 + 63).is_err());
}

#[test]
fn matching_expansion_fails_instead_of_truncating_or_deduplicating() {
    let fixture = Fixture::new(
        SourceExposureGitObjectFormat::Sha1,
        &[("other/value.rs", b"fn value() -> i32 { 1 }\n")],
    );
    let mut prior = fixture.prior.index().clone();
    prior.files = vec![prior.files[0].clone(); matching::MAX_PAIRS / 2 + 1];
    assert!(matching::derive(&fixture.candidate.audit().files, &prior).is_err());
    let mut file = fixture.candidate.audit().files[0].clone();
    file.artifact.artifact_sha256 = prior.files[0].artifact.artifact_sha256.clone();
    file.source_byte_count = prior.files[0].source_byte_count;
    file.methods = prior.files[0].methods.clone();
    prior.files.truncate(matching::MAX_PAIRS / 2);
    assert_eq!(
        matching::derive(&[file.clone()], &prior).unwrap().len(),
        matching::MAX_PAIRS
    );
    file.source_byte_count = 0;
    file.methods[0].source_byte_count = 0;
    assert!(matching::derive(&[file], &prior).unwrap().is_empty());
}

#[test]
fn strict_storage_is_create_new_and_structural_only() {
    let fixture = Fixture::new(SourceExposureGitObjectFormat::Sha1, &SOURCES);
    let audit = fixture.derive();
    let path = fixture.retained.fixture.root.path().join("overlap.json");
    write_source_exposure_retained_overlap_new(&path, &audit).unwrap();
    let saved = read_source_exposure_retained_overlap(&path).unwrap();
    assert_eq!(fixture.verify(&saved).unwrap().audit(), &audit);
    assert!(write_source_exposure_retained_overlap_new(&path, &audit).is_err());
    let bytes = fs::read(&path).unwrap();
    let mut duplicate = b"{\"schema_version\":1,".to_vec();
    duplicate.extend_from_slice(&bytes[1..]);
    fs::write(&path, duplicate).unwrap();
    assert!(read_source_exposure_retained_overlap(&path).is_err());
    let mut value = serde_json::to_value(&audit).unwrap();
    value["unknown"] = true.into();
    fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
    assert!(read_source_exposure_retained_overlap(&path).is_err());
    assert!(read_source_exposure_retained_overlap(Path::new("relative.json")).is_err());
    assert!(
        write_source_exposure_retained_overlap_new(Path::new("relative.json"), &audit).is_err()
    );
}
