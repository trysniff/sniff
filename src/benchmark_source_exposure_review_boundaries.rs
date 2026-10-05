use super::*;

#[test]
fn rehashed_saved_units_chain_counts_and_claims_never_issue_trust() {
    let fixture = SourceFixture::new(SourceExposureGitObjectFormat::Sha1);
    let exported = export(&fixture);
    let original = derive_source_exposure_review_census(&exported)
        .unwrap()
        .audit()
        .clone();
    for mutation in 0..15 {
        let mut saved = original.clone();
        match mutation {
            0 => saved.protocol_sha256 = "0".repeat(64),
            1 => saved.collection_audit_sha256 = "0".repeat(64),
            2 => saved.source_audit_sha256 = "0".repeat(64),
            3 => saved.export_audit_sha256 = "0".repeat(64),
            4 => saved.snapshots[0].files.pop().map(|_| ()).unwrap(),
            5 => saved.snapshots[0].files[0].methods[0]
                .name
                .push_str("changed"),
            6 => saved.snapshots[0].files[0].methods[0].param_count += 1,
            7 => saved.snapshots[0].files[0].methods[0].method_index += 1,
            8 => saved.method_count += 1,
            9 => saved.identity.repository_id += 1,
            10 => saved.stream_rank += 1,
            11 => saved.snapshots.reverse(),
            12 => {
                saved.compiler_context_complete = true;
                saved.candidate_admission_issued = true;
                saved.publication_qualified = true;
            }
            13 => saved.schema_version += 1,
            _ => saved.contract.push_str("-alternate"),
        }
        saved.audit_sha256.clear();
        saved.audit_sha256 = bounded_commit(&saved, MAX_AUDIT).unwrap();
        assert!(
            verify_source_exposure_review_census(&exported, &saved).is_err(),
            "mutation {mutation}"
        );
    }
    let other = SourceFixture::with_extra("config.json", "100644", b"{}");
    let other_export = export(&other);
    assert!(verify_source_exposure_review_census(&other_export, &original).is_err());
}

#[test]
fn strict_saved_storage_is_structural_and_create_new() {
    let fixture = SourceFixture::new(SourceExposureGitObjectFormat::Sha1);
    let exported = export(&fixture);
    let census = derive_source_exposure_review_census(&exported).unwrap();
    let path = fixture.collection.root.path().join("review.json");
    write_source_exposure_review_census_new(&path, census.audit()).unwrap();
    let original = fs::read(&path).unwrap();
    assert!(write_source_exposure_review_census_new(&path, census.audit()).is_err());
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(
        read_source_exposure_review_census(&path).unwrap(),
        *census.audit()
    );
    fs::write(&path, b"{\"schema_version\":1,\"schema_version\":1}").unwrap();
    assert!(read_source_exposure_review_census(&path).is_err());
    let mut value = serde_json::to_value(census.audit()).unwrap();
    value["unknown"] = true.into();
    fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
    assert!(read_source_exposure_review_census(&path).is_err());
}

#[test]
fn source_and_retained_unit_byte_limits_fail_without_truncation() {
    let fixture = SourceFixture::new(SourceExposureGitObjectFormat::Sha1);
    let exported = export(&fixture);
    let census = derive_source_exposure_review_census(&exported).unwrap();
    let size = census.audit().source_byte_count;
    assert_eq!(source_budget(&exported, size).unwrap(), size);
    assert!(source_budget(&exported, size - 1).is_err());
    let record = &census
        .file_records(SourceExposureRevisionKind::Base)
        .unwrap()[0];
    let bytes = record.methods.iter().map(|m| m.source.len() as u64).sum();
    let mut exact = bytes;
    assert_eq!(
        units(SourceExposureRevisionKind::Base, record, &mut exact)
            .unwrap()
            .len(),
        record.methods.len()
    );
    assert_eq!(exact, 0);
    let mut short = bytes - 1;
    assert!(units(SourceExposureRevisionKind::Base, record, &mut short).is_err());
}

#[test]
fn audit_digest_and_newline_are_inside_exact_bound() {
    let fixture = SourceFixture::new(SourceExposureGitObjectFormat::Sha1);
    let exported = export(&fixture);
    let census = derive_source_exposure_review_census(&exported).unwrap();
    let size = serde_json::to_vec(census.audit()).unwrap().len() as u64 + 1;
    let mut unsealed = census.audit().clone();
    unsealed.audit_sha256.clear();
    assert_eq!(
        bounded_commit(&unsealed, size).unwrap(),
        census.audit().audit_sha256
    );
    assert!(bounded_commit(&unsealed, size - 1).is_err());
}
