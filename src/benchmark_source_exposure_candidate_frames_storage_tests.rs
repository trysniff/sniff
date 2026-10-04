use super::*;
use crate::benchmark::release::{
    bind_historical_v3_public_id_census_v2_frames, bind_source_exposure_base_frames,
};

#[test]
fn bounded_commit_reserves_the_digest_and_persisted_newline_exactly() {
    let fixture = fixture(&[], &[], false);
    let audit = fixture.bind();
    let size = serde_json::to_vec(&audit).unwrap().len() as u64 + 1;
    let mut same = audit.clone();
    commit_audit(&mut same, size).unwrap();
    assert_eq!(same, audit);
    assert_eq!(encode_bounded(&same, size).unwrap().len() as u64, size);
    assert!(commit_audit(&mut same, size - 1).is_err());
    assert!(commit_audit(&mut same, 63).is_err());
}

#[test]
fn create_new_roundtrip_is_structural_until_original_replay() {
    let fixture = fixture(&[], &[], false);
    let audit = fixture.bind();
    let path = fixture.root.path().join("saved.json");
    write_source_exposure_candidate_frames_new(&path, &audit).unwrap();
    let bytes = fs::read(&path).unwrap();
    assert_eq!(bytes.last(), Some(&b'\n'));
    assert!(write_source_exposure_candidate_frames_new(&path, &audit).is_err());
    assert_eq!(fs::read(&path).unwrap(), bytes);
    let saved = read_source_exposure_candidate_frames(&path).unwrap();
    assert_eq!(fixture.verify(&saved).unwrap().audit(), &audit);
}

#[test]
fn duplicate_unknown_mixed_and_legacy_claim_encodings_are_refused() {
    let fixture = fixture(&[], &[], false);
    let audit = fixture.bind();
    let path = fixture.root.path().join("bad.json");
    let valid = serde_json::to_string(&audit).unwrap();
    for bytes in [
        "{}".to_string(),
        format!("{{\"schema_version\":1,{}", &valid[1..]),
        format!("{{\"unknown\":true,{}", &valid[1..]),
        format!("{valid} {valid}"),
    ] {
        fs::write(&path, bytes).unwrap();
        assert!(read_source_exposure_candidate_frames(&path).is_err());
    }
    for (key, value) in [
        ("claim_kind", "historical_identity"),
        ("scope", "base_prior_exclusions_only"),
        ("historical_identity_proof", "complete"),
    ] {
        let mut changed = serde_json::to_value(&audit).unwrap();
        changed[key] = value.into();
        fs::write(&path, serde_json::to_vec(&changed).unwrap()).unwrap();
        assert!(read_source_exposure_candidate_frames(&path).is_err());
    }
    let base =
        bind_source_exposure_base_frames(&fixture.protocol, &fixture.base, &fixture.artifact())
            .unwrap();
    fs::write(&path, serde_json::to_vec(&base).unwrap()).unwrap();
    assert!(read_source_exposure_candidate_frames(&path).is_err());
    assert!(
        bind_historical_v3_public_id_census_v2_frames(
            &fixture.protocol,
            fixture.base.prior_seal(),
            &fixture.artifact(),
        )
        .is_err()
    );
}

#[test]
fn saved_io_rejects_missing_directory_oversized_and_relative_inputs() {
    let fixture = fixture(&[], &[], false);
    let path = fixture.root.path().join("oversized.json");
    fs::File::create(&path)
        .unwrap()
        .set_len(MAX_AUDIT_BYTES + 1)
        .unwrap();
    assert!(read_source_exposure_candidate_frames(&path).is_err());
    assert!(read_source_exposure_candidate_frames(fixture.root.path()).is_err());
    assert!(read_source_exposure_candidate_frames(&fixture.root.path().join("missing")).is_err());
    assert!(read_source_exposure_candidate_frames(Path::new("relative.json")).is_err());
    assert!(
        write_source_exposure_candidate_frames_new(Path::new("relative.json"), &fixture.bind())
            .is_err()
    );
    assert!(
        write_source_exposure_candidate_frames_new(
            &fixture.root.path().join("missing-parent/output.json"),
            &fixture.bind(),
        )
        .is_err()
    );
}

#[test]
fn stored_rehashed_admission_and_publication_flags_never_issue_trust() {
    let fixture = fixture(&[], &[], false);
    let mut audit = fixture.bind();
    audit.candidate_admission_issued = true;
    audit.publication_qualified = true;
    commit_audit(&mut audit, MAX_AUDIT_BYTES).unwrap();
    let path = fixture.root.path().join("asserted.json");
    write_source_exposure_candidate_frames_new(&path, &audit).unwrap();
    let saved = read_source_exposure_candidate_frames(&path).unwrap();
    assert!(fixture.verify(&saved).is_err());
}
