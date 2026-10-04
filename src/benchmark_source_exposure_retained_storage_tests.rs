use super::super::super::source_exposure_output::encode_bounded;
use super::*;

#[test]
fn structural_roundtrip_is_create_new_and_requires_independent_original_replay() {
    let case = Case::new();
    let index = case.derive();
    let path = case.fixture.root.path().join("saved-index.json");
    write_source_exposure_retained_index_new(&path, &index).unwrap();
    let saved = read_source_exposure_retained_index(&path).unwrap();
    case.verify(&saved).unwrap();
    assert!(write_source_exposure_retained_index_new(&path, &index).is_err());
    let mut changed = saved;
    changed.publication_qualified = true;
    rehash(&mut changed);
    let other = case.fixture.root.path().join("asserted.json");
    write_source_exposure_retained_index_new(&other, &changed).unwrap();
    assert!(
        case.verify(&read_source_exposure_retained_index(&other).unwrap())
            .is_err()
    );
    fs::write(
        case.fixture.root.path().join("source.rs"),
        b"fn changed() {}",
    )
    .unwrap();
    assert!(case.verify(&index).is_err());
}

#[test]
fn strict_json_rejects_duplicate_unknown_and_mixed_claim_fields() {
    let case = Case::new();
    let index = case.derive();
    let path = case.fixture.root.path().join("saved.json");
    for bytes in [b"{} {}".as_slice(), b"{\"x\":1,\"x\":2}".as_slice()] {
        fs::write(&path, bytes).unwrap();
        assert!(read_source_exposure_retained_index(&path).is_err());
    }
    for (field, value) in [
        ("unknown", serde_json::json!(true)),
        (
            "claim_kind",
            serde_json::json!("historical_identity_disjointness"),
        ),
        ("scope", serde_json::json!("complete_exposure")),
        ("match_rule", serde_json::json!("semantic_equivalence")),
        ("parser_recipe", serde_json::json!("legacy_unbounded")),
        ("historical_identity_proof", serde_json::json!("issued")),
    ] {
        let mut value_index = serde_json::to_value(&index).unwrap();
        value_index[field] = value;
        fs::write(&path, serde_json::to_vec(&value_index).unwrap()).unwrap();
        assert!(read_source_exposure_retained_index(&path).is_err());
    }
    let mut catalog = serde_json::to_value(&case.catalog).unwrap();
    catalog["files"][0]["artifact_sha256"] = serde_json::json!("a".repeat(64));
    assert!(
        parse::<SourceExposureRetainedFileCatalog>(&serde_json::to_vec(&catalog).unwrap()).is_err()
    );
}

#[test]
fn confined_paths_invalid_hashes_relative_roots_and_saved_paths_fail() {
    for path in [
        "../lib.rs",
        "C:/lib.rs",
        "src\\lib.rs",
        "src/con.rs",
        "src/lib.rs:stream",
    ] {
        let mut case = Case::new();
        case.catalog.files[0].repository_path = path.into();
        case.rewrite_catalog();
        assert!(
            derive_source_exposure_retained_index(&case.base, &case.observations, &case.inputs(),)
                .is_err()
        );
    }
    let case = Case::new();
    for (root, path, hash) in [
        (Path::new("."), "files.json", case.hash.as_str()),
        (
            case.fixture.root.path(),
            "../files.json",
            case.hash.as_str(),
        ),
        (case.fixture.root.path(), "files.json", "invalid"),
    ] {
        let inputs = SourceExposureRetainedSourceInputs {
            artifact_root: root,
            file_catalog_artifact_path: path,
            file_catalog_sha256: hash,
        };
        assert!(
            derive_source_exposure_retained_index(&case.base, &case.observations, &inputs).is_err()
        );
    }
    assert!(read_source_exposure_retained_index(Path::new("saved.json")).is_err());
    assert!(
        write_source_exposure_retained_index_new(Path::new("saved.json"), &case.derive()).is_err()
    );
}

#[test]
fn replay_byte_budget_and_output_digest_newline_bounds_are_exact() {
    let case = Case::new();
    let artifact = &case.fixture.records[1].retained_source_blobs[0];
    let len = fs::metadata(case.fixture.root.path().join(&artifact.artifact_path))
        .unwrap()
        .len();
    let mut remaining = len;
    read_committed(case.fixture.root.path(), artifact, len, &mut remaining).unwrap();
    assert_eq!(remaining, 0);
    assert!(read_committed(case.fixture.root.path(), artifact, len, &mut remaining).is_err());
    let mut remaining = len - 1;
    assert!(read_committed(case.fixture.root.path(), artifact, len, &mut remaining).is_err());
    let mut index = case.derive();
    index.index_sha256.clear();
    let exact = serde_json::to_vec(&index).unwrap().len() as u64 + 65;
    assert!(bounded_commit(&index, exact - 1).is_err());
    index.index_sha256 = bounded_commit(&index, exact).unwrap();
    assert_eq!(encode_bounded(&index, exact).unwrap().len() as u64, exact);
    assert!(encode_bounded(&index, exact - 1).is_err());
}
