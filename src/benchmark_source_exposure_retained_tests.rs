use super::super::SourceExposureRetainedSourceState as State;
use super::*;
use std::fs;

#[path = "benchmark_source_exposure_retained_fixtures.rs"]
pub(crate) mod fixtures;
use fixtures::{Case, SIX_SOURCES, rehash};

#[path = "benchmark_source_exposure_retained_storage_tests.rs"]
mod storage;

pub(crate) fn exercise_verified_base(base: &VerifiedSourceExposureBaseLedger) {
    let fixture = super::super::source_exposure_observations::tests::fixture();
    let ledger =
        super::super::derive_source_exposure_observation_ledger(base, &fixture.inputs(), None)
            .unwrap();
    let observations = super::super::verify_source_exposure_observation_ledger(
        base,
        &fixture.inputs(),
        None,
        &ledger,
    )
    .unwrap();
    let catalog = super::super::SourceExposureRetainedFileCatalog {
        schema_version: 1,
        contract: CATALOG_CONTRACT.into(),
        observation_ledger_sha256: ledger.ledger_sha256,
        files: vec![super::super::SourceExposureRetainedFileDescriptor {
            observation_index: 1,
            retained_blob_index: 0,
            repository_path: "src/synthetic.rs".into(),
        }],
    };
    let bytes = serde_json::to_vec(&catalog).unwrap();
    fs::write(fixture.root.path().join("files.json"), &bytes).unwrap();
    let hash = sha256(&bytes);
    let inputs = SourceExposureRetainedSourceInputs {
        artifact_root: fixture.root.path(),
        file_catalog_artifact_path: "files.json",
        file_catalog_sha256: &hash,
    };
    let index = derive_source_exposure_retained_index(base, &observations, &inputs).unwrap();
    let path = fixture.root.path().join("retained-index.json");
    write_source_exposure_retained_index_new(&path, &index).unwrap();
    let saved = read_source_exposure_retained_index(&path).unwrap();
    let verified =
        verify_source_exposure_retained_index(base, &observations, &inputs, &saved).unwrap();
    assert_eq!(verified.index(), &index);
    assert_eq!(index.prior_memberships, base.ledger().prior_memberships);
    for method in &base.ledger().excluded_pilot_method_ids {
        assert!(index.excluded_method_ids.contains(method));
    }
    assert_eq!(
        index.observations[0].record.retained_source_state,
        State::Unavailable
    );
    assert_eq!(index.files[0].methods.len(), 1);
    assert!(!index.candidate_admission_qualified && !index.publication_qualified);
    let mut changed = saved;
    changed.files[0].methods.clear();
    rehash(&mut changed);
    assert!(verify_source_exposure_retained_index(base, &observations, &inputs, &changed).is_err());
}

#[test]
fn six_language_original_bytes_replay_file_and_method_fingerprints() {
    let mut case = Case::new();
    case.set_sources(&SIX_SOURCES);
    let index = case.derive();
    case.verify(&index).unwrap();
    assert_eq!(index.files.len(), 6);
    for (ordinal, (file, (path, source))) in index.files.iter().zip(SIX_SOURCES).enumerate() {
        assert_eq!(file.descriptor.observation_index, 1);
        assert_eq!(file.descriptor.retained_blob_index, ordinal);
        assert_eq!(file.artifact.artifact_sha256, sha256(source));
        assert_eq!(file.source_byte_count, source.len());
        assert_eq!(file.methods.len(), 1, "{path}");
        let parsed = crate::parser::parse_source_checked(path, source).unwrap();
        assert_eq!(file.language, parsed.language);
        assert_eq!(file.methods[0].method_index, 0);
        assert_eq!(file.methods[0].name, "check");
        assert_eq!(
            file.methods[0].source_sha256,
            sha256(parsed.methods[0].source.as_bytes())
        );
        assert_eq!(
            file.methods[0].source_byte_count,
            parsed.methods[0].source.len()
        );
        assert_eq!(file.methods[0].start_line, parsed.methods[0].start_line);
        assert_eq!(file.methods[0].end_line, parsed.methods[0].end_line);
    }
}

#[test]
fn all_exclusions_unknown_content_and_partial_transfers_remain_explicit() {
    let case = Case::new();
    let index = case.derive();
    assert_eq!(
        index.prior_memberships,
        case.base.ledger().prior_memberships
    );
    assert_eq!(index.observations, case.observations.ledger().observations);
    assert_eq!(
        index.excluded_repositories,
        case.observations.ledger().excluded_repositories
    );
    assert_eq!(
        index.excluded_method_ids,
        case.observations.ledger().excluded_method_ids
    );
    assert_eq!(index.observations[0].record.observed_at_utc, None);
    assert_eq!(
        index.observations[0].record.retained_source_state,
        State::Unavailable
    );
    assert_eq!(index.cutoff_utc, "2026-08-07T20:46:11Z");
    assert_eq!(
        index.exposure_knowledge,
        SourceExposureKnowledge::IncompleteKnownExposureOnly
    );
    assert_eq!(
        index.historical_identity_proof,
        SourceExposureHistoricalProof::NotIssued
    );
    assert!(!index.candidate_admission_qualified && !index.publication_qualified);
}

#[test]
fn catalog_omissions_duplicates_reordering_and_invented_coordinates_fail() {
    for mode in 0..7 {
        let mut case = Case::new();
        case.set_sources(&SIX_SOURCES);
        match mode {
            0 => {
                case.catalog.files.pop();
            }
            1 => case.catalog.files.push(case.catalog.files[0].clone()),
            2 => case.catalog.files.swap(0, 1),
            3 => case.catalog.files[0].observation_index = 0,
            4 => case.catalog.files[0].retained_blob_index = usize::MAX,
            5 => {
                case.catalog.files[1].repository_path =
                    case.catalog.files[0].repository_path.clone()
            }
            _ => case.catalog.files.clear(),
        }
        case.rewrite_catalog();
        assert!(
            derive_source_exposure_retained_index(&case.base, &case.observations, &case.inputs(),)
                .is_err(),
            "mutation {mode}"
        );
    }
}

#[test]
fn missing_changed_and_empty_original_bytes_never_replay() {
    for path in ["files.json", "source.rs"] {
        for mode in 0..3 {
            let case = Case::new();
            let index = case.derive();
            let path = case.fixture.root.path().join(path);
            match mode {
                0 => fs::remove_file(path).unwrap(),
                1 => fs::write(path, b"changed").unwrap(),
                _ => fs::write(path, b"").unwrap(),
            }
            assert!(case.verify(&index).is_err());
        }
    }
}

#[test]
fn catalog_contract_base_and_observation_commitments_cannot_be_substituted() {
    for mode in 0..3 {
        let mut case = Case::new();
        match mode {
            0 => case.catalog.schema_version = 99,
            1 => case.catalog.contract = "historical-source-proof".into(),
            _ => case.catalog.observation_ledger_sha256 = "a".repeat(64),
        }
        case.rewrite_catalog();
        assert!(
            derive_source_exposure_retained_index(&case.base, &case.observations, &case.inputs(),)
                .is_err()
        );
    }
    let case = Case::new();
    let mut prior = super::super::history_v3_source_binding::tests::prior_identity_seal();
    prior.inputs[0].artifact_sha256 = "e".repeat(64);
    let prior = super::super::prepare_historical_v3_prior_identity_seal(prior.inputs).unwrap();
    let other = super::super::source_exposure::synthetic_verified_base(prior);
    assert!(
        derive_source_exposure_retained_index(&other, &case.observations, &case.inputs()).is_err()
    );
}

#[test]
fn unsupported_invalid_utf8_and_syntax_have_no_empty_index_fallback() {
    for (path, bytes) in [
        ("capture.zip", b"archive content".as_slice()),
        ("capture.py", b"\xff\xfe".as_slice()),
        ("capture.py", b"def broken(".as_slice()),
        ("capture.js", b"function broken(".as_slice()),
        ("capture.ts", b"function broken(".as_slice()),
        ("capture.rs", b"fn broken(".as_slice()),
        ("capture.go", b"package x\nfunc broken(".as_slice()),
        ("capture.kt", b"fun broken(".as_slice()),
    ] {
        let mut case = Case::new();
        case.set_sources(&[(path, bytes)]);
        assert!(
            derive_source_exposure_retained_index(&case.base, &case.observations, &case.inputs(),)
                .is_err(),
            "{path}"
        );
    }
}

#[test]
fn no_methods_or_no_available_blobs_do_not_mean_no_exposure() {
    let mut case = Case::new();
    case.set_sources(&[("comments.rs", b"// retained source, no callable methods\n")]);
    let index = case.derive();
    case.verify(&index).unwrap();
    assert_eq!(index.files.len(), 1);
    assert!(index.files[0].methods.is_empty());
    assert!(!index.publication_qualified);
    case.fixture.records[1].retained_source_blobs.clear();
    case.fixture.records[1].retained_source_state = State::Unavailable;
    case.catalog.files.clear();
    case.replay_observations();
    let index = case.derive();
    case.verify(&index).unwrap();
    assert!(index.files.is_empty());
    assert!(
        index
            .excluded_repositories
            .contains(&"observed/reviewed".into())
    );
    assert_eq!(index.observations.len(), 2);
    assert!(!index.candidate_admission_qualified && !index.publication_qualified);
}

#[test]
fn repeated_content_preserves_each_original_observation_occurrence() {
    let mut case = Case::new();
    case.fixture.records[0].retained_source_blobs =
        case.fixture.records[1].retained_source_blobs.clone();
    case.fixture.records[0].retained_source_state = State::Available;
    let mut first = case.catalog.files[0].clone();
    first.observation_index = 0;
    case.catalog.files.insert(0, first);
    case.replay_observations();
    let index = case.derive();
    case.verify(&index).unwrap();
    assert_eq!(index.files.len(), 2);
    assert_eq!(index.files[0].artifact, index.files[1].artifact);
    assert_eq!(index.files[0].descriptor.observation_index, 0);
    assert_eq!(index.files[1].descriptor.observation_index, 1);
    assert_ne!(
        index.files[0].repository_name,
        index.files[1].repository_name
    );
    assert_eq!(index.observations[0].record.observed_at_utc, None);
}

#[test]
fn rehashed_saved_index_mutations_never_issue_verified_capabilities() {
    let case = Case::new();
    let original = case.derive();
    for mode in 0..15 {
        let mut index = original.clone();
        match mode {
            0 => index.cutoff_utc = "2026-08-08T00:00:00Z".into(),
            1 => index.publication_qualified = true,
            2 => index.candidate_admission_qualified = true,
            3 => index.excluded_method_ids.clear(),
            4 => index.excluded_repositories.clear(),
            5 => index.prior_memberships.clear(),
            6 => {
                index.observations.remove(0);
            }
            7 => index.files.clear(),
            8 => index.files[0].methods.clear(),
            9 => index.files[0].methods[0].source_sha256 = "a".repeat(64),
            10 => index.files[0].methods[0].start_line += 1,
            11 => index.files[0].source_byte_count += 1,
            12 => index.files[0].repository_name = "asserted/identity".into(),
            13 => index.files[0].artifact.artifact_sha256 = "a".repeat(64),
            _ => index.file_catalog_sha256 = "a".repeat(64),
        };
        rehash(&mut index);
        assert!(case.verify(&index).is_err(), "mutation {mode}");
    }
}

#[test]
fn method_count_bound_is_exact_and_never_truncates_original_methods() {
    let mut case = Case::new();
    let exact = "function check() {}\n".repeat(MAX_METHODS_PER_FILE);
    case.set_sources(&[("many.js", exact.as_bytes())]);
    let index = case.derive();
    assert_eq!(index.files[0].methods.len(), MAX_METHODS_PER_FILE);
    let excess = format!("{exact}function extra() {{}}\n");
    case.set_sources(&[("many.js", excess.as_bytes())]);
    assert!(
        derive_source_exposure_retained_index(&case.base, &case.observations, &case.inputs(),)
            .unwrap_err()
            .contains("method-count bound")
    );
}

#[test]
fn all_six_language_extractors_enforce_limits_without_changing_unbounded_results() {
    for (path, source) in SIX_SOURCES {
        let unlimited = crate::parser::parse_source_checked(path, source).unwrap();
        let exact = crate::parser::parse_source_checked_with_method_limit(path, source, 1).unwrap();
        assert_eq!(
            serde_json::to_value(&exact).unwrap(),
            serde_json::to_value(&unlimited).unwrap()
        );
        let error =
            crate::parser::parse_source_checked_with_method_limit(path, source, 0).unwrap_err();
        assert!(error.contains("method-count bound"), "{path}: {error}");
    }
}

#[test]
fn nested_callable_budgets_fail_instead_of_issuing_partial_censuses() {
    for (path, source) in [
        (
            "nested.py",
            b"def outer():\n    def inner():\n        return 1\n    return inner()\n".as_slice(),
        ),
        (
            "nested.js",
            b"function outer(){ function inner(){ return 1; } return inner(); }".as_slice(),
        ),
        (
            "nested.ts",
            b"function outer(){ const inner = () => 1; return inner(); }".as_slice(),
        ),
        (
            "nested.rs",
            b"fn outer() { fn inner() {} inner(); }".as_slice(),
        ),
        (
            "nested.kt",
            b"fun outer(): Int { fun inner(): Int { return 1 }; return inner() }".as_slice(),
        ),
    ] {
        assert!(
            crate::parser::parse_source_checked_with_method_limit(path, source, 2)
                .unwrap()
                .methods
                .len()
                >= 2,
            "{path}"
        );
        assert!(
            crate::parser::parse_source_checked_with_method_limit(path, source, 1)
                .unwrap_err()
                .contains("method-count bound"),
            "{path}"
        );
    }
}

#[test]
fn versioned_python_ast_census_includes_nested_async_without_rewriting_legacy_seals() {
    let source =
        b"async def outer():\n    async def inner():\n        return 1\n    return await inner()\n";
    let legacy = crate::parser::parse_source_checked("nested.py", source).unwrap();
    assert_eq!(legacy.methods.len(), 1);
    let bounded =
        crate::parser::parse_source_checked_with_method_limit("nested.py", source, 2).unwrap();
    assert_eq!(bounded.methods.len(), 2);
    assert_eq!(bounded.methods[1].name, "inner");
    assert_eq!(
        (bounded.methods[1].start_line, bounded.methods[1].end_line),
        (2, 3)
    );
    assert_eq!(
        bounded.methods[1].source.as_bytes(),
        b"    async def inner():\n        return 1\n"
    );
    let mut case = Case::new();
    case.set_sources(&[("nested.py", source)]);
    let index = case.derive();
    assert_eq!(
        index.parser_recipe,
        super::super::SourceExposureRetainedParserRecipe::CheckedBoundedMethodsV1
    );
    assert_eq!(index.files[0].methods.len(), 2);
    case.verify(&index).unwrap();
}
