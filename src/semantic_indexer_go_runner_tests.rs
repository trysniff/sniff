use super::*;
use crate::semantic_index::{
    QualifiedSemanticIndex, RepositoryPath, SEMANTIC_INDEX_FORMAT_VERSION, SemanticIndexProvenance,
    SemanticIndexSet, SemanticIndexerCompilerQuery, SemanticIndexerContribution,
    SemanticIndexerVariantPlan, SemanticRelationshipKind, SemanticResolution, SemanticSymbolId,
    SemanticVariantId,
};
use crate::semantic_indexer_installation::SemanticIndexerStore;

fn write_go_file(root: &Path, relative: &str, source: &str) -> FileRecord {
    let path = root.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, source).unwrap();
    FileRecord {
        file_path: path.to_string_lossy().into_owned(),
        source: source.to_string(),
        language: "go".to_string(),
        methods: Vec::new(),
    }
}

fn symbol_id(index: &SemanticIndex, display_name: &str) -> SemanticSymbolId {
    let matches = index
        .symbols
        .values()
        .filter(|symbol| symbol.display_name.as_deref() == Some(display_name))
        .map(|symbol| symbol.id.clone())
        .collect::<Vec<_>>();
    assert_eq!(
        matches.len(),
        1,
        "expected exactly one compiler symbol named {display_name}: {matches:?}"
    );
    matches.into_iter().next().unwrap()
}

fn digest(character: char) -> String {
    character.to_string().repeat(64)
}

#[test]
fn discovery_commitment_rejects_compiler_substitution_between_stages() {
    require_discovery_commitment("compiler runtime", &digest('a'), &digest('a')).unwrap();
    assert!(
        require_discovery_commitment("compiler runtime", &digest('a'), &digest('b'))
            .unwrap_err()
            .contains("changed between project discovery")
    );
}

#[test]
fn sdk_binding_cannot_be_omitted_from_normal_or_mixed_worlds() {
    let legacy = variant_plan("legacy", &["main.go"], &[]);
    assert_eq!(
        discovered_sdk_sha256(std::slice::from_ref(&legacy)).unwrap(),
        None
    );
    let mut normal = legacy.clone();
    normal
        .dimensions
        .insert("project_model_census_sha256".to_string(), digest('a'));
    assert!(discovered_sdk_sha256(std::slice::from_ref(&normal)).is_err());
    normal
        .dimensions
        .insert("compiler_sdk_sha256".to_string(), digest('b'));
    assert_eq!(
        discovered_sdk_sha256(std::slice::from_ref(&normal)).unwrap(),
        Some(digest('b').as_str())
    );
    assert!(discovered_sdk_sha256(&[normal.clone(), legacy]).is_err());
    let mut changed = normal.clone();
    changed
        .dimensions
        .insert("compiler_sdk_sha256".to_string(), digest('c'));
    assert!(discovered_sdk_sha256(&[normal.clone(), changed]).is_err());
    normal
        .dimensions
        .insert("compiler_sdk_sha256".to_string(), "unknown".to_string());
    assert!(
        discovered_sdk_sha256(&[normal])
            .unwrap_err()
            .contains("invalid")
    );
}

#[test]
fn qualified_normal_world_rejects_unparsed_neighbor_source_mutation() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("go.mod"),
        "module example.test/model\ngo 1.23\n",
    )
    .unwrap();
    let file = write_go_file(
        root.path(),
        "main.go",
        "package model\nfunc value() int { return 1 }\n",
    );
    write_go_file(
        root.path(),
        "neighbor.go",
        "package model\nfunc neighbor() int { return 2 }\n",
    );
    let expected = repository_snapshot::repository_content_digest(root.path()).unwrap();
    let stage = tempfile::tempdir().unwrap();
    let execution = stage.path().join("snapshot");
    repository_snapshot::stage_repository_snapshot(root.path(), &execution).unwrap();
    let recovery = recovery::SemanticIndexerRecoveryGuard::begin(root.path()).unwrap();
    let installed = InstalledIndexer {
        root: root.path().to_path_buf(),
        entrypoint: root.path().join("unused-indexer"),
        tree_sha256: digest('a'),
    };
    let files = [file];
    let inputs = GoIndexerRunInputs {
        spec: pinned_indexer(SemanticIndexerKind::Go).unwrap(),
        root: root.path(),
        installed: &installed,
        files: &files,
        required_documents: &files,
        recovery: &recovery,
        repository_content_sha256: &expected,
        progress_root: None,
    };
    let mut plan = variant_plan("normal", &["main.go"], &[]);
    plan.dimensions
        .insert("source_snapshot_sha256".to_string(), expected.clone());
    verify_discovered_world_inputs(&inputs, &execution, &plan).unwrap();
    let mut sibling = variant_plan("sibling", &["main.go"], &[]);
    sibling
        .dimensions
        .insert("source_snapshot_sha256".to_string(), expected.clone());
    let terminal_plans = [plan.clone(), sibling.clone()];
    verify_discovered_world_boundary(&inputs, &execution, &terminal_plans).unwrap();
    sibling
        .dimensions
        .insert("source_snapshot_sha256".to_string(), digest('b'));
    let conflict = verify_discovered_world_boundary(&inputs, &execution, &[plan.clone(), sibling])
        .unwrap_err();
    assert_eq!(
        conflict.phase,
        SemanticIndexerRunPhase::IntegrityVerification
    );
    assert!(conflict.detail.contains("source snapshot"));

    fs::write(
        execution.join("neighbor.go"),
        "package model\nfunc neighbor() int { return 3 }\n",
    )
    .unwrap();
    let changed =
        verify_discovered_world_boundary(&inputs, &execution, &terminal_plans).unwrap_err();
    assert_eq!(
        changed.phase,
        SemanticIndexerRunPhase::IntegrityVerification
    );
    assert!(changed.detail.contains("source snapshot"));
    let compiler_failure = indexer_failure(
        inputs.spec,
        SemanticIndexerRunFailureKind::IncompleteOutput,
        SemanticIndexerRunPhase::OutputValidation,
        "injected failed compiler world".to_string(),
    );
    let failure =
        verify_discovered_world_result::<()>(&inputs, &execution, &plan, Err(compiler_failure))
            .unwrap_err();
    assert_eq!(
        failure.phase,
        SemanticIndexerRunPhase::IntegrityVerification
    );
    assert!(failure.detail.contains("source snapshot"));
    assert!(failure.detail.contains("injected failed compiler world"));
    recovery.finish().unwrap();
}

#[test]
fn go_assembly_checkpoints_only_at_document_and_world_boundaries() {
    let checkpoints = (1..=15)
        .filter(|completed| should_publish_go_assembly(*completed, 5, 15))
        .collect::<Vec<_>>();
    assert_eq!(checkpoints, vec![5, 15]);
    assert!(should_publish_go_assembly(5, 5, 5));
}

#[test]
fn normal_dependency_binding_cannot_be_missing_mixed_or_inconsistent() {
    let mut normal = variant_plan("normal", &["main.go"], &[]);
    normal
        .dimensions
        .insert("project_model_census_sha256".to_string(), digest('a'));
    assert!(
        discovered_bound_input_sha256(
            std::slice::from_ref(&normal),
            "compiler_dependencies_sha256"
        )
        .is_err()
    );
    normal
        .dimensions
        .insert("compiler_dependencies_sha256".to_string(), digest('b'));
    assert_eq!(
        discovered_bound_input_sha256(
            std::slice::from_ref(&normal),
            "compiler_dependencies_sha256"
        )
        .unwrap(),
        Some(digest('b').as_str())
    );
    let legacy = variant_plan("legacy", &["main.go"], &[]);
    assert!(
        discovered_bound_input_sha256(&[normal.clone(), legacy], "compiler_dependencies_sha256")
            .is_err()
    );
    let mut changed = normal.clone();
    changed
        .dimensions
        .insert("compiler_dependencies_sha256".to_string(), digest('c'));
    assert!(
        discovered_bound_input_sha256(&[normal, changed], "compiler_dependencies_sha256").is_err()
    );
}

#[test]
fn batch_dependency_observer_rejects_drift_even_with_a_compiler_failure() {
    let root = tempfile::tempdir().unwrap();
    let stage = tempfile::tempdir().unwrap();
    super::super::go_dependencies::prepare_root(stage.path()).unwrap();
    let path = go_module_cache_root(stage.path()).join("dependency.go");
    fs::write(&path, "package original").unwrap();
    let expected = super::super::go_dependencies::identity_sha256(stage.path()).unwrap();
    let spec = pinned_indexer(SemanticIndexerKind::Go).unwrap();
    let installed = InstalledIndexer {
        root: root.path().to_path_buf(),
        entrypoint: root.path().join("unused"),
        tree_sha256: digest('a'),
    };
    let recovery = recovery::SemanticIndexerRecoveryGuard::begin(root.path()).unwrap();
    let inputs = GoIndexerRunInputs {
        spec,
        root: root.path(),
        installed: &installed,
        files: &[],
        required_documents: &[],
        recovery: &recovery,
        repository_content_sha256: &digest('b'),
        progress_root: None,
    };
    let mut plan = variant_plan("dependency-drift", &["main.go"], &[]);
    plan.dimensions
        .insert("compiler_dependencies_sha256".to_string(), expected);
    verify_discovered_dependency_inputs(&inputs, stage.path(), std::slice::from_ref(&plan))
        .unwrap();
    fs::write(path, "package mutation").unwrap();
    let compiler_failure = indexer_failure(
        spec,
        SemanticIndexerRunFailureKind::IncompleteOutput,
        SemanticIndexerRunPhase::OutputValidation,
        "injected compiler failure",
    );
    let failure = combine_typed_run_and_integrity::<()>(
        Err(compiler_failure),
        verify_discovered_dependency_inputs(&inputs, stage.path(), &[plan]),
    )
    .unwrap_err();
    assert_eq!(
        failure.phase,
        SemanticIndexerRunPhase::IntegrityVerification
    );
    assert!(failure.detail.contains("dependency inputs"));
    assert!(failure.detail.contains("injected compiler failure"));
    recovery.finish().unwrap();
}

#[test]
fn normal_dependency_scope_requires_every_owned_manifest_in_discovery_order() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("go.mod"),
        "module example.test/main\ngo 1.23\n",
    )
    .unwrap();
    fs::create_dir(root.path().join("a")).unwrap();
    fs::write(
        root.path().join("a/go.mod"),
        "module example.test/a\ngo 1.23\n",
    )
    .unwrap();
    let spec = pinned_indexer(SemanticIndexerKind::Go).unwrap();
    let mut plan = variant_plan("scope", &["main.go"], &[]);
    plan.dimensions
        .insert("compiler_dependencies_sha256".to_string(), digest('a'));
    assert!(dependency_module_roots(spec, root.path(), std::slice::from_ref(&plan)).is_err());
    plan.dimensions.insert(
        "compiler_dependency_projects".to_string(),
        r#"["a/go.mod","go.mod"]"#.to_string(),
    );
    assert_eq!(
        dependency_module_roots(spec, root.path(), std::slice::from_ref(&plan)).unwrap(),
        vec!["a", "."]
    );
    for invalid in [
        r#"["go.mod"]"#,
        r#"["go.mod","a/go.mod"]"#,
        r#"["../go.mod","go.mod"]"#,
        r#"["a/go.mod","go.mod","go.mod"]"#,
        "{",
        "null",
    ] {
        plan.dimensions.insert(
            "compiler_dependency_projects".to_string(),
            invalid.to_string(),
        );
        assert!(
            dependency_module_roots(spec, root.path(), std::slice::from_ref(&plan)).is_err(),
            "{invalid}"
        );
    }
}

#[tokio::test]
#[ignore = "requires Go and the installed pinned Go semantic indexer"]
async fn qualified_world_observer_rejects_substituted_runtime_image() {
    let root = tempfile::tempdir().unwrap();
    let file = write_go_file(root.path(), "main.go", "package main\nfunc main() {}\n");
    let files = [file];
    let expected = repository_snapshot::repository_content_digest(root.path()).unwrap();
    let spec = pinned_indexer(SemanticIndexerKind::Go).unwrap();
    let verified = SemanticIndexerStore::for_user()
        .unwrap()
        .verify(spec)
        .unwrap();
    let runtime_copy = tempfile::tempdir().unwrap();
    let bin = runtime_copy.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let entrypoint = bin.join(verified.entrypoint.file_name().unwrap());
    fs::copy(&verified.entrypoint, &entrypoint).unwrap();
    #[cfg(windows)]
    fs::copy(verified.root.join("bin/go.exe"), bin.join("go.exe")).unwrap();
    let installed = InstalledIndexer {
        root: runtime_copy.path().to_path_buf(),
        entrypoint: entrypoint.clone(),
        tree_sha256: verified.tree_sha256,
    };
    let recovery = recovery::SemanticIndexerRecoveryGuard::begin(root.path()).unwrap();
    let inputs = GoIndexerRunInputs {
        spec,
        root: root.path(),
        installed: &installed,
        files: &files,
        required_documents: &files,
        recovery: &recovery,
        repository_content_sha256: &expected,
        progress_root: None,
    };
    let mut plan = variant_plan("runtime-substitution", &["main.go"], &[]);
    plan.dimensions.insert(
        "compiler_runtime_sha256".to_string(),
        runtime_identity_sha256(spec, root.path(), &installed).unwrap(),
    );
    verify_discovered_world_inputs(&inputs, root.path(), &plan).unwrap();
    // Only the disposable copy changes; no shared provider files are modified.
    let mut bytes = fs::read(&entrypoint).unwrap();
    bytes.push(0);
    fs::write(&entrypoint, bytes).unwrap();
    let failure = verify_discovered_world_result(&inputs, root.path(), &plan, Ok(())).unwrap_err();
    assert_eq!(
        failure.phase,
        SemanticIndexerRunPhase::IntegrityVerification
    );
    assert!(failure.detail.contains("compiler runtime changed"));
    recovery.finish().unwrap();
}

fn empty_index(root: &Path) -> SemanticIndex {
    SemanticIndex {
        format_version: SEMANTIC_INDEX_FORMAT_VERSION,
        repository_root: strip_windows_verbatim_prefix(fs::canonicalize(root).unwrap())
            .to_string_lossy()
            .into_owned(),
        provenance: SemanticIndexProvenance {
            format: "scip".to_string(),
            tool_name: "scip-go".to_string(),
            tool_version: Some("test".to_string()),
            arguments: Vec::new(),
            source_text_encoding: None,
            invocations: Vec::new(),
            diagnostics: Vec::new(),
        },
        variant: crate::semantic_index::SemanticIndexVariant::Unqualified,
        documents: BTreeMap::new(),
        symbols: BTreeMap::new(),
        relationships: BTreeSet::new(),
        imports: BTreeSet::new(),
        calls: BTreeSet::new(),
        test_relationships: BTreeSet::new(),
        unresolved_edges: BTreeSet::new(),
    }
}

fn variant_plan(
    identity: &str,
    selected_documents: &[&str],
    ignored_documents: &[&str],
) -> SemanticIndexerVariantPlan {
    SemanticIndexerVariantPlan {
        identity: SemanticVariantId(identity.to_string()),
        dimensions: BTreeMap::from([
            ("goarch".to_string(), "amd64".to_string()),
            ("goos".to_string(), "linux".to_string()),
        ]),
        environment: BTreeMap::from([
            ("CGO_ENABLED".to_string(), "0".to_string()),
            ("GOARCH".to_string(), "amd64".to_string()),
            ("GOFLAGS".to_string(), String::new()),
            ("GOOS".to_string(), "linux".to_string()),
        ]),
        compiler_query: SemanticIndexerCompilerQuery::ProjectPackages,
        compiler_project: Some(RepositoryPath("go.mod".to_string())),
        selected_documents: selected_documents
            .iter()
            .map(|path| RepositoryPath((*path).to_string()))
            .collect(),
        ignored_documents: ignored_documents
            .iter()
            .map(|path| RepositoryPath((*path).to_string()))
            .collect(),
    }
}

fn package_inventory(
    selected_documents: &[&str],
    ignored_documents: &[&str],
) -> super::go_shards::GoPackageInventory {
    super::go_shards::GoPackageInventory {
        packages: if selected_documents.is_empty() && ignored_documents.is_empty() {
            Vec::new()
        } else {
            vec![super::go_shards::GoPackage {
                package_identity: "example.test/fixture".to_string(),
                compiler_pattern: "example.test/fixture".to_string(),
                source_documents: selected_documents
                    .iter()
                    .map(|path| RepositoryPath((*path).to_string()))
                    .collect(),
                source_bytes: 1,
            }]
        },
        test_documents: BTreeSet::new(),
        ignored_documents: ignored_documents
            .iter()
            .map(|path| RepositoryPath((*path).to_string()))
            .collect(),
    }
}

#[test]
fn go_variant_inventory_requires_exact_nonempty_document_sets() {
    let plan = variant_plan("linux", &["fixture/main.go"], &["fixture/windows.go"]);
    let exact = package_inventory(&["fixture/main.go"], &["fixture/windows.go"]);
    validate_go_variant_inventory(&plan, &exact).unwrap();

    let drifted = package_inventory(&["fixture/invented.go"], &["fixture/other.go"]);
    let error = validate_go_variant_inventory(&plan, &drifted).unwrap_err();

    assert!(error.contains("missing_selected=[\"fixture/main.go\"]"));
    assert!(error.contains("invented_selected=[\"fixture/invented.go\"]"));
    assert!(error.contains("invented_ignored=[\"fixture/other.go\"]"));
}

#[test]
fn go_variant_inventory_excludes_nonsemantic_compiler_documents_before_validation() {
    let plan = variant_plan("linux", &["fixture/main.go"], &["fixture/windows.go"]);
    let mut inventory = package_inventory(
        &["fixture/main.go", "fixture/zz_generated.deepcopy.go"],
        &["fixture/windows.go", "fixture/zz_generated.windows.go"],
    );
    let expected_languages = BTreeMap::from([
        (
            RepositoryPath("fixture/main.go".to_string()),
            "go".to_string(),
        ),
        (
            RepositoryPath("fixture/windows.go".to_string()),
            "go".to_string(),
        ),
    ]);

    inventory.retain_semantic_documents(&expected_languages);

    validate_go_variant_inventory(&plan, &inventory).unwrap();
    assert_eq!(
        inventory.packages[0].source_documents,
        BTreeSet::from([RepositoryPath("fixture/main.go".to_string())])
    );
    assert_eq!(inventory.ignored_documents, plan.ignored_documents);
}

#[test]
fn go_variant_inventory_retains_committed_ignored_documents_absent_from_query() {
    let plan = variant_plan("linux", &["fixture/main.go"], &["tools/tools.go"]);
    let inventory = package_inventory(&["fixture/main.go"], &[]);

    validate_go_variant_inventory(&plan, &inventory).unwrap();
    assert_eq!(
        go_variant_ignored_documents(Some(&plan), &inventory),
        plan.ignored_documents
    );
}

#[test]
fn go_variant_inventory_reclassifies_compiler_selected_tests_from_ignored() {
    let plan = variant_plan(
        "darwin",
        &["fixture/main.go"],
        &["fixture/main_unix_test.go", "fixture/windows.go"],
    );
    let mut inventory = package_inventory(
        &["fixture/main.go", "fixture/main_unix_test.go"],
        &["fixture/windows.go"],
    );
    inventory.test_documents =
        BTreeSet::from([RepositoryPath("fixture/main_unix_test.go".to_string())]);

    validate_go_variant_inventory(&plan, &inventory).unwrap();

    assert_eq!(
        go_variant_ignored_documents(Some(&plan), &inventory),
        BTreeSet::from([RepositoryPath("fixture/windows.go".to_string())])
    );
}

#[test]
fn go_variant_inventory_accepts_only_compiler_classified_test_additions() {
    let plan = variant_plan("linux", &["fixture/main.go"], &[]);
    let mut inventory = package_inventory(&["fixture/main.go", "fixture/main_test.go"], &[]);
    inventory.test_documents = BTreeSet::from([RepositoryPath("fixture/main_test.go".to_string())]);

    validate_go_variant_inventory(&plan, &inventory).unwrap();

    inventory.test_documents.clear();
    let error = validate_go_variant_inventory(&plan, &inventory).unwrap_err();
    assert!(
        error.contains("invented_selected=[\"fixture/main_test.go\"]"),
        "{error}"
    );
}

#[test]
fn qualified_go_variant_is_bound_to_its_exact_module_manifest() {
    let repository = tempfile::tempdir().unwrap();
    fs::create_dir_all(repository.path().join("tools")).unwrap();
    fs::write(
        repository.path().join("tools/go.mod"),
        "module example.test/tools\n",
    )
    .unwrap();
    let mut plan = variant_plan("tools", &[], &[]);
    plan.compiler_project = Some(RepositoryPath("tools/go.mod".to_string()));
    let spec = pinned_indexer(SemanticIndexerKind::Go).unwrap();

    assert_eq!(
        go_module_root(spec, repository.path(), Some(&plan)).unwrap(),
        "tools"
    );

    plan.compiler_project = None;
    let error = go_module_root(spec, repository.path(), Some(&plan)).unwrap_err();
    assert!(
        error.detail.contains("no exact go.mod project"),
        "{error:?}"
    );
}

#[test]
fn empty_go_variant_uses_the_committed_ignored_ledger_without_inventing_paths() {
    let plan = variant_plan("linux-empty", &[], &["fixture/only_windows.go"]);
    validate_go_variant_inventory(&plan, &package_inventory(&[], &[])).unwrap();
    validate_go_variant_inventory(&plan, &package_inventory(&[], &["fixture/only_windows.go"]))
        .unwrap();

    let invented = package_inventory(&[], &["fixture/invented.go"]);
    let error = validate_go_variant_inventory(&plan, &invented).unwrap_err();

    assert!(error.contains("invented_ignored=[\"fixture/invented.go\"]"));
}

#[test]
fn bounded_merge_failure_is_processless_snapshot_assembly() {
    let spec = pinned_indexer(SemanticIndexerKind::Go).unwrap();
    let failure = go_snapshot_assembly_failure(spec, "document shards overlap");

    assert_eq!(
        failure.kind,
        SemanticIndexerRunFailureKind::IncompleteOutput
    );
    assert_eq!(failure.phase, SemanticIndexerRunPhase::SnapshotAssembly);
    assert!(failure.process.is_none());
}

#[test]
fn incomplete_go_variants_run_before_completed_variants_without_reordering_peers() {
    let plans = vec![
        variant_plan("complete-a", &["fixture/a.go"], &[]),
        variant_plan("incomplete-a", &["fixture/b.go"], &[]),
        variant_plan("complete-b", &["fixture/c.go"], &[]),
        variant_plan("incomplete-b", &["fixture/d.go"], &[]),
    ];
    let completed = BTreeSet::from([
        SemanticVariantId("complete-a".to_string()),
        SemanticVariantId("complete-b".to_string()),
    ]);

    let ordered = prioritize_incomplete_go_variants(&plans, &completed)
        .into_iter()
        .map(|plan| plan.identity.0.as_str())
        .collect::<Vec<_>>();

    assert_eq!(
        ordered,
        vec!["incomplete-a", "incomplete-b", "complete-a", "complete-b"]
    );
}

#[test]
fn recovered_go_variant_progress_must_match_the_current_plan() {
    let plan = variant_plan("linux", &["fixture/main.go"], &[]);
    let exact = crate::semantic_indexer_runner::progress::SemanticProgressRecovery {
        variant_identity: Some(plan.identity.0.clone()),
        dimensions: plan.dimensions.clone(),
        planned_unit_count: 2,
        completed_unit_count: 1,
        next_unit_id: Some("document-00000001".to_string()),
        durable_unit_count: 1,
        next_durable_unit_id: Some("document-00000001".to_string()),
    };
    validate_go_variant_progress_recovery(&plan, &exact).unwrap();

    let mut mismatched = exact.clone();
    mismatched.variant_identity = Some("other".to_string());
    assert!(validate_go_variant_progress_recovery(&plan, &mismatched).is_err());

    let mut contradictory = exact;
    contradictory.completed_unit_count = contradictory.planned_unit_count;
    assert!(validate_go_variant_progress_recovery(&plan, &contradictory).is_err());

    let mut contradictory = crate::semantic_indexer_runner::progress::SemanticProgressRecovery {
        variant_identity: Some(plan.identity.0.clone()),
        dimensions: plan.dimensions.clone(),
        planned_unit_count: 2,
        completed_unit_count: 1,
        next_unit_id: Some("document-00000001".to_string()),
        durable_unit_count: 2,
        next_durable_unit_id: Some("document-00000001".to_string()),
    };
    assert!(validate_go_variant_progress_recovery(&plan, &contradictory).is_err());
    contradictory.next_durable_unit_id = None;
    validate_go_variant_progress_recovery(&plan, &contradictory).unwrap();
}

#[tokio::test]
async fn completed_progress_unit_skips_the_compiler_invocation() {
    let repository = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let unit = SemanticProgressUnit::new(
        "document-00000000".to_string(),
        "document-shard",
        vec!["example.test/pkg".to_string()],
        &BTreeSet::from([RepositoryPath("pkg/pkg.go".to_string())]),
        true,
    )
    .unwrap();
    let scope = SemanticProgressScope::new(SemanticProgressScopeInputs {
        indexer: SemanticIndexerKind::Go,
        indexer_version: "test".to_string(),
        installation_tree_sha256: digest('1'),
        runtime_sha256: digest('2'),
        repository_content_sha256: digest('3'),
        file_scope_sha256: digest('4'),
        variant: crate::semantic_index::SemanticIndexVariant::Unqualified,
        compiler_context: BTreeMap::from([("GOOS".to_string(), "linux".to_string())]),
        compiler_context_sha256: digest('5'),
        document_partition_sha256: digest('6'),
        unit_plan_sha256: digest('7'),
        units: vec![unit.clone()],
    })
    .unwrap();
    let progress = SemanticProgressStore::open(state.path(), scope).unwrap();
    let spec = pinned_indexer(SemanticIndexerKind::Go).unwrap();
    let calls = std::cell::Cell::new(0_usize);
    let timing = GoUnitTiming {
        enabled: false,
        world: 0,
        kind: "document",
        unit: 1,
    };

    run_or_resume_go_unit(
        Some(&progress),
        &unit,
        repository.path(),
        spec,
        timing,
        || async {
            calls.set(calls.get() + 1);
            Ok(empty_index(repository.path()))
        },
    )
    .await
    .unwrap();
    run_or_resume_go_unit(
        Some(&progress),
        &unit,
        repository.path(),
        spec,
        timing,
        || async {
            calls.set(calls.get() + 1);
            Ok(empty_index(repository.path()))
        },
    )
    .await
    .unwrap();

    assert_eq!(calls.get(), 1);
}

#[tokio::test]
#[ignore = "requires the installed pinned Go semantic indexer"]
async fn live_multi_shard_go_index_preserves_calls_and_structural_implementations() {
    let repository = tempfile::tempdir().unwrap();
    fs::write(
        repository.path().join("go.mod"),
        "module example.test/sharded\n\ngo 1.22\n",
    )
    .unwrap();
    let files = vec![
        write_go_file(
            repository.path(),
            "contract/contract.go",
            "package contract\n\ntype Speaker interface { Speak() string }\n\nfunc Invoke(s Speaker) string { return s.Speak() }\n",
        ),
        write_go_file(
            repository.path(),
            "impl/impl.go",
            "package impl\n\ntype Dog struct{}\n\nfunc (Dog) Speak() string { return \"woof\" }\n",
        ),
        write_go_file(
            repository.path(),
            "app/app.go",
            "package app\n\nimport (\n    \"example.test/sharded/contract\"\n    \"example.test/sharded/impl\"\n)\n\nfunc Run() string { return contract.Invoke(impl.Dog{}) }\n",
        ),
    ];
    let spec = pinned_indexer(SemanticIndexerKind::Go).unwrap();
    let store = SemanticIndexerStore::for_user().unwrap();
    let installed = store.verify(spec).unwrap();
    let recovery = SemanticIndexerRecoveryGuard::begin(repository.path()).unwrap();

    let repository_content_sha256 =
        repository_snapshot::repository_content_digest(repository.path()).unwrap();
    let inputs = GoIndexerRunInputs {
        spec,
        root: repository.path(),
        installed: &installed,
        files: &files,
        required_documents: &files,
        recovery: &recovery,
        repository_content_sha256: &repository_content_sha256,
        progress_root: None,
    };
    let result = run_required_go_indexer_with_limits(
        &inputs,
        GoShardLimits {
            target_source_bytes: u64::MAX,
            max_packages: 1,
        },
    )
    .await;
    recovery.finish().unwrap();
    let index = result.unwrap();

    assert_eq!(
        index.documents.keys().cloned().collect::<BTreeSet<_>>(),
        BTreeSet::from([
            RepositoryPath("app/app.go".to_string()),
            RepositoryPath("contract/contract.go".to_string()),
            RepositoryPath("impl/impl.go".to_string()),
        ])
    );
    let contribution_count = |contribution| {
        index
            .provenance
            .invocations
            .iter()
            .filter(|invocation| invocation.contribution == contribution)
            .count()
    };
    assert_eq!(
        contribution_count(SemanticIndexerContribution::BuildContextDiscovery),
        1
    );
    assert_eq!(
        contribution_count(SemanticIndexerContribution::PackageInventory),
        1
    );
    assert_eq!(
        contribution_count(SemanticIndexerContribution::DocumentShard),
        3
    );
    assert_eq!(
        contribution_count(SemanticIndexerContribution::ImplementationPair),
        3
    );

    let run = symbol_id(&index, "Run");
    let invoke = symbol_id(&index, "Invoke");
    assert!(index.calls.iter().any(|call| {
        call.caller == run
            && call.callee
                == SemanticResolution::Resolved {
                    value: invoke.clone(),
                }
    }));

    let dog = symbol_id(&index, "Dog");
    let speaker = symbol_id(&index, "Speaker");
    assert!(index.relationships.iter().any(|relationship| {
        relationship.kind == SemanticRelationshipKind::Implementation
            && relationship.source == dog
            && relationship.target == speaker
    }));
}

#[tokio::test]
#[ignore = "requires Go and the installed pinned Go semantic indexer"]
async fn live_standalone_go_source_uses_named_file_query_in_mixed_package_directory() {
    let repository = tempfile::tempdir().unwrap();
    fs::write(
        repository.path().join("go.mod"),
        "module example.test/standalone\n\ngo 1.22\n",
    )
    .unwrap();
    let files = vec![
        write_go_file(
            repository.path(),
            "plugins/minimum.go",
            "package plugins\n\nfunc Minimum() {}\n",
        ),
        write_go_file(
            repository.path(),
            "plugins/generate.go",
            "//go:build plugins\n\npackage main\n\n//go:generate go run generate.go\nfunc main() {}\n",
        ),
    ];
    let mut plan = variant_plan("standalone-generator", &["plugins/generate.go"], &[]);
    plan.compiler_query = SemanticIndexerCompilerQuery::ExactSource {
        source_document: RepositoryPath("plugins/generate.go".to_string()),
    };
    let spec = pinned_indexer(SemanticIndexerKind::Go).unwrap();
    let store = SemanticIndexerStore::for_user().unwrap();
    let installed = store.verify(spec).unwrap();
    let recovery = SemanticIndexerRecoveryGuard::begin(repository.path()).unwrap();
    let repository_content_sha256 =
        repository_snapshot::repository_content_digest(repository.path()).unwrap();
    let inputs = GoIndexerRunInputs {
        spec,
        root: repository.path(),
        installed: &installed,
        files: &files,
        required_documents: &files[1..],
        recovery: &recovery,
        repository_content_sha256: &repository_content_sha256,
        progress_root: None,
    };

    let result = run_required_go_indexer_variants_with_limits(
        &inputs,
        std::slice::from_ref(&plan),
        GoShardLimits {
            target_source_bytes: u64::MAX,
            max_packages: 1,
        },
    )
    .await;
    recovery.finish().unwrap();
    let SemanticIndexSet::Qualified { variants } = result.unwrap() else {
        panic!("expected a qualified Go semantic index set");
    };
    let index = &variants[&plan.identity].index;

    assert_eq!(
        index.documents.keys().cloned().collect::<BTreeSet<_>>(),
        BTreeSet::from([RepositoryPath("plugins/generate.go".to_string())])
    );
    assert!(index.provenance.invocations.iter().any(|invocation| {
        invocation
            .arguments
            .iter()
            .any(|argument| argument == "plugins/generate.go")
    }));
}

#[tokio::test]
#[ignore = "requires Go and the installed pinned Go semantic indexer"]
async fn live_empty_go_variant_is_recorded_without_a_scip_invocation() {
    let repository = tempfile::tempdir().unwrap();
    fs::write(
        repository.path().join("go.mod"),
        "module example.test/empty\n\ngo 1.22\n",
    )
    .unwrap();
    let files = vec![write_go_file(
        repository.path(),
        "only_windows.go",
        "package empty\n\nfunc WindowsOnly() {}\n",
    )];
    let plan = variant_plan("linux-empty", &[], &["only_windows.go"]);
    let spec = pinned_indexer(SemanticIndexerKind::Go).unwrap();
    let store = SemanticIndexerStore::for_user().unwrap();
    let installed = store.verify(spec).unwrap();
    let recovery = SemanticIndexerRecoveryGuard::begin(repository.path()).unwrap();
    let repository_content_sha256 =
        repository_snapshot::repository_content_digest(repository.path()).unwrap();
    let inputs = GoIndexerRunInputs {
        spec,
        root: repository.path(),
        installed: &installed,
        files: &files,
        required_documents: &[],
        recovery: &recovery,
        repository_content_sha256: &repository_content_sha256,
        progress_root: None,
    };

    let result = run_required_go_indexer_variants_with_limits(
        &inputs,
        std::slice::from_ref(&plan),
        GoShardLimits {
            target_source_bytes: u64::MAX,
            max_packages: 1,
        },
    )
    .await;
    recovery.finish().unwrap();
    let SemanticIndexSet::Qualified { variants } = result.unwrap() else {
        panic!("expected a qualified Go semantic index set");
    };
    let QualifiedSemanticIndex {
        index,
        ignored_documents,
    } = variants.get(&plan.identity).unwrap();

    assert_eq!(index.provenance.format, "go-compiler-empty-world");
    assert_eq!(index.provenance.tool_name, "go");
    assert_eq!(index.variant, plan.index_variant());
    assert!(index.documents.is_empty());
    assert!(index.symbols.is_empty());
    assert_eq!(ignored_documents, &plan.ignored_documents);
    assert_eq!(index.provenance.invocations.len(), 2);
    assert_eq!(
        index
            .provenance
            .invocations
            .iter()
            .map(|invocation| invocation.contribution)
            .collect::<Vec<_>>(),
        vec![
            SemanticIndexerContribution::BuildContextDiscovery,
            SemanticIndexerContribution::PackageInventory,
        ]
    );
}

#[tokio::test]
#[ignore = "requires Go and the installed pinned Go semantic indexer"]
async fn live_nested_go_modules_and_tests_preserve_repository_paths() {
    let repository = tempfile::tempdir().unwrap();
    fs::write(
        repository.path().join("go.mod"),
        "module example.test/root\n\ngo 1.22\n",
    )
    .unwrap();
    fs::create_dir_all(repository.path().join("tools/pkg")).unwrap();
    fs::write(
        repository.path().join("tools/go.mod"),
        "module example.test/tools\n\ngo 1.22\n",
    )
    .unwrap();
    let files = vec![
        write_go_file(
            repository.path(),
            "root.go",
            "package root\n\nfunc Root() string { return \"root\" }\n",
        ),
        write_go_file(
            repository.path(),
            "root_test.go",
            "package root\n\nfunc TestRoot() { Root() }\n",
        ),
        write_go_file(
            repository.path(),
            "tools/pkg/library.go",
            "package pkg\n\nfunc Library() string { return \"library\" }\n",
        ),
        write_go_file(
            repository.path(),
            "tools/pkg/library_test.go",
            "package pkg\n\nfunc TestLibrary() { Library() }\n",
        ),
    ];
    let root_plan = variant_plan("root-linux", &["root.go"], &[]);
    let mut nested_plan = variant_plan("tools-linux", &["tools/pkg/library.go"], &[]);
    nested_plan.compiler_project = Some(RepositoryPath("tools/go.mod".to_string()));
    let plans = [root_plan, nested_plan];
    let spec = pinned_indexer(SemanticIndexerKind::Go).unwrap();
    let store = SemanticIndexerStore::for_user().unwrap();
    let installed = store.verify(spec).unwrap();
    let recovery = SemanticIndexerRecoveryGuard::begin(repository.path()).unwrap();
    let repository_content_sha256 =
        repository_snapshot::repository_content_digest(repository.path()).unwrap();
    let inputs = GoIndexerRunInputs {
        spec,
        root: repository.path(),
        installed: &installed,
        files: &files,
        required_documents: &files,
        recovery: &recovery,
        repository_content_sha256: &repository_content_sha256,
        progress_root: None,
    };

    let result = run_required_go_indexer_variants_with_limits(
        &inputs,
        &plans,
        GoShardLimits {
            target_source_bytes: u64::MAX,
            max_packages: 8,
        },
    )
    .await;
    recovery.finish().unwrap();
    let SemanticIndexSet::Qualified { variants } = result.unwrap() else {
        panic!("expected qualified Go semantic indexes");
    };

    assert_eq!(
        variants[&plans[0].identity]
            .index
            .documents
            .keys()
            .cloned()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            RepositoryPath("root.go".to_string()),
            RepositoryPath("root_test.go".to_string()),
        ])
    );
    assert_eq!(
        variants[&plans[1].identity]
            .index
            .documents
            .keys()
            .cloned()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            RepositoryPath("tools/pkg/library.go".to_string()),
            RepositoryPath("tools/pkg/library_test.go".to_string()),
        ])
    );
}
