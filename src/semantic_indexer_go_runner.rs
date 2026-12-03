use super::go_shards::{
    GO_SHARD_LIMITS, GoShardLimits, module_relative_source, parse_go_package_inventory,
    plan_go_package_shards_with_limits, shard_pairs,
};
use super::*;
use crate::semantic_index::{
    QualifiedSemanticIndex, SemanticIndexSet, SemanticIndexerCompilerQuery,
    SemanticIndexerVariantPlan,
};
use crate::semantic_index_merge::{
    begin_document_shard, merge_document_shard, merge_implementation_pair,
};
use crate::semantic_indexer_runner::progress::{
    SemanticProgressRecovery, SemanticProgressScope, SemanticProgressScopeInputs,
    SemanticProgressStore, SemanticProgressUnit,
};
use serde::Serialize;
use std::time::{Duration, Instant};

#[path = "semantic_indexer_go_world_boundary.rs"]
mod world_boundary;
pub(super) use world_boundary::require_discovery_commitment;

use super::go_commands::{
    GoScipExecution, GoUnitTiming, discover_go_build_context, go_output_validation_failure,
    package_inventory_invocation, resolve_go_variant_context, run_go_scip, run_go_tool,
    run_go_tool_with_environment,
};

const GO_LIST_FIELDS: &str =
    "ImportPath,Dir,GoFiles,CgoFiles,TestGoFiles,XTestGoFiles,IgnoredGoFiles";

struct GoUnitDurations {
    load_or_index: Duration,
    merge: Duration,
    checkpoint: Duration,
    checkpointed: bool,
}

// Each unit is already durable; only merged assemblies need phase-boundary snapshots.
fn should_publish_go_assembly(completed: usize, document_units: usize, total_units: usize) -> bool {
    completed == document_units || completed == total_units
}

fn log_go_unit_phase_start(
    enabled: bool,
    world: usize,
    kind: &'static str,
    unit: usize,
    phase: &'static str,
    world_started: Instant,
) {
    if enabled {
        eprintln!(
            "sniffbench semantic go timing world={world} kind={kind} unit={unit} phase={phase} event=start world_elapsed_ms={}",
            world_started.elapsed().as_millis()
        );
    }
}

fn log_go_unit_timing(
    enabled: bool,
    world: usize,
    kind: &'static str,
    unit: usize,
    durations: GoUnitDurations,
) {
    if enabled {
        eprintln!(
            "sniffbench semantic go timing world={world} kind={kind} unit={unit} load_or_index_ms={} merge_ms={} checkpoint_ms={} checkpointed={}",
            durations.load_or_index.as_millis(),
            durations.merge.as_millis(),
            durations.checkpoint.as_millis(),
            durations.checkpointed
        );
    }
}

pub(super) struct GoIndexerRunInputs<'a> {
    pub(super) spec: PinnedIndexer,
    pub(super) root: &'a Path,
    pub(super) installed: &'a InstalledIndexer,
    pub(super) files: &'a [FileRecord],
    pub(super) required_documents: &'a [FileRecord],
    pub(super) recovery: &'a SemanticIndexerRecoveryGuard,
    pub(super) repository_content_sha256: &'a str,
    pub(super) progress_root: Option<&'a Path>,
}

pub(super) async fn run_required_go_indexer(
    inputs: GoIndexerRunInputs<'_>,
) -> Result<SemanticIndex, SemanticIndexerRunFailure> {
    run_required_go_indexer_with_limits(&inputs, GO_SHARD_LIMITS).await
}

pub(super) async fn run_required_go_indexer_variants(
    inputs: GoIndexerRunInputs<'_>,
    plans: &[SemanticIndexerVariantPlan],
) -> Result<SemanticIndexSet, SemanticIndexerRunFailure> {
    run_required_go_indexer_variants_with_limits(&inputs, plans, GO_SHARD_LIMITS).await
}

async fn run_required_go_indexer_with_limits(
    inputs: &GoIndexerRunInputs<'_>,
    shard_limits: GoShardLimits,
) -> Result<SemanticIndex, SemanticIndexerRunFailure> {
    let execution_root = inputs.recovery.prepare_indexer_run().map_err(|detail| {
        indexer_failure(
            inputs.spec,
            SemanticIndexerRunFailureKind::InfrastructureFailed,
            SemanticIndexerRunPhase::Preparation,
            detail,
        )
    })?;
    let run_result = async {
        let prepared = prepare_go_recovery_scope(inputs, &execution_root)?;
        prepare_go_dependency_cache(inputs.spec, &execution_root, inputs.installed, ".").await?;
        let world = run_go_compiler_world(
            inputs,
            &execution_root,
            shard_limits,
            &prepared.expected_languages,
            None,
            0,
        )
        .await?;
        verify_go_recovery_scope(inputs, &execution_root, &prepared.source_digest_before)?;
        validate_expected_documents(
            inputs.root,
            inputs.required_documents,
            inputs.spec.kind,
            world.index,
        )
        .map_err(|detail| go_snapshot_assembly_failure(inputs.spec, detail))
    }
    .await;
    let cleanup_result = inputs.recovery.finish_indexer_run().map_err(|detail| {
        indexer_failure(
            inputs.spec,
            SemanticIndexerRunFailureKind::InfrastructureFailed,
            SemanticIndexerRunPhase::Cleanup,
            detail,
        )
    });
    combine_typed_run_and_integrity(run_result, cleanup_result)
}

async fn run_required_go_indexer_variants_with_limits(
    inputs: &GoIndexerRunInputs<'_>,
    plans: &[SemanticIndexerVariantPlan],
    shard_limits: GoShardLimits,
) -> Result<SemanticIndexSet, SemanticIndexerRunFailure> {
    if plans.is_empty() {
        return Err(indexer_failure(
            inputs.spec,
            SemanticIndexerRunFailureKind::InvalidInput,
            SemanticIndexerRunPhase::RepositoryValidation,
            "qualified Go semantic indexing requires at least one compiler variant".to_string(),
        ));
    }
    for plan in plans {
        plan.validate().map_err(|detail| {
            indexer_failure(
                inputs.spec,
                SemanticIndexerRunFailureKind::InvalidInput,
                SemanticIndexerRunPhase::RepositoryValidation,
                detail,
            )
        })?;
    }
    validate_variant_progress_directories(inputs.spec, inputs.progress_root, plans)?;
    let execution_plans = go_variant_execution_order(inputs.spec, inputs.progress_root, plans)?;
    let execution_root = inputs.recovery.prepare_indexer_run().map_err(|detail| {
        indexer_failure(
            inputs.spec,
            SemanticIndexerRunFailureKind::InfrastructureFailed,
            SemanticIndexerRunPhase::Preparation,
            detail,
        )
    })?;
    let run_result = async {
        let prepared = prepare_go_recovery_scope(inputs, &execution_root)?;
        verify_discovered_sdk_inputs(inputs, &execution_root, plans)?;
        if discovered_bound_input_sha256(plans, "compiler_dependencies_sha256")
            .map_err(|detail| go_integrity_failure(inputs.spec, detail))?
            .is_some()
        {
            super::go_dependencies::prepare_root(&execution_root)
                .map_err(|detail| go_integrity_failure(inputs.spec, detail))?;
        }
        prepare_go_variant_dependency_caches(inputs.spec, &execution_root, inputs.installed, plans)
            .await?;
        verify_discovered_dependency_inputs(inputs, &execution_root, plans)?;
        let mut variants = BTreeMap::new();
        let mut selected_documents = BTreeSet::new();
        for (world_ordinal, plan) in execution_plans.into_iter().enumerate() {
            #[cfg(windows)]
            inputs
                .recovery
                .retire_go_build_cache(&execution_root)
                .map_err(|detail| {
                    indexer_failure(
                        inputs.spec,
                        SemanticIndexerRunFailureKind::InfrastructureFailed,
                        SemanticIndexerRunPhase::Preparation,
                        detail,
                    )
                })?;
            verify_discovered_world_inputs(inputs, &execution_root, plan)?;
            let world = run_go_compiler_world(
                inputs,
                &execution_root,
                shard_limits,
                &prepared.expected_languages,
                Some(plan),
                world_ordinal,
            )
            .await;
            let world = verify_discovered_world_result(inputs, &execution_root, plan, world)?;
            selected_documents.extend(world.index.documents.keys().cloned());
            let identity = plan.identity.clone();
            if variants
                .insert(
                    identity.clone(),
                    QualifiedSemanticIndex {
                        index: world.index,
                        ignored_documents: world.ignored_documents,
                    },
                )
                .is_some()
            {
                return Err(go_snapshot_assembly_failure(
                    inputs.spec,
                    format!("Go semantic variant {} was indexed twice", identity.0),
                ));
            }
        }
        require_variant_document_coverage(inputs, &selected_documents)?;
        verify_go_recovery_scope(inputs, &execution_root, &prepared.source_digest_before)?;
        let set = SemanticIndexSet::Qualified { variants };
        set.validate()
            .map_err(|detail| go_snapshot_assembly_failure(inputs.spec, detail))?;
        Ok(set)
    }
    .await;
    let integrity_result = verify_discovered_world_boundary(inputs, &execution_root, plans);
    let run_result = combine_typed_run_and_integrity(run_result, integrity_result);
    let run_result = combine_typed_run_and_integrity(
        run_result,
        verify_discovered_sdk_inputs(inputs, &execution_root, plans),
    );
    let run_result = combine_typed_run_and_integrity(
        run_result,
        verify_discovered_dependency_inputs(inputs, &execution_root, plans),
    );
    let cleanup_result = inputs.recovery.finish_indexer_run().map_err(|detail| {
        indexer_failure(
            inputs.spec,
            SemanticIndexerRunFailureKind::InfrastructureFailed,
            SemanticIndexerRunPhase::Cleanup,
            detail,
        )
    });
    combine_typed_run_and_integrity(run_result, cleanup_result)
}

fn verify_discovered_world_result<T>(
    inputs: &GoIndexerRunInputs<'_>,
    execution_root: &Path,
    plan: &SemanticIndexerVariantPlan,
    result: Result<T, SemanticIndexerRunFailure>,
) -> Result<T, SemanticIndexerRunFailure> {
    combine_typed_run_and_integrity(
        result,
        verify_discovered_world_inputs(inputs, execution_root, plan),
    )
}

fn verify_discovered_sdk_inputs(
    inputs: &GoIndexerRunInputs<'_>,
    execution_root: &Path,
    plans: &[SemanticIndexerVariantPlan],
) -> Result<(), SemanticIndexerRunFailure> {
    let expected =
        discovered_sdk_sha256(plans).map_err(|detail| go_integrity_failure(inputs.spec, detail))?;
    let Some(expected) = expected else {
        return Ok(());
    };
    let actual = super::go_sdk::identity_sha256(inputs.spec, execution_root, inputs.installed)
        .map_err(|detail| go_integrity_failure(inputs.spec, detail))?;
    require_discovery_commitment("SDK inputs", expected, &actual)
        .map_err(|detail| go_integrity_failure(inputs.spec, detail))
}

fn discovered_sdk_sha256(plans: &[SemanticIndexerVariantPlan]) -> Result<Option<&str>, String> {
    discovered_bound_input_sha256(plans, "compiler_sdk_sha256")
}

fn discovered_bound_input_sha256<'a>(
    plans: &'a [SemanticIndexerVariantPlan],
    key: &str,
) -> Result<Option<&'a str>, String> {
    let identities = plans
        .iter()
        .filter_map(|plan| plan.dimensions.get(key).map(String::as_str))
        .collect::<BTreeSet<_>>();
    let has_normal_census = plans
        .iter()
        .any(|plan| plan.dimensions.contains_key("project_model_census_sha256"));
    if identities.is_empty() && !has_normal_census {
        return Ok(None);
    }
    if identities.len() != 1 || plans.iter().any(|plan| !plan.dimensions.contains_key(key)) {
        return Err(format!(
            "Go compiler worlds disagree on {key} input binding"
        ));
    }
    let expected = identities
        .first()
        .copied()
        .ok_or_else(|| format!("Go {key} input commitment is missing"))?;
    if expected.len() != 64
        || !expected
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        return Err(format!("Go {key} input commitment is invalid"));
    }
    Ok(Some(expected))
}

fn verify_discovered_world_inputs(
    inputs: &GoIndexerRunInputs<'_>,
    execution_root: &Path,
    plan: &SemanticIndexerVariantPlan,
) -> Result<(), SemanticIndexerRunFailure> {
    verify_discovered_world_boundary(inputs, execution_root, std::slice::from_ref(plan))
}

fn verify_discovered_world_boundary(
    inputs: &GoIndexerRunInputs<'_>,
    execution_root: &Path,
    plans: &[SemanticIndexerVariantPlan],
) -> Result<(), SemanticIndexerRunFailure> {
    let claims = plans.iter().map(|plan| world_boundary::WorldInputClaims {
        runtime: plan
            .dimensions
            .get("compiler_runtime_sha256")
            .map(String::as_str),
        source: plan
            .dimensions
            .get("source_snapshot_sha256")
            .map(String::as_str),
    });
    world_boundary::verify(
        claims,
        inputs.repository_content_sha256,
        || runtime_identity_sha256(inputs.spec, execution_root, inputs.installed),
        |root| {
            repository_snapshot::repository_content_digest(match root {
                world_boundary::SourceRoot::Original => inputs.root,
                world_boundary::SourceRoot::Staged => execution_root,
            })
        },
    )
    .map_err(|detail| go_integrity_failure(inputs.spec, detail))
}

fn verify_discovered_dependency_inputs(
    inputs: &GoIndexerRunInputs<'_>,
    execution_root: &Path,
    plans: &[SemanticIndexerVariantPlan],
) -> Result<(), SemanticIndexerRunFailure> {
    let expected = discovered_bound_input_sha256(plans, "compiler_dependencies_sha256")
        .map_err(|detail| go_integrity_failure(inputs.spec, detail))?;
    let Some(expected) = expected else {
        return Ok(());
    };
    let actual = super::go_dependencies::identity_sha256(execution_root)
        .map_err(|detail| go_integrity_failure(inputs.spec, detail))?;
    require_discovery_commitment("dependency inputs", expected, &actual)
        .map_err(|detail| go_integrity_failure(inputs.spec, detail))
}

fn go_integrity_failure(
    spec: PinnedIndexer,
    detail: impl Into<String>,
) -> SemanticIndexerRunFailure {
    indexer_failure(
        spec,
        SemanticIndexerRunFailureKind::InfrastructureFailed,
        SemanticIndexerRunPhase::IntegrityVerification,
        detail,
    )
}

fn go_variant_execution_order<'a>(
    spec: PinnedIndexer,
    progress_root: Option<&Path>,
    plans: &'a [SemanticIndexerVariantPlan],
) -> Result<Vec<&'a SemanticIndexerVariantPlan>, SemanticIndexerRunFailure> {
    let Some(progress_root) = progress_root else {
        return Ok(plans.iter().collect());
    };
    let family_root = progress_root.join("go");
    let mut completed = BTreeSet::new();
    for plan in plans {
        let identity =
            canonical_sha256(&plan.identity).map_err(|detail| go_progress_failure(spec, detail))?;
        let Some(recovery) = SemanticProgressStore::recover_existing(&family_root.join(identity))
            .map_err(|detail| go_progress_failure(spec, detail))?
        else {
            continue;
        };
        validate_go_variant_progress_recovery(plan, &recovery)
            .map_err(|detail| go_progress_failure(spec, detail))?;
        if recovery.completed_unit_count == recovery.planned_unit_count {
            completed.insert(plan.identity.clone());
        }
    }
    Ok(prioritize_incomplete_go_variants(plans, &completed))
}

fn validate_go_variant_progress_recovery(
    plan: &SemanticIndexerVariantPlan,
    recovery: &SemanticProgressRecovery,
) -> Result<(), String> {
    if recovery.variant_identity.as_deref() != Some(plan.identity.0.as_str())
        || recovery.dimensions != plan.dimensions
        || (recovery.completed_unit_count == recovery.planned_unit_count)
            != recovery.next_unit_id.is_none()
        || recovery.durable_unit_count < recovery.completed_unit_count
        || recovery.durable_unit_count > recovery.planned_unit_count
        || (recovery.durable_unit_count == recovery.planned_unit_count)
            != recovery.next_durable_unit_id.is_none()
    {
        return Err(format!(
            "Go semantic progress disagrees with compiler variant {}",
            plan.identity.0
        ));
    }
    Ok(())
}

fn prioritize_incomplete_go_variants<'a>(
    plans: &'a [SemanticIndexerVariantPlan],
    completed: &BTreeSet<crate::semantic_index::SemanticVariantId>,
) -> Vec<&'a SemanticIndexerVariantPlan> {
    plans
        .iter()
        .filter(|plan| !completed.contains(&plan.identity))
        .chain(
            plans
                .iter()
                .filter(|plan| completed.contains(&plan.identity)),
        )
        .collect()
}

struct PreparedGoRun {
    source_digest_before: String,
    expected_languages: BTreeMap<RepositoryPath, String>,
}

struct GoCompilerWorld {
    index: SemanticIndex,
    ignored_documents: BTreeSet<RepositoryPath>,
}

fn prepare_go_recovery_scope(
    inputs: &GoIndexerRunInputs<'_>,
    execution_root: &Path,
) -> Result<PreparedGoRun, SemanticIndexerRunFailure> {
    repository_snapshot::stage_repository_snapshot(inputs.root, execution_root).map_err(
        |detail| {
            indexer_failure(
                inputs.spec,
                SemanticIndexerRunFailureKind::InfrastructureFailed,
                SemanticIndexerRunPhase::Preparation,
                detail,
            )
        },
    )?;
    fs::create_dir(execution_root.join(INDEXER_TEMP_DIR)).map_err(|error| {
        indexer_failure(
            inputs.spec,
            SemanticIndexerRunFailureKind::InfrastructureFailed,
            SemanticIndexerRunPhase::Preparation,
            format!(
                "failed to create isolated semantic runtime directory under {}: {error}",
                execution_root.display()
            ),
        )
    })?;
    let source_digest_before =
        source_integrity_digest_at(inputs.root, execution_root, inputs.files).map_err(
            |detail| {
                indexer_failure(
                    inputs.spec,
                    SemanticIndexerRunFailureKind::InvalidInput,
                    SemanticIndexerRunPhase::IntegrityVerification,
                    detail,
                )
            },
        )?;
    let expected_languages = expected_document_languages(
        inputs.root,
        &files_for_indexer(inputs.files, inputs.spec.kind),
    )
    .map_err(|detail| {
        indexer_failure(
            inputs.spec,
            SemanticIndexerRunFailureKind::InvalidInput,
            SemanticIndexerRunPhase::SnapshotAssembly,
            detail,
        )
    })?;
    Ok(PreparedGoRun {
        source_digest_before,
        expected_languages,
    })
}

async fn prepare_go_variant_dependency_caches(
    spec: PinnedIndexer,
    execution_root: &Path,
    installed: &InstalledIndexer,
    plans: &[SemanticIndexerVariantPlan],
) -> Result<(), SemanticIndexerRunFailure> {
    let module_roots = dependency_module_roots(spec, execution_root, plans)?;
    for module_root in module_roots {
        prepare_go_dependency_cache(spec, execution_root, installed, &module_root).await?;
    }
    Ok(())
}

pub(super) fn dependency_module_roots(
    spec: PinnedIndexer,
    execution_root: &Path,
    plans: &[SemanticIndexerVariantPlan],
) -> Result<Vec<String>, SemanticIndexerRunFailure> {
    if discovered_bound_input_sha256(plans, "compiler_dependencies_sha256")
        .map_err(|detail| go_integrity_failure(spec, detail))?
        .is_none()
    {
        return plans
            .iter()
            .map(|plan| go_module_root(spec, execution_root, Some(plan)))
            .collect::<Result<BTreeSet<_>, _>>()
            .map(|roots| roots.into_iter().collect());
    }
    let expected = super::go_model_scope::discover(execution_root)
        .map_err(|detail| go_integrity_failure(spec, detail))?
        .modules
        .into_keys()
        .collect::<Vec<_>>();
    if expected.is_empty() {
        return Err(go_integrity_failure(
            spec,
            "Go dependency project scope is empty".to_string(),
        ));
    }
    for plan in plans {
        let encoded = plan
            .dimensions
            .get("compiler_dependency_projects")
            .ok_or_else(|| {
                go_integrity_failure(spec, "Go dependency project scope is missing".to_string())
            })?;
        let projects: Vec<RepositoryPath> = serde_json::from_str(encoded).map_err(|error| {
            go_integrity_failure(
                spec,
                format!("invalid Go dependency project scope: {error}"),
            )
        })?;
        if projects != expected
            || !plan
                .compiler_project
                .as_ref()
                .is_some_and(|project| expected.contains(project))
        {
            return Err(go_integrity_failure(
                spec,
                "Go dependency project scope differs from its complete repository snapshot"
                    .to_string(),
            ));
        }
    }
    Ok(expected
        .iter()
        .map(super::go_model_commands::module_root)
        .collect())
}

fn go_module_root(
    spec: PinnedIndexer,
    execution_root: &Path,
    plan: Option<&SemanticIndexerVariantPlan>,
) -> Result<String, SemanticIndexerRunFailure> {
    let Some(plan) = plan else {
        return Ok(".".to_string());
    };
    let project = plan.compiler_project.as_ref().ok_or_else(|| {
        indexer_failure(
            spec,
            SemanticIndexerRunFailureKind::InvalidInput,
            SemanticIndexerRunPhase::RepositoryValidation,
            format!(
                "Go compiler variant {} has no exact go.mod project",
                plan.identity.0
            ),
        )
    })?;
    if !project.0.ends_with("go.mod") || project.0.rsplit('/').next() != Some("go.mod") {
        return Err(indexer_failure(
            spec,
            SemanticIndexerRunFailureKind::InvalidInput,
            SemanticIndexerRunPhase::RepositoryValidation,
            format!(
                "Go compiler variant {} project is not go.mod",
                plan.identity.0
            ),
        ));
    }
    let manifest = execution_root.join(Path::new(&project.0));
    let metadata = fs::symlink_metadata(&manifest).map_err(|error| {
        indexer_failure(
            spec,
            SemanticIndexerRunFailureKind::InvalidInput,
            SemanticIndexerRunPhase::RepositoryValidation,
            format!(
                "Go compiler variant {} project cannot be inspected: {error}",
                plan.identity.0
            ),
        )
    })?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(indexer_failure(
            spec,
            SemanticIndexerRunFailureKind::InvalidInput,
            SemanticIndexerRunPhase::RepositoryValidation,
            format!(
                "Go compiler variant {} project is not a plain go.mod file",
                plan.identity.0
            ),
        ));
    }
    let canonical_root = fs::canonicalize(execution_root).map_err(|error| {
        indexer_failure(
            spec,
            SemanticIndexerRunFailureKind::InfrastructureFailed,
            SemanticIndexerRunPhase::RepositoryValidation,
            format!("failed to resolve staged Go repository root: {error}"),
        )
    })?;
    let canonical_manifest = fs::canonicalize(&manifest).map_err(|error| {
        indexer_failure(
            spec,
            SemanticIndexerRunFailureKind::InvalidInput,
            SemanticIndexerRunPhase::RepositoryValidation,
            format!(
                "Go compiler variant {} project cannot be resolved: {error}",
                plan.identity.0
            ),
        )
    })?;
    if !canonical_manifest.starts_with(&canonical_root) {
        return Err(indexer_failure(
            spec,
            SemanticIndexerRunFailureKind::InvalidInput,
            SemanticIndexerRunPhase::RepositoryValidation,
            format!(
                "Go compiler variant {} project escapes the staged repository",
                plan.identity.0
            ),
        ));
    }
    let repository_path = project
        .0
        .rsplit_once('/')
        .map_or(".", |(directory, _)| directory)
        .to_string();
    Ok(repository_path)
}

fn verify_go_recovery_scope(
    inputs: &GoIndexerRunInputs<'_>,
    execution_root: &Path,
    source_digest_before: &str,
) -> Result<(), SemanticIndexerRunFailure> {
    let source_digest_after = source_integrity_digest_at(inputs.root, execution_root, inputs.files)
        .map_err(|detail| {
            indexer_failure(
                inputs.spec,
                SemanticIndexerRunFailureKind::InfrastructureFailed,
                SemanticIndexerRunPhase::IntegrityVerification,
                detail,
            )
        })?;
    if source_digest_before != source_digest_after {
        return Err(indexer_failure(
            inputs.spec,
            SemanticIndexerRunFailureKind::InfrastructureFailed,
            SemanticIndexerRunPhase::IntegrityVerification,
            format!(
                "{} indexing changed an eligible source file; refusing to trust its SCIP output",
                inputs.spec.display_name
            ),
        ));
    }
    Ok(())
}

fn require_variant_document_coverage(
    inputs: &GoIndexerRunInputs<'_>,
    selected_documents: &BTreeSet<RepositoryPath>,
) -> Result<(), SemanticIndexerRunFailure> {
    let required = inputs
        .required_documents
        .iter()
        .filter(|file| files_for_indexer(std::slice::from_ref(file), inputs.spec.kind).len() == 1)
        .map(|file| repository_relative_path(inputs.root, Path::new(&file.file_path)))
        .collect::<Result<BTreeSet<_>, _>>()
        .map_err(|detail| go_snapshot_assembly_failure(inputs.spec, detail))?;
    let missing = required
        .difference(selected_documents)
        .map(|path| path.0.as_str())
        .take(8)
        .collect::<Vec<_>>();
    if missing.is_empty() {
        return Ok(());
    }
    Err(go_snapshot_assembly_failure(
        inputs.spec,
        format!(
            "Go compiler variants selected no valid context for required documents {missing:?}; explicit unresolved variant coverage is required"
        ),
    ))
}

async fn run_go_compiler_world(
    inputs: &GoIndexerRunInputs<'_>,
    execution_root: &Path,
    shard_limits: GoShardLimits,
    expected_languages: &BTreeMap<RepositoryPath, String>,
    plan: Option<&SemanticIndexerVariantPlan>,
    world_ordinal: usize,
) -> Result<GoCompilerWorld, SemanticIndexerRunFailure> {
    let timing_enabled = std::env::var("SNIFF_BENCH_SEMANTIC_TIMING").as_deref() == Ok("1");
    let world_started = Instant::now();
    if timing_enabled {
        eprintln!("sniffbench semantic go timing world={world_ordinal} phase=prepare event=start");
    }
    let GoIndexerRunInputs {
        spec,
        root,
        installed,
        files,
        required_documents,
        repository_content_sha256,
        progress_root,
        ..
    } = *inputs;
    let module_root = go_module_root(spec, execution_root, plan)?;
    let (context, context_invocation, variant) = match plan {
        Some(plan) => {
            let (context, invocation) =
                resolve_go_variant_context(spec, execution_root, installed, plan, &module_root)
                    .await?;
            (context, invocation, plan.index_variant())
        }
        None => {
            let (context, invocation) =
                discover_go_build_context(spec, execution_root, installed).await?;
            (
                context,
                invocation,
                crate::semantic_index::SemanticIndexVariant::Unqualified,
            )
        }
    };
    let default_query = SemanticIndexerCompilerQuery::ProjectPackages;
    let compiler_query = plan
        .map(|plan| &plan.compiler_query)
        .unwrap_or(&default_query);
    let inventory_pattern = match compiler_query {
        SemanticIndexerCompilerQuery::ProjectPackages => "./...".to_string(),
        SemanticIndexerCompilerQuery::ExactSource { source_document } => {
            module_relative_source(&module_root, &source_document.0).map_err(|detail| {
                indexer_failure(
                    spec,
                    SemanticIndexerRunFailureKind::InvalidInput,
                    SemanticIndexerRunPhase::RepositoryValidation,
                    detail,
                )
            })?
        }
        SemanticIndexerCompilerQuery::ExactSources { .. } => {
            return Err(indexer_failure(
                spec,
                SemanticIndexerRunFailureKind::InvalidInput,
                SemanticIndexerRunPhase::RepositoryValidation,
                "Go compiler variant received a TypeScript exact-sources query",
            ));
        }
    };
    let inventory_arguments = vec![
        "-C".to_string(),
        module_root.clone(),
        "list".to_string(),
        format!("-json={GO_LIST_FIELDS}"),
        "-find".to_string(),
        "-mod=readonly".to_string(),
        "-buildvcs=false".to_string(),
        inventory_pattern,
    ];
    let inventory_output = if plan.is_some() {
        run_go_tool_with_environment(
            spec,
            execution_root,
            installed,
            inventory_arguments.clone(),
            "Go package inventory",
            &context,
        )
        .await?
    } else {
        run_go_tool(
            spec,
            execution_root,
            installed,
            inventory_arguments.clone(),
            "Go package inventory",
        )
        .await?
    };
    let inventory_invocation = package_inventory_invocation(
        inventory_arguments.clone(),
        context.clone(),
        inventory_output.stdout_sha256.clone(),
    );
    let mut inventory = parse_go_package_inventory(
        execution_root,
        &module_root,
        compiler_query,
        &inventory_output.stdout,
    )
    .map_err(|detail| go_output_validation_failure(spec, detail, &inventory_output))?;
    let package_inventory_sha256 =
        canonical_sha256(&inventory).map_err(|detail| go_progress_failure(spec, detail))?;
    inventory.retain_semantic_documents(expected_languages);
    if let Some(plan) = plan {
        validate_go_variant_inventory(plan, &inventory)
            .map_err(|detail| go_output_validation_failure(spec, detail, &inventory_output))?;
    }
    let ignored_documents = go_variant_ignored_documents(plan, &inventory);
    if inventory
        .packages
        .iter()
        .all(|package| package.source_documents.is_empty())
    {
        let plan = plan.ok_or_else(|| {
            go_snapshot_assembly_failure(
                spec,
                "unqualified Go semantic indexing selected no repository package",
            )
        })?;
        let index = SemanticIndex {
            format_version: crate::semantic_index::SEMANTIC_INDEX_FORMAT_VERSION,
            repository_root: root.to_string_lossy().replace('\\', "/"),
            provenance: crate::semantic_index::SemanticIndexProvenance {
                format: "go-compiler-empty-world".to_string(),
                tool_name: "go".to_string(),
                tool_version: None,
                arguments: inventory_arguments,
                source_text_encoding: None,
                invocations: vec![context_invocation, inventory_invocation],
                diagnostics: Vec::new(),
            },
            variant,
            documents: BTreeMap::new(),
            symbols: BTreeMap::new(),
            relationships: BTreeSet::new(),
            imports: BTreeSet::new(),
            calls: BTreeSet::new(),
            test_relationships: BTreeSet::new(),
            unresolved_edges: BTreeSet::new(),
        };
        return Ok(GoCompilerWorld {
            index,
            ignored_documents: plan.ignored_documents.clone(),
        });
    }
    let selected_packages = inventory
        .packages
        .into_iter()
        .filter(|package| !package.source_documents.is_empty())
        .collect();
    let shards = plan_go_package_shards_with_limits(selected_packages, shard_limits)
        .map_err(|detail| go_snapshot_assembly_failure(spec, detail))?;

    let document_units = shards
        .iter()
        .enumerate()
        .map(|(index, shard)| {
            SemanticProgressUnit::new(
                format!("document-{index:08}"),
                "document-shard",
                shard.patterns(),
                &shard.source_documents(),
                true,
            )
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|detail| go_progress_failure(spec, detail))?;
    let pairs = shard_pairs(shards.len());
    let pair_units = pairs
        .iter()
        .map(|&(left, right)| {
            let patterns = shards[left]
                .patterns()
                .into_iter()
                .chain(shards[right].patterns())
                .collect();
            let expected_documents = shards[left]
                .source_documents()
                .into_iter()
                .chain(shards[right].source_documents())
                .collect();
            SemanticProgressUnit::new(
                format!("pair-{left:08}-{right:08}"),
                "implementation-pair",
                patterns,
                &expected_documents,
                false,
            )
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|detail| go_progress_failure(spec, detail))?;
    let assembly_units = document_units
        .iter()
        .chain(&pair_units)
        .cloned()
        .collect::<Vec<_>>();
    let progress = match progress_root {
        Some(progress_root) => {
            let runtime_sha256 = runtime_identity_sha256(spec, execution_root, installed)
                .map_err(|detail| go_progress_failure(spec, detail))?;
            let file_scope_sha256 = file_scope_sha256(root, files, required_documents)
                .map_err(|detail| go_progress_failure(spec, detail))?;
            let shard_plan_sha256 = canonical_sha256(&(shard_limits, &shards))
                .map_err(|detail| go_progress_failure(spec, detail))?;
            let scope = SemanticProgressScope::new(SemanticProgressScopeInputs {
                indexer: spec.kind,
                indexer_version: spec.version.to_string(),
                installation_tree_sha256: installed.tree_sha256.clone(),
                runtime_sha256,
                repository_content_sha256: repository_content_sha256.to_string(),
                file_scope_sha256,
                variant: variant.clone(),
                compiler_context: context.clone(),
                compiler_context_sha256: context_invocation.output_sha256.clone(),
                document_partition_sha256: package_inventory_sha256,
                unit_plan_sha256: shard_plan_sha256,
                units: assembly_units.clone(),
            })
            .map_err(|detail| go_progress_failure(spec, detail))?;
            Some(
                SemanticProgressStore::open(&go_progress_root(spec, progress_root, plan)?, scope)
                    .map_err(|detail| go_progress_failure(spec, detail))?,
            )
        }
        None => None,
    };

    let scip = GoScipExecution {
        spec,
        repository_root: root,
        execution_root,
        module_root: &module_root,
        installed,
        expected_languages,
        context: &context,
        variant: &variant,
        compiler_query,
    };
    let mut completed_unit_count = 0;
    let mut merged = None;
    if let Some(progress) = &progress
        && let Some(assembly) = progress
            .load_assembly(root)
            .map_err(|detail| go_progress_failure(spec, detail))?
    {
        completed_unit_count = assembly.completed_unit_count;
        merged = Some(assembly.payload);
    }
    if timing_enabled {
        eprintln!(
            "sniffbench semantic go timing world={world_ordinal} phase=prepare elapsed_ms={} completed_units={completed_unit_count} planned_units={}",
            world_started.elapsed().as_millis(),
            assembly_units.len()
        );
    }
    for (unit_index, (shard, unit)) in shards.iter().zip(&document_units).enumerate() {
        if unit_index < completed_unit_count {
            continue;
        }
        let expected_documents = shard.source_documents();
        log_go_unit_phase_start(
            timing_enabled,
            world_ordinal,
            "document",
            unit_index + 1,
            "load_or_index",
            world_started,
        );
        let started = Instant::now();
        let timing = GoUnitTiming {
            enabled: timing_enabled,
            world: world_ordinal,
            kind: "document",
            unit: unit_index + 1,
        };
        let index = run_or_resume_go_unit(progress.as_ref(), unit, root, spec, timing, || {
            run_go_scip(&scip, shard.patterns(), &expected_documents, true, timing)
        })
        .await?;
        let load_or_index = started.elapsed();
        log_go_unit_phase_start(
            timing_enabled,
            world_ordinal,
            "document",
            unit_index + 1,
            "merge",
            world_started,
        );
        let started = Instant::now();
        match &mut merged {
            Some(merged) => merge_document_shard(merged, index),
            None => begin_document_shard(index).map(|index| merged = Some(index)),
        }
        .map_err(|detail| go_snapshot_assembly_failure(spec, detail))?;
        let merge = started.elapsed();
        completed_unit_count += 1;
        let publish_assembly = should_publish_go_assembly(
            completed_unit_count,
            document_units.len(),
            assembly_units.len(),
        );
        if publish_assembly && progress.is_some() {
            log_go_unit_phase_start(
                timing_enabled,
                world_ordinal,
                "document",
                unit_index + 1,
                "checkpoint",
                world_started,
            );
        }
        let started = Instant::now();
        if let (Some(progress), Some(merged)) = (&progress, &merged)
            && publish_assembly
        {
            progress
                .publish_assembly(&assembly_units[..completed_unit_count], root, merged)
                .map_err(|detail| go_progress_failure(spec, detail))?;
        }
        log_go_unit_timing(
            timing_enabled,
            world_ordinal,
            "document",
            unit_index + 1,
            GoUnitDurations {
                load_or_index,
                merge,
                checkpoint: started.elapsed(),
                checkpointed: progress.is_some() && publish_assembly,
            },
        );
    }
    let document_unit_count = document_units.len();
    for (pair_index, ((left, right), unit)) in pairs.into_iter().zip(&pair_units).enumerate() {
        let unit_index = document_unit_count + pair_index;
        if unit_index < completed_unit_count {
            continue;
        }
        let expected_documents = shards[left]
            .source_documents()
            .into_iter()
            .chain(shards[right].source_documents())
            .collect();
        log_go_unit_phase_start(
            timing_enabled,
            world_ordinal,
            "pair",
            unit_index + 1,
            "load_or_index",
            world_started,
        );
        let started = Instant::now();
        let timing = GoUnitTiming {
            enabled: timing_enabled,
            world: world_ordinal,
            kind: "pair",
            unit: unit_index + 1,
        };
        let pair = run_or_resume_go_unit(progress.as_ref(), unit, root, spec, timing, || {
            run_go_scip(
                &scip,
                unit.patterns.clone(),
                &expected_documents,
                false,
                timing,
            )
        })
        .await?;
        let load_or_index = started.elapsed();
        log_go_unit_phase_start(
            timing_enabled,
            world_ordinal,
            "pair",
            unit_index + 1,
            "merge",
            world_started,
        );
        let started = Instant::now();
        merge_implementation_pair(
            merged.as_mut().ok_or_else(|| {
                go_snapshot_assembly_failure(
                    spec,
                    "implementation-pair assembly omitted every document shard",
                )
            })?,
            pair,
        )
        .map_err(|detail| go_snapshot_assembly_failure(spec, detail))?;
        let merge = started.elapsed();
        completed_unit_count += 1;
        let publish_assembly = should_publish_go_assembly(
            completed_unit_count,
            document_unit_count,
            assembly_units.len(),
        );
        if publish_assembly && progress.is_some() {
            log_go_unit_phase_start(
                timing_enabled,
                world_ordinal,
                "pair",
                unit_index + 1,
                "checkpoint",
                world_started,
            );
        }
        let started = Instant::now();
        if let (Some(progress), Some(merged)) = (&progress, &merged)
            && publish_assembly
        {
            progress
                .publish_assembly(&assembly_units[..completed_unit_count], root, merged)
                .map_err(|detail| go_progress_failure(spec, detail))?;
        }
        log_go_unit_timing(
            timing_enabled,
            world_ordinal,
            "pair",
            unit_index + 1,
            GoUnitDurations {
                load_or_index,
                merge,
                checkpoint: started.elapsed(),
                checkpointed: progress.is_some() && publish_assembly,
            },
        );
    }
    let mut merged = merged.ok_or_else(|| {
        go_snapshot_assembly_failure(spec, "Go semantic assembly omitted every document shard")
    })?;
    merged
        .provenance
        .invocations
        .splice(0..0, [context_invocation, inventory_invocation]);
    if timing_enabled {
        eprintln!(
            "sniffbench semantic go timing world={world_ordinal} phase=complete total_ms={} completed_units={} planned_units={}",
            world_started.elapsed().as_millis(),
            completed_unit_count,
            assembly_units.len()
        );
    }
    Ok(GoCompilerWorld {
        index: merged,
        ignored_documents,
    })
}

fn validate_go_variant_inventory(
    plan: &SemanticIndexerVariantPlan,
    inventory: &super::go_shards::GoPackageInventory,
) -> Result<(), String> {
    let selected = inventory
        .packages
        .iter()
        .flat_map(|package| package.source_documents.iter().cloned())
        .collect::<BTreeSet<_>>();
    let production_selected = selected
        .difference(&inventory.test_documents)
        .cloned()
        .collect::<BTreeSet<_>>();
    let compiler_world_is_empty = selected.is_empty();
    if compiler_world_is_empty && plan.selected_documents.is_empty() {
        let invented_ignored = inventory
            .ignored_documents
            .difference(&plan.ignored_documents)
            .map(|path| path.0.as_str())
            .take(8)
            .collect::<Vec<_>>();
        if invented_ignored.is_empty() {
            return Ok(());
        }
        return Err(format!(
            "Go semantic inventory invented ignored documents for empty variant {}; invented_ignored={invented_ignored:?}",
            plan.identity.0
        ));
    }
    let missing_selected = plan
        .selected_documents
        .difference(&production_selected)
        .map(|path| path.0.as_str())
        .take(8)
        .collect::<Vec<_>>();
    let invented_selected = production_selected
        .difference(&plan.selected_documents)
        .map(|path| path.0.as_str())
        .take(8)
        .collect::<Vec<_>>();
    let invented_ignored = inventory
        .ignored_documents
        .difference(&plan.ignored_documents)
        .map(|path| path.0.as_str())
        .take(8)
        .collect::<Vec<_>>();
    if missing_selected.is_empty() && invented_selected.is_empty() && invented_ignored.is_empty() {
        return Ok(());
    }
    Err(format!(
        "Go semantic inventory disagrees with committed variant {}; missing_selected={missing_selected:?}, invented_selected={invented_selected:?}, invented_ignored={invented_ignored:?}",
        plan.identity.0
    ))
}

fn go_variant_ignored_documents(
    plan: Option<&SemanticIndexerVariantPlan>,
    inventory: &super::go_shards::GoPackageInventory,
) -> BTreeSet<RepositoryPath> {
    // Project-model plans commit production coverage; selected tests refine that
    // cross-context partition when the semantic compiler includes them.
    let selected = inventory
        .packages
        .iter()
        .flat_map(|package| package.source_documents.iter().cloned())
        .collect::<BTreeSet<_>>();
    plan.map(|plan| {
        plan.ignored_documents
            .difference(&selected)
            .cloned()
            .collect()
    })
    .unwrap_or_else(|| inventory.ignored_documents.clone())
}

fn go_progress_root(
    spec: PinnedIndexer,
    progress_root: &Path,
    plan: Option<&SemanticIndexerVariantPlan>,
) -> Result<PathBuf, SemanticIndexerRunFailure> {
    let root = ensure_semantic_progress_family(progress_root, "go")
        .map_err(|detail| go_progress_failure(spec, detail))?;
    let Some(plan) = plan else {
        return Ok(root);
    };
    let identity =
        canonical_sha256(&plan.identity).map_err(|detail| go_progress_failure(spec, detail))?;
    Ok(root.join(identity))
}

fn validate_variant_progress_directories(
    spec: PinnedIndexer,
    progress_root: Option<&Path>,
    plans: &[SemanticIndexerVariantPlan],
) -> Result<(), SemanticIndexerRunFailure> {
    let Some(progress_root) = progress_root else {
        return Ok(());
    };
    let root = progress_root.join("go");
    if !root.exists() {
        return Ok(());
    }
    let expected = plans
        .iter()
        .map(|plan| canonical_sha256(&plan.identity))
        .collect::<Result<BTreeSet<_>, _>>()
        .map_err(|detail| go_progress_failure(spec, detail))?;
    for entry in fs::read_dir(&root).map_err(|error| {
        go_progress_failure(
            spec,
            format!(
                "failed to enumerate Go semantic variant progress {}: {error}",
                root.display()
            ),
        )
    })? {
        let entry = entry.map_err(|error| {
            go_progress_failure(
                spec,
                format!(
                    "failed to inspect Go semantic variant progress {}: {error}",
                    root.display()
                ),
            )
        })?;
        let name = entry.file_name().into_string().map_err(|_| {
            go_progress_failure(spec, "Go semantic variant progress has a non-UTF-8 name")
        })?;
        let metadata = fs::symlink_metadata(entry.path()).map_err(|error| {
            go_progress_failure(
                spec,
                format!(
                    "failed to inspect Go semantic variant progress {}: {error}",
                    entry.path().display()
                ),
            )
        })?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() || !expected.contains(&name) {
            return Err(go_progress_failure(
                spec,
                format!(
                    "Go semantic variant progress contains an entry outside the committed variant ledger: {}",
                    entry.path().display()
                ),
            ));
        }
    }
    Ok(())
}

async fn run_or_resume_go_unit<F, Future>(
    progress: Option<&SemanticProgressStore>,
    unit: &SemanticProgressUnit,
    repository_root: &Path,
    spec: PinnedIndexer,
    timing: GoUnitTiming,
    run: F,
) -> Result<SemanticIndex, SemanticIndexerRunFailure>
where
    F: FnOnce() -> Future,
    Future: std::future::Future<Output = Result<SemanticIndex, SemanticIndexerRunFailure>>,
{
    timing.start("checkpoint-load");
    let started = Instant::now();
    if let Some(progress) = progress
        && let Some(index) = progress
            .load(unit, repository_root)
            .map_err(|detail| go_progress_failure(spec, detail))?
    {
        timing.finish("checkpoint-load", started.elapsed());
        return Ok(index);
    }
    timing.finish("checkpoint-load", started.elapsed());
    let index = run().await?;
    if let Some(progress) = progress {
        timing.start("checkpoint-publish");
        let started = Instant::now();
        progress
            .publish(unit, repository_root, &index)
            .map_err(|detail| go_progress_failure(spec, detail))?;
        timing.finish("checkpoint-publish", started.elapsed());
    }
    Ok(index)
}

fn go_progress_failure(
    spec: PinnedIndexer,
    detail: impl Into<String>,
) -> SemanticIndexerRunFailure {
    indexer_failure(
        spec,
        SemanticIndexerRunFailureKind::InfrastructureFailed,
        SemanticIndexerRunPhase::IntegrityVerification,
        detail,
    )
}

pub(super) fn runtime_identity_sha256(
    spec: PinnedIndexer,
    execution_root: &Path,
    installed: &InstalledIndexer,
) -> Result<String, String> {
    let prepared =
        build_indexer_sandbox_command(spec, execution_root, installed, Vec::new(), None)?;
    let mut identities = runtime_file_identities(&prepared.runtime_files)?
        .into_iter()
        .map(|identity| (identity.length, identity.sha256))
        .collect::<Vec<_>>();
    identities.sort();
    canonical_sha256(&(spec.version, &installed.tree_sha256, identities))
}

fn file_scope_sha256(
    root: &Path,
    files: &[FileRecord],
    required_documents: &[FileRecord],
) -> Result<String, String> {
    fn records(
        root: &Path,
        files: &[FileRecord],
    ) -> Result<Vec<(RepositoryPath, String, String)>, String> {
        let mut records = files
            .iter()
            .map(|file| {
                Ok((
                    repository_relative_path(root, Path::new(&file.file_path))?,
                    file.language.clone(),
                    format!("{:x}", Sha256::digest(file.source.as_bytes())),
                ))
            })
            .collect::<Result<Vec<_>, String>>()?;
        records.sort();
        Ok(records)
    }
    canonical_sha256(&(records(root, files)?, records(root, required_documents)?))
}

fn canonical_sha256<T: Serialize>(value: &T) -> Result<String, String> {
    serde_json::to_vec(value)
        .map(|bytes| format!("{:x}", Sha256::digest(bytes)))
        .map_err(|error| format!("failed to serialize Go semantic progress identity: {error}"))
}

fn go_snapshot_assembly_failure(
    spec: PinnedIndexer,
    detail: impl Into<String>,
) -> SemanticIndexerRunFailure {
    indexer_failure(
        spec,
        SemanticIndexerRunFailureKind::IncompleteOutput,
        SemanticIndexerRunPhase::SnapshotAssembly,
        detail,
    )
}

#[cfg(test)]
#[path = "semantic_indexer_go_runner_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/semantic_indexer_go_input_bindings.rs"]
mod input_binding_tests;
