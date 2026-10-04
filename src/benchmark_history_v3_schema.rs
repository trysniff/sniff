use serde::{Deserialize, Serialize};

pub const HISTORICAL_V3_PROTOCOL_SCHEMA_VERSION: u32 = 6;
pub const HISTORICAL_V3_MODEL_PROTOCOL_SCHEMA_VERSION: u32 = 7;
pub const HISTORICAL_V3_PUBLIC_ID_CENSUS_PROTOCOL_SCHEMA_VERSION: u32 = 8;
pub const HISTORICAL_V3_PUBLIC_ID_CENSUS_V2_PROTOCOL_SCHEMA_VERSION: u32 = 9;
pub const HISTORICAL_V3_SOURCE_EXPOSURE_PROTOCOL_SCHEMA_VERSION: u32 = 10;
pub const HISTORICAL_V3_REPOSITORY_CREATED_AFTER_UTC: &str = "2026-08-07T20:46:11Z";
pub const HISTORICAL_V3_STREAM_TASK_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoricalV3Language {
    Go,
    JavaScript,
    Kotlin,
    Python,
    Rust,
    TypeScript,
}

impl HistoricalV3Language {
    pub(super) const ALL: [Self; 6] = [
        Self::Go,
        Self::JavaScript,
        Self::Kotlin,
        Self::Python,
        Self::Rust,
        Self::TypeScript,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoricalV3SourceKind {
    PublicIdCensus,
    PublicIdCensusV2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoricalV3AllowedMetadataField {
    RepositoryId,
    PullRequestNumber,
    CreatedAt,
    UpdatedAt,
    ClosedAt,
    MergedAt,
    BaseCommit,
    HeadCommit,
    MergeCommit,
    ParentCommits,
    ArtifactIdentity,
}

impl HistoricalV3AllowedMetadataField {
    pub(super) const ALL: [Self; 11] = [
        Self::RepositoryId,
        Self::PullRequestNumber,
        Self::CreatedAt,
        Self::UpdatedAt,
        Self::ClosedAt,
        Self::MergedAt,
        Self::BaseCommit,
        Self::HeadCommit,
        Self::MergeCommit,
        Self::ParentCommits,
        Self::ArtifactIdentity,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoricalV3ForbiddenMetadataField {
    Title,
    Body,
    IssueText,
    Comments,
    Reviews,
    Reactions,
    Labels,
    Assignees,
    Popularity,
    AuthorIdentity,
    GeneratedSummary,
}

impl HistoricalV3ForbiddenMetadataField {
    pub(super) const ALL: [Self; 11] = [
        Self::Title,
        Self::Body,
        Self::IssueText,
        Self::Comments,
        Self::Reviews,
        Self::Reactions,
        Self::Labels,
        Self::Assignees,
        Self::Popularity,
        Self::AuthorIdentity,
        Self::GeneratedSummary,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoricalV3MechanicalRequirement {
    ImmutableRevisionsMaterialize,
    PatchReproducesMerge,
    ChangedProductionMethodResolves,
    CompilerSourceAndSemanticCensus,
    RepositoryMethodBounds,
    NetProductionReductionOrConsolidation,
    PublicSurfacePreserved,
    IdenticalTestsPass,
    NonProductionOnlyChangesExcluded,
}

impl HistoricalV3MechanicalRequirement {
    pub(super) const ALL: [Self; 9] = [
        Self::ImmutableRevisionsMaterialize,
        Self::PatchReproducesMerge,
        Self::ChangedProductionMethodResolves,
        Self::CompilerSourceAndSemanticCensus,
        Self::RepositoryMethodBounds,
        Self::NetProductionReductionOrConsolidation,
        Self::PublicSurfacePreserved,
        Self::IdenticalTestsPass,
        Self::NonProductionOnlyChangesExcluded,
    ];
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoricalV3SourceFrameBinding {
    pub language: HistoricalV3Language,
    pub frame_id: String,
    pub policy_sha256: String,
    pub manifest_sha256: String,
    pub frame_sha256: String,
    pub repository_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoricalV3CandidateWindow {
    pub merged_at_or_after_utc: String,
    pub merged_before_utc: String,
    pub github_api_version: String,
    pub partition: String,
    pub pagination: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoricalV3StopRule {
    pub accepted_target_per_language: usize,
    pub distinct_repository_floor_per_language: usize,
    pub accepted_case_cap_per_repository: usize,
    pub reviewable_candidate_cap_per_repository: usize,
    pub adjudication_cap_per_language: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoricalV3MechanicalPolicy {
    pub production_method_minimum: usize,
    pub production_method_maximum: usize,
    pub generated_path_segments: Vec<String>,
    pub vendored_path_segments: Vec<String>,
    pub documentation_path_segments: Vec<String>,
    pub fixture_path_segments: Vec<String>,
    pub test_path_segments: Vec<String>,
    pub test_file_suffixes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoricalV3TestRecipeSelector {
    NodePackage,
    Cargo,
    GoModule,
    PythonUv,
    PythonPoetry,
    PythonPdm,
    PythonHashedRequirements,
    GradleWrapper,
}

impl HistoricalV3TestRecipeSelector {
    pub(super) const ALL: [Self; 8] = [
        Self::NodePackage,
        Self::Cargo,
        Self::GoModule,
        Self::PythonUv,
        Self::PythonPoetry,
        Self::PythonPdm,
        Self::PythonHashedRequirements,
        Self::GradleWrapper,
    ];
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoricalV3TestEnvironmentBinding {
    pub language: HistoricalV3Language,
    pub image_digest: String,
    pub toolchain_manifest_sha256: String,
    pub dependency_store_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoricalV3TestRecipePolicy {
    pub selector_contract: String,
    pub selectors: Vec<HistoricalV3TestRecipeSelector>,
    pub maximum_input_file_bytes: u64,
    pub maximum_total_input_bytes: u64,
    pub execution_platform: String,
    pub network_disabled_during_tests: bool,
    pub environments: Vec<HistoricalV3TestEnvironmentBinding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoricalV3IdenticalTestPolicy {
    pub execution_contract: String,
    pub cpu_limit_millis: u64,
    pub memory_limit_bytes: u64,
    pub process_limit: u64,
    pub temporary_filesystem_bytes: u64,
    pub preparation_command_timeout_seconds: u64,
    pub test_command_timeout_seconds: u64,
    pub retained_output_bytes: usize,
    pub network_disabled_during_all_commands: bool,
    pub ephemeral_container_filesystem: bool,
    pub host_source_mounts_forbidden: bool,
    pub all_capabilities_dropped: bool,
    pub no_new_privileges: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoricalV3HumanReviewPolicy {
    pub source_only_review: bool,
    pub independent_reviewers: usize,
    pub distinct_dispute_resolver: bool,
    pub reviewers_must_not_see_sniff_output: bool,
    pub reviewers_must_not_see_repository_identity: bool,
    pub reviewers_must_not_see_change_metadata: bool,
    pub reviewers_must_not_see_each_other_labels: bool,
    pub human_only_review: bool,
    pub complete_source_context_required: bool,
    pub behavior_evidence_required: bool,
    pub exact_before_mechanism_required: bool,
    pub exact_after_removal_required: bool,
    pub relocation_check_required: bool,
    pub simpler_counterfactual_required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoricalV3ModelReviewPolicy {
    pub source_only_review: bool,
    pub independent_reviewers: usize,
    pub approved_prompt_sha256: String,
    pub prompt_public_url: String,
    pub exact_presented_material_record_required: bool,
    pub invocation_response_record_required: bool,
    pub disagreements_remain_unresolved: bool,
    pub human_gold_claim_forbidden: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoricalV3Protocol {
    pub schema_version: u32,
    pub protocol_id: String,
    pub protocol_contract: String,
    pub ranking_domain: String,
    pub ranking_seed: String,
    pub prior_benchmark_identity_seal_sha256: String,
    pub repository_created_after_utc: String,
    pub languages: Vec<HistoricalV3Language>,
    pub source_frames: Vec<HistoricalV3SourceFrameBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_kind: Option<HistoricalV3SourceKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_exposure_policy: Option<super::super::SourceExposureProtocolPolicy>,
    pub candidate_window: HistoricalV3CandidateWindow,
    pub allowed_metadata_fields: Vec<HistoricalV3AllowedMetadataField>,
    pub forbidden_metadata_fields: Vec<HistoricalV3ForbiddenMetadataField>,
    pub mechanical_requirements: Vec<HistoricalV3MechanicalRequirement>,
    pub mechanical_policy: HistoricalV3MechanicalPolicy,
    pub test_recipe_policy: HistoricalV3TestRecipePolicy,
    pub identical_test_policy: HistoricalV3IdenticalTestPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_review_policy: Option<HistoricalV3HumanReviewPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_review_policy: Option<HistoricalV3ModelReviewPolicy>,
    pub stop_rule: HistoricalV3StopRule,
    pub no_fallbacks: bool,
    pub model_access_forbidden: bool,
    pub sniff_output_access_forbidden: bool,
    pub protocol_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoricalV3CandidateIdentity {
    pub language: HistoricalV3Language,
    pub repository_id: u64,
    pub pull_request_number: u64,
    pub base_commit: String,
    pub head_commit: String,
    pub merge_commit: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoricalV3CandidateTask {
    pub stream_rank: usize,
    pub identity: HistoricalV3CandidateIdentity,
    pub rank_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoricalV3StreamTask {
    pub schema_version: u32,
    pub stream_contract: String,
    pub protocol_sha256: String,
    pub candidates: Vec<HistoricalV3CandidateTask>,
    pub task_sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoricalV3ReviewDisposition {
    Accepted,
    Rejected,
    Disputed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoricalV3ReviewRecord {
    pub stream_rank: usize,
    pub rank_sha256: String,
    pub language: HistoricalV3Language,
    pub repository_id: u64,
    pub disposition: HistoricalV3ReviewDisposition,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum HistoricalV3StopStatus {
    Continue {
        reviewed: usize,
        accepted: usize,
        distinct_accepted_repositories: usize,
    },
    TargetReached {
        reviewed_prefix: usize,
        accepted: usize,
        distinct_accepted_repositories: usize,
    },
    FailedAdjudicationCap {
        reviewed: usize,
        accepted: usize,
        distinct_accepted_repositories: usize,
    },
    FailedSourceExhausted {
        reviewed: usize,
        accepted: usize,
        distinct_accepted_repositories: usize,
    },
}
