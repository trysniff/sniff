use super::{
    SourceExposureBoundObservation, SourceExposureClaimKind, SourceExposureHistoricalProof,
    SourceExposureKnowledge, SourceExposureObservationArtifact, SourceExposurePriorMembership,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureRetainedFileDescriptor {
    pub observation_index: usize,
    pub retained_blob_index: usize,
    pub repository_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureRetainedFileCatalog {
    pub schema_version: u32,
    pub contract: String,
    pub observation_ledger_sha256: String,
    pub files: Vec<SourceExposureRetainedFileDescriptor>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceExposureRetainedScope {
    RecordedRetainedSourceFilesOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceExposureRetainedMatchRule {
    ExactNonemptyFileAndParsedMethodBytesV1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceExposureRetainedParserRecipe {
    CheckedBoundedMethodsV1,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureRetainedMethod {
    pub method_index: usize,
    pub name: String,
    pub start_line: usize,
    pub end_line: usize,
    pub source_byte_count: usize,
    pub source_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureRetainedFile {
    pub descriptor: SourceExposureRetainedFileDescriptor,
    pub repository_name: String,
    pub artifact: SourceExposureObservationArtifact,
    pub language: String,
    pub source_byte_count: usize,
    pub methods: Vec<SourceExposureRetainedMethod>,
}

/// Known retained files only, never a complete source-admission credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureRetainedSourceIndex {
    pub schema_version: u32,
    pub contract: String,
    pub claim_kind: SourceExposureClaimKind,
    pub scope: SourceExposureRetainedScope,
    pub match_rule: SourceExposureRetainedMatchRule,
    pub parser_recipe: SourceExposureRetainedParserRecipe,
    pub base_ledger_sha256: String,
    pub observation_ledger_sha256: String,
    pub file_catalog_sha256: String,
    pub cutoff_utc: String,
    pub prior_memberships: Vec<SourceExposurePriorMembership>,
    pub observations: Vec<SourceExposureBoundObservation>,
    pub excluded_repositories: Vec<String>,
    pub excluded_method_ids: Vec<String>,
    pub files: Vec<SourceExposureRetainedFile>,
    pub exposure_knowledge: SourceExposureKnowledge,
    pub historical_identity_proof: SourceExposureHistoricalProof,
    pub candidate_admission_qualified: bool,
    pub publication_qualified: bool,
    pub index_sha256: String,
}
