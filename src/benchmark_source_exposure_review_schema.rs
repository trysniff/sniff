use super::{
    HistoricalV3CandidateIdentity, SourceExposureClaimKind, SourceExposureHistoricalProof,
    SourceExposureRevisionKind,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceExposureReviewParserRecipe {
    ProductionNamedCallableReviewV1,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureReviewUnit {
    pub parser_unit_id: String,
    pub method_index: usize,
    pub name: String,
    pub start_line: usize,
    pub end_line: usize,
    pub source_byte_count: usize,
    pub source_sha256: String,
    pub is_exported: bool,
    pub loc: usize,
    pub param_count: usize,
    pub nesting_depth: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureReviewFile {
    pub repository_path: String,
    pub blob_oid: String,
    pub source_byte_count: u64,
    pub source_sha256: String,
    pub language: String,
    pub methods: Vec<SourceExposureReviewUnit>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureReviewSnapshot {
    pub revision: SourceExposureRevisionKind,
    pub commit_oid: String,
    pub files: Vec<SourceExposureReviewFile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureReviewCensusAudit {
    pub schema_version: u32,
    pub contract: String,
    pub claim_kind: SourceExposureClaimKind,
    pub parser_recipe: SourceExposureReviewParserRecipe,
    pub export_audit_sha256: String,
    pub protocol_sha256: String,
    pub collection_audit_sha256: String,
    pub source_audit_sha256: String,
    pub stream_rank: usize,
    pub rank_sha256: String,
    pub identity: HistoricalV3CandidateIdentity,
    pub snapshots: Vec<SourceExposureReviewSnapshot>,
    pub source_file_count: usize,
    pub method_count: usize,
    pub source_byte_count: u64,
    pub method_source_byte_count: u64,
    pub compiler_context_complete: bool,
    pub historical_identity_proof: SourceExposureHistoricalProof,
    pub candidate_admission_issued: bool,
    pub publication_qualified: bool,
    pub audit_sha256: String,
}
