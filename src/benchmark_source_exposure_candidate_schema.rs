use super::{
    HistoricalV3Language, HistoricalV3ResolvablePopulationAudit, SourceExposureClaimKind,
    SourceExposureHistoricalProof,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceExposureCandidateFrameScope {
    CensusCreationAndRecordedNameExclusionsOnly,
}

/// Current census metadata, never a historical repository identity/alias witness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureCensusCandidate {
    pub source_row_index: usize,
    pub repository_id: u64,
    pub name_with_owner: String,
    pub created_at_utc: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureCandidateFrame {
    pub language: HistoricalV3Language,
    pub frame_id: String,
    pub source_frame_artifact_path: String,
    pub source_frame_artifact_sha256: String,
    pub repository_count: usize,
    pub excluded_frozen_name_count: usize,
    pub excluded_recorded_name_count: usize,
    pub candidates: Vec<SourceExposureCensusCandidate>,
}

/// Necessary census/name-exclusion binding, not complete candidate admission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureCandidateFrameAudit {
    pub schema_version: u32,
    pub contract: String,
    pub claim_kind: SourceExposureClaimKind,
    pub scope: SourceExposureCandidateFrameScope,
    pub protocol_sha256: String,
    pub base_ledger_sha256: String,
    pub observation_ledger_sha256: String,
    pub cutoff_utc: String,
    pub source_manifest_sha256: String,
    pub resolvable_population: HistoricalV3ResolvablePopulationAudit,
    pub frames: Vec<SourceExposureCandidateFrame>,
    pub excluded_method_ids: Vec<String>,
    pub historical_identity_proof: SourceExposureHistoricalProof,
    pub candidate_admission_issued: bool,
    pub publication_qualified: bool,
    pub audit_sha256: String,
}
