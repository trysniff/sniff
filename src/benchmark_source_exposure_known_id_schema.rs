use super::{
    HistoricalV3PriorTemporalObligation, SourceExposureCandidateFrame, SourceExposureClaimKind,
    SourceExposureHistoricalProof,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceExposureKnownIdScope {
    SourceBackedKnownRepositoryIdsOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureKnownRepositoryId {
    pub repository_id: u64,
    pub node_id: String,
    pub created_at_utc: String,
    /// Positions in the retained coverage obligations, not dataset row numbers.
    pub coverage_obligation_indices: Vec<usize>,
}

/// Preserves all obligations; lack of an ID is explicit, never no exposure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureKnownIdLedger {
    pub schema_version: u32,
    pub contract: String,
    pub claim_kind: SourceExposureClaimKind,
    pub scope: SourceExposureKnownIdScope,
    pub base_ledger_sha256: String,
    pub coverage_sha256: String,
    pub prior_seal_sha256: String,
    pub cutoff_utc: String,
    pub obligations: Vec<HistoricalV3PriorTemporalObligation>,
    pub known_repository_ids: Vec<SourceExposureKnownRepositoryId>,
    pub replayed_without_repository_id_indices: Vec<usize>,
    pub unresolved_original_entity_indices: Vec<usize>,
    pub excluded_repositories: Vec<String>,
    pub excluded_pilot_method_ids: Vec<String>,
    pub historical_identity_proof: SourceExposureHistoricalProof,
    pub publication_qualified: bool,
    pub ledger_sha256: String,
}

/// An ID-exclusion check on verified census frames, not full admission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureKnownIdCandidateAudit {
    pub schema_version: u32,
    pub contract: String,
    pub claim_kind: SourceExposureClaimKind,
    pub scope: SourceExposureKnownIdScope,
    pub protocol_sha256: String,
    pub base_ledger_sha256: String,
    pub observation_ledger_sha256: String,
    pub coverage_sha256: String,
    pub known_id_ledger_sha256: String,
    pub candidate_frame_audit_sha256: String,
    pub cutoff_utc: String,
    pub frames: Vec<SourceExposureCandidateFrame>,
    pub excluded_method_ids: Vec<String>,
    pub historical_identity_proof: SourceExposureHistoricalProof,
    pub candidate_admission_issued: bool,
    pub publication_qualified: bool,
    pub audit_sha256: String,
}
