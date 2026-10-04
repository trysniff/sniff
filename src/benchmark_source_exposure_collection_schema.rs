use super::{
    HistoricalV3CandidateCollectionManifest, HistoricalV3CandidateIdentity,
    SourceExposureCandidateFrameAudit, SourceExposureClaimKind, SourceExposureHistoricalProof,
    SourceExposureKnownIdCandidateAudit,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceExposureCollectionScope {
    RecordedPullRequestPagesOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureCollectionPage {
    pub artifact_path: String,
    pub artifact_sha256: String,
    pub artifact_bytes: u64,
    pub request_sha256: String,
    pub response_sha256: String,
    pub checkpoint_sha256: String,
}

/// Original-page replay, not source reuse, historical proof or admission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureCandidateCollectionAudit {
    pub schema_version: u32,
    pub contract: String,
    pub claim_kind: SourceExposureClaimKind,
    pub scope: SourceExposureCollectionScope,
    pub frame_audit: SourceExposureCandidateFrameAudit,
    pub known_id_audit: SourceExposureKnownIdCandidateAudit,
    pub manifest: HistoricalV3CandidateCollectionManifest,
    pub candidates: Vec<HistoricalV3CandidateIdentity>,
    pub pages: Vec<SourceExposureCollectionPage>,
    pub historical_identity_proof: SourceExposureHistoricalProof,
    pub candidate_admission_issued: bool,
    pub publication_qualified: bool,
    pub audit_sha256: String,
}
