use crate::benchmark::release::{
    HistoricalV3CandidateIdentity, SourceExposureClaimKind, SourceExposureGitObjectFormat,
    SourceExposureHistoricalProof, SourceExposureObservationArtifact, SourceExposureRevisionKind,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureExportFile {
    pub repository_path: String,
    pub mode: String,
    pub blob_oid: String,
    pub original_artifact: SourceExposureObservationArtifact,
    pub byte_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureExportSnapshot {
    pub revision: SourceExposureRevisionKind,
    pub commit_oid: String,
    pub tree_oid: String,
    pub files: Vec<SourceExposureExportFile>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceExposureExportScope {
    ReplayedCompleteRegularTreeBytesOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceExposureExportModeFidelity {
    PosixPermissionsEnforced,
    GitModesRecordedOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureCandidateExportAudit {
    pub schema_version: u32,
    pub contract: String,
    pub claim_kind: SourceExposureClaimKind,
    pub scope: SourceExposureExportScope,
    pub mode_fidelity: SourceExposureExportModeFidelity,
    pub protocol_sha256: String,
    pub collection_audit_sha256: String,
    pub source_audit_sha256: String,
    pub stream_rank: usize,
    pub rank_sha256: String,
    pub identity: HistoricalV3CandidateIdentity,
    pub object_format: SourceExposureGitObjectFormat,
    pub snapshots: Vec<SourceExposureExportSnapshot>,
    pub exported_byte_count: u64,
    pub historical_identity_proof: SourceExposureHistoricalProof,
    pub candidate_admission_issued: bool,
    pub publication_qualified: bool,
    pub audit_sha256: String,
}
