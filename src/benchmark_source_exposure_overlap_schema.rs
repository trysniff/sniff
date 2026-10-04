use super::{
    SourceExposureCandidateSourceAudit, SourceExposureClaimKind, SourceExposureHistoricalProof,
    SourceExposureKnowledge, SourceExposureRetainedMatchRule, SourceExposureRetainedSourceIndex,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SourceExposureExactOverlap {
    File {
        candidate_file_index: usize,
        retained_file_index: usize,
    },
    ParsedMethod {
        candidate_file_index: usize,
        candidate_method_index: usize,
        retained_file_index: usize,
        retained_method_index: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceExposureOverlapDisposition {
    RecordedExactOverlap,
    NoRecordedExactOverlap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceExposureOverlapScope {
    RecordedRetainedByteFingerprintsOnly,
}

/// No match is not absence of exposure, historical proof or admission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureRetainedOverlapAudit {
    pub schema_version: u32,
    pub contract: String,
    pub claim_kind: SourceExposureClaimKind,
    pub scope: SourceExposureOverlapScope,
    pub match_rule: SourceExposureRetainedMatchRule,
    pub candidate_source: SourceExposureCandidateSourceAudit,
    pub retained_index: SourceExposureRetainedSourceIndex,
    pub disposition: SourceExposureOverlapDisposition,
    pub matches: Vec<SourceExposureExactOverlap>,
    pub exposure_knowledge: SourceExposureKnowledge,
    pub historical_identity_proof: SourceExposureHistoricalProof,
    pub candidate_admission_issued: bool,
    pub publication_qualified: bool,
    pub audit_sha256: String,
}
