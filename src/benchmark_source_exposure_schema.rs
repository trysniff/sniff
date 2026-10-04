use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceExposureClaimKind {
    SourceExposure,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceExposureLedgerScope {
    FrozenPriorDeclarationsOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceExposureContentKnowledge {
    NotAssessedByThisLedger,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceExposureHistoricalProof {
    NotIssued,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposurePriorMembership {
    pub partition: String,
    pub source_artifact_sha256: String,
    /// Position in the canonical sealed partition, not an original source row.
    pub seal_entry_index: usize,
    pub prior_name: String,
    /// A declared prior stays excluded regardless of clone/transfer outcome.
    pub content_knowledge: SourceExposureContentKnowledge,
}

/// Base exclusion provenance only. Additional exposure and candidate binding
/// must be replayed by the distinct v10 admission path before publication.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureLedger {
    pub schema_version: u32,
    pub contract: String,
    pub claim_kind: SourceExposureClaimKind,
    pub scope: SourceExposureLedgerScope,
    pub cutoff_utc: String,
    pub prior_seal_sha256: String,
    pub prior_memberships: Vec<SourceExposurePriorMembership>,
    pub excluded_repositories: Vec<String>,
    pub pilot_assignments_sha256: String,
    pub excluded_pilot_method_ids: Vec<String>,
    pub historical_identity_proof: SourceExposureHistoricalProof,
    pub publication_qualified: bool,
    pub ledger_sha256: String,
}
