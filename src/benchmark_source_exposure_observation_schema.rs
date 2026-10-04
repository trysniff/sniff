use super::{SourceExposureClaimKind, SourceExposureHistoricalProof};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceExposureObservationKind {
    SelectionDeclared,
    MetadataObserved,
    SourceReceived,
    SourceReviewed,
    LabelsObserved,
    PartialOrUnknownTransfer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceExposureRetainedSourceState {
    NotAssessed,
    Available,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceExposureReceiptKind {
    SelectionRecord,
    MetadataRecord,
    TransferRecord,
    ReviewRecord,
    LabelRecord,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureObservationArtifact {
    pub artifact_path: String,
    pub artifact_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureObservationReceipt {
    pub kind: SourceExposureReceiptKind,
    pub artifact: SourceExposureObservationArtifact,
}

/// A recorded event, not authentication of historical identity or a review label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureObservationRecord {
    pub schema_version: u32,
    pub contract: String,
    pub observation_id: String,
    pub repository_name: String,
    pub kind: SourceExposureObservationKind,
    #[serde(deserialize_with = "deserialize_observed_at")]
    pub observed_at_utc: Option<String>,
    pub retained_source_state: SourceExposureRetainedSourceState,
    pub excluded_method_ids: Vec<String>,
    pub retained_source_blobs: Vec<SourceExposureObservationArtifact>,
    pub receipts: Vec<SourceExposureObservationReceipt>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureObservationCatalog {
    pub schema_version: u32,
    pub contract: String,
    pub closed_at_utc: String,
    pub observations: Vec<SourceExposureObservationArtifact>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureBoundObservation {
    pub catalog_entry_index: usize,
    pub artifact: SourceExposureObservationArtifact,
    pub record: SourceExposureObservationRecord,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceExposureObservationScope {
    FrozenPriorAndRecordedObservationsOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceExposureKnowledge {
    IncompleteKnownExposureOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureObservationLedger {
    pub schema_version: u32,
    pub contract: String,
    pub claim_kind: SourceExposureClaimKind,
    pub scope: SourceExposureObservationScope,
    pub base_ledger_sha256: String,
    pub cutoff_utc: String,
    pub catalog_sha256: String,
    pub closed_at_utc: String,
    pub previous_ledger_sha256: Option<String>,
    pub observations: Vec<SourceExposureBoundObservation>,
    pub excluded_repositories: Vec<String>,
    pub excluded_method_ids: Vec<String>,
    pub retained_source_sha256s: Vec<String>,
    pub unknown_observation_time_count: usize,
    pub exposure_knowledge: SourceExposureKnowledge,
    pub historical_identity_proof: SourceExposureHistoricalProof,
    pub publication_qualified: bool,
    pub ledger_sha256: String,
}

fn deserialize_observed_at<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(deserializer)
}
