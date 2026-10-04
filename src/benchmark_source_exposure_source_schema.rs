use super::{
    HistoricalV3CandidateIdentity, SourceExposureCandidateCollectionAudit, SourceExposureClaimKind,
    SourceExposureHistoricalProof, SourceExposureObservationArtifact, SourceExposureRetainedMethod,
    SourceExposureRetainedParserRecipe,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceExposureGitObjectKind {
    Commit,
    Tree,
    Blob,
}

impl SourceExposureGitObjectKind {
    pub(super) fn git_name(self) -> &'static str {
        match self {
            Self::Commit => "commit",
            Self::Tree => "tree",
            Self::Blob => "blob",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceExposureGitObjectFormat {
    Sha1,
    Sha256,
}

impl SourceExposureGitObjectFormat {
    pub(super) fn git_name(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
        }
    }

    pub(super) fn oid_length(self) -> usize {
        match self {
            Self::Sha1 => 40,
            Self::Sha256 => 64,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureRawGitObject {
    pub kind: SourceExposureGitObjectKind,
    pub oid: String,
    pub artifact: SourceExposureObservationArtifact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceExposureRevisionKind {
    Base,
    Head,
    Merge,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureGitTreeEntry {
    pub mode: String,
    pub kind: String,
    pub oid: String,
    pub repository_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureRevisionSnapshot {
    pub revision: SourceExposureRevisionKind,
    pub commit_oid: String,
    pub tree_oid: String,
    pub entries: Vec<SourceExposureGitTreeEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureGitObjectCatalog {
    pub schema_version: u32,
    pub contract: String,
    pub collection_audit_sha256: String,
    pub stream_rank: usize,
    pub rank_sha256: String,
    pub identity: HistoricalV3CandidateIdentity,
    pub object_format: SourceExposureGitObjectFormat,
    pub merge_parents: Vec<String>,
    pub snapshots: Vec<SourceExposureRevisionSnapshot>,
    pub objects: Vec<SourceExposureRawGitObject>,
    pub original_patch: SourceExposureObservationArtifact,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureGitObjectReceipt {
    pub object: SourceExposureRawGitObject,
    pub original_byte_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureRevisionFile {
    pub revision: SourceExposureRevisionKind,
    pub repository_path: String,
    pub blob_oid: String,
    pub artifact: SourceExposureObservationArtifact,
    pub language: String,
    pub source_byte_count: usize,
    pub methods: Vec<SourceExposureRetainedMethod>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceExposureCandidateSourceScope {
    RecordedCandidateRevisionFilesOnly,
}

/// Original Git/source replay only: no reuse, semantic-context or admission claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceExposureCandidateSourceAudit {
    pub schema_version: u32,
    pub contract: String,
    pub claim_kind: SourceExposureClaimKind,
    pub scope: SourceExposureCandidateSourceScope,
    pub collection_audit: SourceExposureCandidateCollectionAudit,
    pub catalog_artifact: SourceExposureObservationArtifact,
    pub catalog: SourceExposureGitObjectCatalog,
    pub objects: Vec<SourceExposureGitObjectReceipt>,
    pub files: Vec<SourceExposureRevisionFile>,
    pub parser_recipe: SourceExposureRetainedParserRecipe,
    pub patch_byte_count: usize,
    pub historical_identity_proof: SourceExposureHistoricalProof,
    pub candidate_admission_issued: bool,
    pub publication_qualified: bool,
    pub audit_sha256: String,
}
