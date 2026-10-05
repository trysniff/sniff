use super::source_exposure_known_ids::{bounded_commit, read_structural, require_absolute};
use super::source_exposure_output::write_compact_json_new;
use super::{
    HistoricalV3Protocol, SourceExposureCandidateSourceAudit, SourceExposureCandidateSourceScope,
    SourceExposureClaimKind, SourceExposureGitObjectCatalog, SourceExposureHistoricalProof,
    SourceExposureObservationArtifact, SourceExposureRetainedParserRecipe,
    VerifiedSourceExposureCandidateCollection, validate_historical_v3_protocol,
};
use std::path::Path;

#[path = "benchmark_source_exposure_source_files.rs"]
mod files;
#[path = "benchmark_source_exposure_source_io.rs"]
mod io;
#[path = "benchmark_source_exposure_source_objects.rs"]
mod objects;
#[path = "benchmark_source_exposure_source_runtime.rs"]
mod runtime;
#[path = "benchmark_source_exposure_source_trees.rs"]
mod trees;

const CONTRACT: &str = "sniffbench-source-exposure-candidate-source-v1";
const CATALOG_CONTRACT: &str = "sniffbench-source-exposure-git-object-catalog-v1";

#[path = "benchmark_source_exposure_export.rs"]
mod export;
pub use export::*;

pub struct SourceExposureCandidateSourceInputs<'a> {
    pub artifact_root: &'a Path,
    pub catalog_artifact: &'a SourceExposureObservationArtifact,
    pub trusted_git_executable: &'a Path,
    pub scratch_root: &'a Path,
}

pub struct VerifiedSourceExposureCandidateSource {
    audit: SourceExposureCandidateSourceAudit,
}

impl VerifiedSourceExposureCandidateSource {
    pub fn audit(&self) -> &SourceExposureCandidateSourceAudit {
        &self.audit
    }
}

pub fn derive_source_exposure_candidate_source(
    protocol: &HistoricalV3Protocol,
    collection: &VerifiedSourceExposureCandidateCollection,
    inputs: &SourceExposureCandidateSourceInputs<'_>,
) -> Result<SourceExposureCandidateSourceAudit, String> {
    derive_with_store(protocol, collection, inputs).map(|(audit, _)| audit)
}

fn derive_with_store(
    protocol: &HistoricalV3Protocol,
    collection: &VerifiedSourceExposureCandidateCollection,
    inputs: &SourceExposureCandidateSourceInputs<'_>,
) -> Result<(SourceExposureCandidateSourceAudit, runtime::GitStore), String> {
    validate_historical_v3_protocol(protocol)?;
    io::require_root(inputs.artifact_root, "candidate source artifact root")?;
    let bytes = io::read_committed(
        inputs.artifact_root,
        inputs.catalog_artifact,
        io::MAX_CATALOG,
    )?;
    let catalog: SourceExposureGitObjectCatalog = io::parse(&bytes)?;
    let recorded = collection.audit();
    let task = recorded
        .manifest
        .stream_task
        .candidates
        .iter()
        .find(|task| task.stream_rank == catalog.stream_rank)
        .ok_or("candidate source catalog rank is not in the verified stream")?;
    if protocol.schema_version != 10
        || recorded.frame_audit.protocol_sha256 != protocol.protocol_sha256
        || catalog.schema_version != 1
        || catalog.contract != CATALOG_CONTRACT
        || catalog.collection_audit_sha256 != recorded.audit_sha256
        || catalog.rank_sha256 != task.rank_sha256
        || catalog.identity != task.identity
    {
        return Err("candidate source catalog does not bind the exact verified v10 collection/rank/identity".into());
    }
    let git = runtime::GitStore::new(
        inputs.trusted_git_executable,
        inputs.scratch_root,
        catalog.object_format,
    )?;
    let objects = objects::import(&git, inputs.artifact_root, &catalog)?;
    trees::verify(&git, &catalog)?;
    let patch = io::read_committed(inputs.artifact_root, &catalog.original_patch, io::MAX_PATCH)?;
    trees::verify_patch(&git, &catalog, &patch)?;
    let files = files::derive(inputs.artifact_root, &catalog)?;
    let mut audit = SourceExposureCandidateSourceAudit {
        schema_version: 1,
        contract: CONTRACT.into(),
        claim_kind: SourceExposureClaimKind::SourceExposure,
        scope: SourceExposureCandidateSourceScope::RecordedCandidateRevisionFilesOnly,
        collection_audit: recorded.clone(),
        catalog_artifact: inputs.catalog_artifact.clone(),
        catalog,
        objects,
        files,
        parser_recipe: SourceExposureRetainedParserRecipe::CheckedBoundedMethodsV1,
        patch_byte_count: patch.len(),
        historical_identity_proof: SourceExposureHistoricalProof::NotIssued,
        candidate_admission_issued: false,
        publication_qualified: false,
        audit_sha256: String::new(),
    };
    audit.audit_sha256 = bounded_commit(&audit, io::MAX_AUDIT)?;
    Ok((audit, git))
}

pub fn verify_source_exposure_candidate_source(
    protocol: &HistoricalV3Protocol,
    collection: &VerifiedSourceExposureCandidateCollection,
    inputs: &SourceExposureCandidateSourceInputs<'_>,
    saved: &SourceExposureCandidateSourceAudit,
) -> Result<VerifiedSourceExposureCandidateSource, String> {
    let audit = derive_source_exposure_candidate_source(protocol, collection, inputs)?;
    if &audit != saved {
        return Err("candidate source audit does not replay from original Git/source bytes".into());
    }
    Ok(VerifiedSourceExposureCandidateSource { audit })
}

/// Structural decoding alone never issues a verified source capability.
pub fn read_source_exposure_candidate_source(
    path: &Path,
) -> Result<SourceExposureCandidateSourceAudit, String> {
    read_structural(path, io::MAX_AUDIT)
}

pub fn write_source_exposure_candidate_source_new(
    path: &Path,
    audit: &SourceExposureCandidateSourceAudit,
) -> Result<(), String> {
    require_absolute(path)?;
    write_compact_json_new(path, audit, io::MAX_AUDIT)
}

#[cfg(test)]
#[path = "benchmark_source_exposure_source_fixtures.rs"]
pub(crate) mod fixtures;

#[cfg(test)]
#[path = "benchmark_source_exposure_source_tests.rs"]
mod tests;
