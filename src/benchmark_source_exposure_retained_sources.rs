use super::history_v2_slot_store_support::require_plain_directory;
use super::source_exposure_observation_records::require_sha256;
use super::source_exposure_output::{encode_bounded, require_portable_relative_path};
use super::source_seal::artifact_io::read_artifact_with_limit;
use super::{
    SourceExposureClaimKind, SourceExposureHistoricalProof, SourceExposureKnowledge,
    SourceExposureObservationArtifact, SourceExposureRetainedFile,
    SourceExposureRetainedFileCatalog, SourceExposureRetainedMatchRule,
    SourceExposureRetainedMethod, SourceExposureRetainedParserRecipe, SourceExposureRetainedScope,
    SourceExposureRetainedSourceIndex, VerifiedSourceExposureBaseLedger,
    VerifiedSourceExposureObservationLedger,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::Path;

#[path = "benchmark_source_exposure_retained_storage.rs"]
mod storage;
pub use storage::{read_source_exposure_retained_index, write_source_exposure_retained_index_new};

const CONTRACT: &str = "sniffbench-source-exposure-retained-source-index-v1";
const CATALOG_CONTRACT: &str = "sniffbench-source-exposure-retained-file-catalog-v1";
const MAX_CATALOG_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SOURCE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_REPLAY_BYTES: u64 = 128 * 1024 * 1024;
const MAX_INDEX_BYTES: u64 = 32 * 1024 * 1024;
const MAX_METHODS_PER_FILE: usize = 16384;

pub struct SourceExposureRetainedSourceInputs<'a> {
    pub artifact_root: &'a Path,
    pub file_catalog_artifact_path: &'a str,
    pub file_catalog_sha256: &'a str,
}

pub struct VerifiedSourceExposureRetainedSourceIndex {
    index: SourceExposureRetainedSourceIndex,
}

impl VerifiedSourceExposureRetainedSourceIndex {
    pub fn index(&self) -> &SourceExposureRetainedSourceIndex {
        &self.index
    }
}

pub fn derive_source_exposure_retained_index(
    base: &VerifiedSourceExposureBaseLedger,
    observations: &VerifiedSourceExposureObservationLedger,
    inputs: &SourceExposureRetainedSourceInputs<'_>,
) -> Result<SourceExposureRetainedSourceIndex, String> {
    let frozen = base.ledger();
    let recorded = observations.ledger();
    if recorded.base_ledger_sha256 != frozen.ledger_sha256
        || recorded.cutoff_utc != frozen.cutoff_utc
    {
        return Err("retained-source index requires the exact verified observation base".into());
    }
    if !inputs.artifact_root.is_absolute() {
        return Err("retained-source input root must be absolute".into());
    }
    require_plain_directory(inputs.artifact_root, "retained-source input root")?;
    let mut remaining = MAX_REPLAY_BYTES;
    let catalog_bytes = read_committed(
        inputs.artifact_root,
        &SourceExposureObservationArtifact {
            artifact_path: inputs.file_catalog_artifact_path.into(),
            artifact_sha256: inputs.file_catalog_sha256.into(),
        },
        MAX_CATALOG_BYTES,
        &mut remaining,
    )?;
    let catalog: SourceExposureRetainedFileCatalog = parse(&catalog_bytes)?;
    if catalog.schema_version != 1
        || catalog.contract != CATALOG_CONTRACT
        || catalog.observation_ledger_sha256 != recorded.ledger_sha256
    {
        return Err("retained-file catalog does not bind the verified observation ledger".into());
    }
    let mut descriptors = catalog.files.iter();
    let mut files = Vec::new();
    for (observation_index, observation) in recorded.observations.iter().enumerate() {
        let mut repository_paths = BTreeSet::new();
        for (retained_blob_index, artifact) in
            observation.record.retained_source_blobs.iter().enumerate()
        {
            let descriptor = descriptors
                .next()
                .ok_or("retained-file catalog omits an available blob occurrence")?;
            if descriptor.observation_index != observation_index
                || descriptor.retained_blob_index != retained_blob_index
            {
                return Err(
                    "retained-file catalog changed original blob order or coordinates".into(),
                );
            }
            require_portable_relative_path(&descriptor.repository_path)?;
            if !repository_paths.insert(&descriptor.repository_path) {
                return Err(
                    "retained-file catalog repeats a repository path within an event".into(),
                );
            }
            let bytes = read_committed(
                inputs.artifact_root,
                artifact,
                MAX_SOURCE_BYTES,
                &mut remaining,
            )?;
            let parsed = crate::parser::parse_source_checked_with_method_limit(
                &descriptor.repository_path,
                &bytes,
                MAX_METHODS_PER_FILE,
            )?;
            if parsed.methods.len() > MAX_METHODS_PER_FILE {
                return Err("retained-source file exceeds its method-count bound".into());
            }
            let methods = parsed
                .methods
                .into_iter()
                .enumerate()
                .map(|(method_index, method)| SourceExposureRetainedMethod {
                    method_index,
                    name: method.name,
                    start_line: method.start_line,
                    end_line: method.end_line,
                    source_byte_count: method.source.len(),
                    source_sha256: sha256(method.source.as_bytes()),
                })
                .collect();
            files.push(SourceExposureRetainedFile {
                descriptor: descriptor.clone(),
                repository_name: observation.record.repository_name.clone(),
                artifact: artifact.clone(),
                language: parsed.language,
                source_byte_count: bytes.len(),
                methods,
            });
        }
    }
    if descriptors.next().is_some() {
        return Err("retained-file catalog invents or duplicates a blob occurrence".into());
    }
    let mut index = SourceExposureRetainedSourceIndex {
        schema_version: 1,
        contract: CONTRACT.into(),
        claim_kind: SourceExposureClaimKind::SourceExposure,
        scope: SourceExposureRetainedScope::RecordedRetainedSourceFilesOnly,
        match_rule: SourceExposureRetainedMatchRule::ExactNonemptyFileAndParsedMethodBytesV1,
        parser_recipe: SourceExposureRetainedParserRecipe::CheckedBoundedMethodsV1,
        base_ledger_sha256: frozen.ledger_sha256.clone(),
        observation_ledger_sha256: recorded.ledger_sha256.clone(),
        file_catalog_sha256: inputs.file_catalog_sha256.into(),
        cutoff_utc: frozen.cutoff_utc.clone(),
        prior_memberships: frozen.prior_memberships.clone(),
        observations: recorded.observations.clone(),
        excluded_repositories: recorded.excluded_repositories.clone(),
        excluded_method_ids: recorded.excluded_method_ids.clone(),
        files,
        exposure_knowledge: SourceExposureKnowledge::IncompleteKnownExposureOnly,
        historical_identity_proof: SourceExposureHistoricalProof::NotIssued,
        candidate_admission_qualified: false,
        publication_qualified: false,
        index_sha256: String::new(),
    };
    index.index_sha256 = bounded_commit(&index, MAX_INDEX_BYTES)?;
    Ok(index)
}

pub fn verify_source_exposure_retained_index(
    base: &VerifiedSourceExposureBaseLedger,
    observations: &VerifiedSourceExposureObservationLedger,
    inputs: &SourceExposureRetainedSourceInputs<'_>,
    saved: &SourceExposureRetainedSourceIndex,
) -> Result<VerifiedSourceExposureRetainedSourceIndex, String> {
    let index = derive_source_exposure_retained_index(base, observations, inputs)?;
    if saved != &index {
        return Err("retained-source index does not replay from its original bytes".into());
    }
    Ok(VerifiedSourceExposureRetainedSourceIndex { index })
}

fn read_committed(
    root: &Path,
    artifact: &SourceExposureObservationArtifact,
    limit: u64,
    remaining: &mut u64,
) -> Result<Vec<u8>, String> {
    require_sha256(&artifact.artifact_sha256)?;
    require_portable_relative_path(&artifact.artifact_path)?;
    let bytes = read_artifact_with_limit(root, &artifact.artifact_path, limit.min(*remaining))?;
    *remaining -= bytes.len() as u64;
    if bytes.is_empty() || sha256(&bytes) != artifact.artifact_sha256 {
        return Err("retained-source original artifact is empty or changed".into());
    }
    Ok(bytes)
}

fn parse<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    let value = super::unique_json::parse(bytes).map_err(|error| error.to_string())?;
    serde_json::from_value(value).map_err(|error| error.to_string())
}

fn bounded_commit(value: &impl serde::Serialize, limit: u64) -> Result<String, String> {
    let bytes = encode_bounded(value, limit.checked_sub(64).ok_or("index bound too small")?)?;
    Ok(sha256(&bytes[..bytes.len() - 1]))
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[cfg(test)]
#[path = "benchmark_source_exposure_retained_tests.rs"]
pub(crate) mod tests;
