use super::super::SourceExposureObservationArtifact;
use super::super::history_v2_slot_store_support::require_plain_directory;
use super::super::source_exposure_observation_records::require_sha256;
use super::super::source_exposure_output::require_portable_relative_path;
use super::super::source_seal::artifact_io::read_artifact_with_limit;
use sha2::{Digest, Sha256};
use std::path::Path;

pub(super) const MAX_CATALOG: u64 = 16 * 1024 * 1024;
pub(super) const MAX_OBJECT: u64 = 16 * 1024 * 1024;
pub(super) const MAX_OBJECT_TOTAL: u64 = 256 * 1024 * 1024;
pub(super) const MAX_OBJECT_COUNT: usize = 65536;
pub(super) const MAX_PATCH: u64 = 32 * 1024 * 1024;
pub(super) const MAX_TREE: usize = 16 * 1024 * 1024;
pub(super) const MAX_TREE_ENTRIES: usize = 16384;
pub(super) const MAX_PARSED_SOURCE: u64 = 128 * 1024 * 1024;
pub(super) const MAX_METHODS: usize = 16384;
pub(super) const MAX_AUDIT: u64 = 64 * 1024 * 1024;

pub(super) fn require_root(path: &Path, label: &str) -> Result<(), String> {
    if !path.is_absolute() {
        return Err(format!("{label} must be absolute"));
    }
    require_plain_directory(path, label)
}

pub(super) fn read_committed(
    root: &Path,
    artifact: &SourceExposureObservationArtifact,
    limit: u64,
) -> Result<Vec<u8>, String> {
    require_sha256(&artifact.artifact_sha256)?;
    require_portable_relative_path(&artifact.artifact_path)?;
    let bytes = read_artifact_with_limit(root, &artifact.artifact_path, limit)?;
    if sha256(&bytes) != artifact.artifact_sha256 {
        return Err("candidate source original artifact commitment changed".into());
    }
    Ok(bytes)
}

pub(super) fn parse<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    let value = super::super::unique_json::parse(bytes).map_err(|e| e.to_string())?;
    serde_json::from_value(value).map_err(|e| e.to_string())
}

pub(super) fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub(super) fn consume(remaining: &mut u64, amount: usize) -> Result<(), String> {
    *remaining = remaining
        .checked_sub(amount as u64)
        .ok_or("candidate source replay exceeds its aggregate byte bound")?;
    Ok(())
}
