use super::super::history_v2_slot_store_support::require_plain_directory;
use super::super::source_exposure_known_ids::require_absolute;
use super::super::source_exposure_observation_records::require_sha256;
use super::super::source_seal::artifact_io::read_artifact_with_limit;
use super::*;
use base64::Engine as _;
use sha2::{Digest, Sha256};

pub(super) const MAX_PAGE_BYTES: u64 = 32 * 1024 * 1024;
pub(super) const MAX_REPLAY_BYTES: u64 = 256 * 1024 * 1024;
pub(super) const MAX_PAGE_READS: usize = 16384;

pub(super) struct PageReader<'a> {
    root: &'a Path,
    remaining: u64,
    pub(super) pages: Vec<SourceExposureCollectionPage>,
}

impl<'a> PageReader<'a> {
    pub(super) fn new(root: &'a Path) -> Result<Self, String> {
        require_absolute(root)?;
        require_plain_directory(root, "candidate collection root")?;
        Ok(Self {
            root,
            remaining: MAX_REPLAY_BYTES,
            pages: Vec::new(),
        })
    }

    pub(super) fn read(
        &mut self,
        hash: &str,
    ) -> Result<HistoricalV3CandidatePageCheckpoint, String> {
        require_sha256(hash)?;
        if self.pages.len() >= MAX_PAGE_READS || self.remaining == 0 {
            return Err("candidate page replay exhausted its count/byte budget".into());
        }
        let path = format!("pages/{hash}.json");
        let bytes = read_artifact_with_limit(self.root, &path, MAX_PAGE_BYTES.min(self.remaining))?;
        self.remaining -= bytes.len() as u64;
        let value = super::super::unique_json::parse(&bytes).map_err(|error| error.to_string())?;
        let checkpoint: HistoricalV3CandidatePageCheckpoint =
            serde_json::from_value(value).map_err(|error| error.to_string())?;
        if checkpoint.request.request_sha256 != hash {
            return Err("candidate page filename does not match its request".into());
        }
        let response = base64::engine::general_purpose::STANDARD
            .decode(&checkpoint.response_base64)
            .map_err(|error| error.to_string())?;
        // Validate duplicate keys before the shared strict PR parser consumes the raw bytes.
        super::super::unique_json::parse(&response).map_err(|error| error.to_string())?;
        self.pages.push(SourceExposureCollectionPage {
            artifact_path: path,
            artifact_sha256: format!("{:x}", Sha256::digest(&bytes)),
            artifact_bytes: bytes.len() as u64,
            request_sha256: hash.into(),
            response_sha256: checkpoint.response_sha256.clone(),
            checkpoint_sha256: checkpoint.checkpoint_sha256.clone(),
        });
        Ok(checkpoint)
    }
}

#[cfg(test)]
#[path = "benchmark_source_exposure_collection_reader_tests.rs"]
mod tests;
