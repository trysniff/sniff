use super::history_v3_candidate_collection::replay_collection_for_binding;
use super::source_exposure_known_ids::{bounded_commit, read_structural, require_absolute};
use super::source_exposure_output::{encode_bounded, write_compact_json_new};
use super::{
    HISTORICAL_V3_SOURCE_EXPOSURE_PROTOCOL_SCHEMA_VERSION, HistoricalV3CandidateCollection,
    HistoricalV3CandidatePageCheckpoint, HistoricalV3CandidateRepository, HistoricalV3Protocol,
    SourceExposureCandidateCollectionAudit, SourceExposureClaimKind, SourceExposureCollectionPage,
    SourceExposureCollectionScope, SourceExposureHistoricalProof,
    VerifiedSourceExposureCandidateFrames, VerifiedSourceExposureKnownIdCandidates,
    validate_historical_v3_protocol,
};
use std::path::Path;

#[path = "benchmark_source_exposure_collection_reader.rs"]
mod reader;

const CONTRACT: &str = "sniffbench-source-exposure-candidate-collection-v1";
const MAX_AUDIT_BYTES: u64 = 64 * 1024 * 1024;

pub struct VerifiedSourceExposureCandidateCollection {
    audit: SourceExposureCandidateCollectionAudit,
}

impl VerifiedSourceExposureCandidateCollection {
    pub fn audit(&self) -> &SourceExposureCandidateCollectionAudit {
        &self.audit
    }
}

pub fn derive_source_exposure_candidate_collection(
    protocol: &HistoricalV3Protocol,
    frames: &VerifiedSourceExposureCandidateFrames,
    known: &VerifiedSourceExposureKnownIdCandidates,
    root: &Path,
    collection: &HistoricalV3CandidateCollection,
) -> Result<SourceExposureCandidateCollectionAudit, String> {
    validate_historical_v3_protocol(protocol)?;
    let frame = frames.audit();
    let ids = known.audit();
    if protocol.schema_version != HISTORICAL_V3_SOURCE_EXPOSURE_PROTOCOL_SCHEMA_VERSION
        || frame.protocol_sha256 != protocol.protocol_sha256
        || ids.protocol_sha256 != protocol.protocol_sha256
        || ids.candidate_frame_audit_sha256 != frame.audit_sha256
        || ids.base_ledger_sha256 != frame.base_ledger_sha256
        || ids.observation_ledger_sha256 != frame.observation_ledger_sha256
        || ids.cutoff_utc != frame.cutoff_utc
        || ids.frames != frame.frames
        || ids.excluded_method_ids != frame.excluded_method_ids
    {
        return Err("candidate collection requires the exact verified v10 evidence chain".into());
    }
    if collection.manifest.partitions.len() > reader::MAX_PAGE_READS
        || collection.manifest.page_checkpoint_sha256s.len() > reader::MAX_PAGE_READS
        || frame
            .frames
            .iter()
            .try_fold(0usize, |total, frame| {
                total.checked_add(frame.candidates.len())
            })
            .is_none_or(|count| count > reader::MAX_PAGE_READS)
    {
        return Err("candidate collection exceeds its partition/page count bound".into());
    }
    // Reject oversized carriers before cloning, queue construction or page replay.
    encode_bounded(&collection.manifest, MAX_AUDIT_BYTES)?;
    encode_bounded(&collection.candidates, MAX_AUDIT_BYTES)?;
    let repositories = frame
        .frames
        .iter()
        .flat_map(|frame| {
            frame
                .candidates
                .iter()
                .map(|row| HistoricalV3CandidateRepository {
                    language: frame.language,
                    repository_id: row.repository_id,
                    name_with_owner: row.name_with_owner.clone(),
                })
        })
        .collect::<Vec<_>>();
    let mut reader = reader::PageReader::new(root)?;
    replay_collection_for_binding(
        protocol,
        &ids.audit_sha256,
        &repositories,
        collection,
        &mut |hash| reader.read(hash),
    )?;
    let mut audit = SourceExposureCandidateCollectionAudit {
        schema_version: 1,
        contract: CONTRACT.into(),
        claim_kind: SourceExposureClaimKind::SourceExposure,
        scope: SourceExposureCollectionScope::RecordedPullRequestPagesOnly,
        frame_audit: frame.clone(),
        known_id_audit: ids.clone(),
        manifest: collection.manifest.clone(),
        candidates: collection.candidates.clone(),
        pages: reader.pages,
        historical_identity_proof: SourceExposureHistoricalProof::NotIssued,
        candidate_admission_issued: false,
        publication_qualified: false,
        audit_sha256: String::new(),
    };
    audit.audit_sha256 = bounded_commit(&audit, MAX_AUDIT_BYTES)?;
    Ok(audit)
}

pub fn verify_source_exposure_candidate_collection(
    protocol: &HistoricalV3Protocol,
    frames: &VerifiedSourceExposureCandidateFrames,
    known: &VerifiedSourceExposureKnownIdCandidates,
    root: &Path,
    collection: &HistoricalV3CandidateCollection,
    saved: &SourceExposureCandidateCollectionAudit,
) -> Result<VerifiedSourceExposureCandidateCollection, String> {
    let audit =
        derive_source_exposure_candidate_collection(protocol, frames, known, root, collection)?;
    if &audit != saved {
        return Err(
            "candidate collection audit does not replay from its recorded original pages".into(),
        );
    }
    Ok(VerifiedSourceExposureCandidateCollection { audit })
}

/// Parsing is not verification and cannot issue a capability.
pub fn read_source_exposure_candidate_collection(
    path: &Path,
) -> Result<SourceExposureCandidateCollectionAudit, String> {
    read_structural(path, MAX_AUDIT_BYTES)
}

pub fn write_source_exposure_candidate_collection_new(
    path: &Path,
    audit: &SourceExposureCandidateCollectionAudit,
) -> Result<(), String> {
    require_absolute(path)?;
    write_compact_json_new(path, audit, MAX_AUDIT_BYTES)
}

#[cfg(test)]
#[path = "benchmark_source_exposure_collection_tests.rs"]
mod tests;
