use super::history_v3_census_v2_binding::replay_public_id_census_v2_frames;
use super::history_v3_time::parse_utc_second;
use super::public_id_census_frame::parse_public_id_census_frame;
use super::source_exposure_output::{encode_bounded, write_compact_json_new};
use super::source_seal::artifact_io::read_plain_file;
use super::{
    HistoricalV3Protocol, HistoricalV3PublicIdCensusV2Artifact, SourceExposureCandidateFrame,
    SourceExposureCandidateFrameAudit, SourceExposureCandidateFrameScope,
    SourceExposureCensusCandidate, SourceExposureClaimKind, SourceExposureHistoricalProof,
    VerifiedSourceExposureBaseLedger, VerifiedSourceExposureObservationLedger,
    read_public_id_census_artifact, validate_source_exposure_observation_policy,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::Path;

const CONTRACT: &str = "sniffbench-source-exposure-candidate-frame-binding-v1";
const MAX_FRAME_BYTES: u64 = 512 * 1024 * 1024;
const MAX_AUDIT_BYTES: u64 = 256 * 1024 * 1024;

/// Issued only by original-input replay of this limited, non-admitting scope.
pub struct VerifiedSourceExposureCandidateFrames {
    audit: SourceExposureCandidateFrameAudit,
}

impl VerifiedSourceExposureCandidateFrames {
    pub fn audit(&self) -> &SourceExposureCandidateFrameAudit {
        &self.audit
    }
}

pub fn bind_source_exposure_candidate_frames(
    protocol: &HistoricalV3Protocol,
    base: &VerifiedSourceExposureBaseLedger,
    observations: &VerifiedSourceExposureObservationLedger,
    artifact: &HistoricalV3PublicIdCensusV2Artifact<'_>,
) -> Result<SourceExposureCandidateFrameAudit, String> {
    validate_source_exposure_observation_policy(protocol, base, observations)?;
    if !artifact.artifact_root.is_absolute() {
        return Err("source-exposure census root must be absolute".to_string());
    }
    let (bound, population) =
        replay_public_id_census_v2_frames(protocol, base.prior_seal(), artifact)?;
    if bound.len() != artifact.manifest.frames.len() {
        return Err("source-exposure census frame count changed".to_string());
    }
    let frozen = base
        .ledger()
        .excluded_repositories
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let recorded = observations
        .ledger()
        .excluded_repositories
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let mut repository_ids = BTreeSet::new();
    let mut frames = Vec::with_capacity(bound.len());
    for (binding, source) in bound.iter().zip(&artifact.manifest.frames) {
        let bytes = read_public_id_census_artifact(
            artifact.artifact_root,
            &source.artifact_path,
            MAX_FRAME_BYTES,
        )?;
        if sha256(&bytes) != source.artifact_sha256 {
            return Err("source-exposure census frame changed after original replay".to_string());
        }
        let repositories = parse_public_id_census_frame(&bytes)?;
        if repositories.len() != binding.repository_count {
            return Err("source-exposure census frame population changed".to_string());
        }
        let mut frame = SourceExposureCandidateFrame {
            language: binding.language,
            frame_id: binding.frame_id.clone(),
            source_frame_artifact_path: source.artifact_path.clone(),
            source_frame_artifact_sha256: source.artifact_sha256.clone(),
            repository_count: repositories.len(),
            excluded_frozen_name_count: 0,
            excluded_recorded_name_count: 0,
            candidates: Vec::new(),
        };
        for (source_row_index, repository) in repositories.into_iter().enumerate() {
            require_creation(&repository.created_at, protocol, artifact)?;
            if !repository_ids.insert(repository.repository_id) {
                return Err("source-exposure census repeats an immutable repository ID".to_string());
            }
            if frozen.contains(repository.name_with_owner.as_str()) {
                frame.excluded_frozen_name_count += 1;
            } else if recorded.contains(repository.name_with_owner.as_str()) {
                frame.excluded_recorded_name_count += 1;
            } else {
                frame.candidates.push(SourceExposureCensusCandidate {
                    source_row_index,
                    repository_id: repository.repository_id,
                    name_with_owner: repository.name_with_owner,
                    created_at_utc: repository.created_at,
                });
            }
        }
        if frame.excluded_frozen_name_count != binding.excluded_prior_repository_count {
            return Err("source-exposure census changed its frozen prior exclusions".to_string());
        }
        frames.push(frame);
    }
    let mut audit = SourceExposureCandidateFrameAudit {
        schema_version: 1,
        contract: CONTRACT.to_string(),
        claim_kind: SourceExposureClaimKind::SourceExposure,
        scope: SourceExposureCandidateFrameScope::CensusCreationAndRecordedNameExclusionsOnly,
        protocol_sha256: protocol.protocol_sha256.clone(),
        base_ledger_sha256: base.ledger().ledger_sha256.clone(),
        observation_ledger_sha256: observations.ledger().ledger_sha256.clone(),
        cutoff_utc: protocol.repository_created_after_utc.clone(),
        source_manifest_sha256: artifact.manifest.manifest_sha256.clone(),
        resolvable_population: population,
        frames,
        excluded_method_ids: observations.ledger().excluded_method_ids.clone(),
        historical_identity_proof: SourceExposureHistoricalProof::NotIssued,
        candidate_admission_issued: false,
        publication_qualified: false,
        audit_sha256: String::new(),
    };
    commit_audit(&mut audit, MAX_AUDIT_BYTES)?;
    Ok(audit)
}

pub fn verify_source_exposure_candidate_frames(
    protocol: &HistoricalV3Protocol,
    base: &VerifiedSourceExposureBaseLedger,
    observations: &VerifiedSourceExposureObservationLedger,
    artifact: &HistoricalV3PublicIdCensusV2Artifact<'_>,
    saved: &SourceExposureCandidateFrameAudit,
) -> Result<VerifiedSourceExposureCandidateFrames, String> {
    let audit = bind_source_exposure_candidate_frames(protocol, base, observations, artifact)?;
    if &audit != saved {
        return Err(
            "source-exposure candidate frames do not replay from original inputs".to_string(),
        );
    }
    Ok(VerifiedSourceExposureCandidateFrames { audit })
}

/// Structural read only. Original census and ledger replay must issue trust.
pub fn read_source_exposure_candidate_frames(
    path: &Path,
) -> Result<SourceExposureCandidateFrameAudit, String> {
    if !path.is_absolute() {
        return Err("source-exposure candidate audit path must be absolute".to_string());
    }
    let bytes = read_plain_file(path, MAX_AUDIT_BYTES, "source-exposure candidate audit")?;
    let value = super::unique_json::parse(&bytes).map_err(|error| error.to_string())?;
    serde_json::from_value(value).map_err(|error| error.to_string())
}

pub fn write_source_exposure_candidate_frames_new(
    path: &Path,
    audit: &SourceExposureCandidateFrameAudit,
) -> Result<(), String> {
    if !path.is_absolute() {
        return Err("source-exposure candidate output path must be absolute".to_string());
    }
    write_compact_json_new(path, audit, MAX_AUDIT_BYTES)
}

fn require_creation(
    created_at: &str,
    protocol: &HistoricalV3Protocol,
    artifact: &HistoricalV3PublicIdCensusV2Artifact<'_>,
) -> Result<(), String> {
    let timestamp = parse_utc_second(created_at)?;
    if timestamp <= parse_utc_second(&protocol.repository_created_after_utc)?
        || timestamp < parse_utc_second(&artifact.manifest.policy.created_at_or_after_utc)?
        || timestamp >= parse_utc_second(&artifact.manifest.policy.created_before_utc)?
    {
        return Err(
            "source-exposure candidate creation violates the committed cutoff/window".to_string(),
        );
    }
    Ok(())
}

fn commit_audit(audit: &mut SourceExposureCandidateFrameAudit, limit: u64) -> Result<(), String> {
    audit.audit_sha256.clear();
    let empty_hash_limit = limit
        .checked_sub(64)
        .ok_or("source-exposure audit bound is too small")?;
    // Bounded encoding already includes the newline; reserve the final hash too.
    let bytes = encode_bounded(audit, empty_hash_limit)?;
    audit.audit_sha256 = sha256(&bytes[..bytes.len() - 1]);
    Ok(())
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[cfg(test)]
#[path = "benchmark_source_exposure_candidate_frames_tests.rs"]
pub(crate) mod tests;
