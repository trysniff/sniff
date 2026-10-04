use super::source_exposure_known_ids::{bounded_commit, read_structural, require_absolute};
use super::source_exposure_output::write_compact_json_new;
use super::{
    HistoricalV3Protocol, SourceExposureClaimKind, SourceExposureHistoricalProof,
    SourceExposureKnownIdCandidateAudit, SourceExposureKnownIdScope,
    VerifiedHistoricalV3PriorTemporalCoverage, VerifiedSourceExposureBaseLedger,
    VerifiedSourceExposureCandidateFrames, VerifiedSourceExposureKnownIds,
    VerifiedSourceExposureObservationLedger, validate_source_exposure_observation_policy,
};
use std::collections::BTreeSet;
use std::path::Path;

const CONTRACT: &str = "sniffbench-source-exposure-known-id-candidate-binding-v1";
const MAX_AUDIT_BYTES: u64 = 256 * 1024 * 1024;

pub struct VerifiedSourceExposureKnownIdCandidates {
    audit: SourceExposureKnownIdCandidateAudit,
}

impl VerifiedSourceExposureKnownIdCandidates {
    pub fn audit(&self) -> &SourceExposureKnownIdCandidateAudit {
        &self.audit
    }
}

pub fn bind_source_exposure_known_id_candidates(
    protocol: &HistoricalV3Protocol,
    base: &VerifiedSourceExposureBaseLedger,
    observations: &VerifiedSourceExposureObservationLedger,
    coverage: &VerifiedHistoricalV3PriorTemporalCoverage,
    known: &VerifiedSourceExposureKnownIds,
    frames: &VerifiedSourceExposureCandidateFrames,
) -> Result<SourceExposureKnownIdCandidateAudit, String> {
    validate_source_exposure_observation_policy(protocol, base, observations)?;
    let ids = known.ledger();
    let census = frames.audit();
    if ids.base_ledger_sha256 != base.ledger().ledger_sha256
        || ids.coverage_sha256 != coverage.coverage().coverage_sha256
        || ids.prior_seal_sha256 != coverage.coverage().prior_seal_sha256
        || ids.cutoff_utc != protocol.repository_created_after_utc
        || census.protocol_sha256 != protocol.protocol_sha256
        || census.base_ledger_sha256 != ids.base_ledger_sha256
        || census.observation_ledger_sha256 != observations.ledger().ledger_sha256
        || census.cutoff_utc != ids.cutoff_utc
    {
        return Err("known-ID candidate binding requires the exact verified evidence chain".into());
    }
    let prior_ids = ids
        .known_repository_ids
        .iter()
        .map(|row| row.repository_id)
        .collect::<BTreeSet<_>>();
    for frame in &census.frames {
        for candidate in &frame.candidates {
            if prior_ids.contains(&candidate.repository_id) {
                // A retained pre-cutoff ID cannot also be a newly created entity.
                return Err(format!(
                    "known prior repository ID {} contradicts post-cutoff census creation at {} row {}",
                    candidate.repository_id, frame.frame_id, candidate.source_row_index,
                ));
            }
        }
    }
    let mut audit = SourceExposureKnownIdCandidateAudit {
        schema_version: 1,
        contract: CONTRACT.into(),
        claim_kind: SourceExposureClaimKind::SourceExposure,
        scope: SourceExposureKnownIdScope::SourceBackedKnownRepositoryIdsOnly,
        protocol_sha256: protocol.protocol_sha256.clone(),
        base_ledger_sha256: ids.base_ledger_sha256.clone(),
        observation_ledger_sha256: census.observation_ledger_sha256.clone(),
        coverage_sha256: ids.coverage_sha256.clone(),
        known_id_ledger_sha256: ids.ledger_sha256.clone(),
        candidate_frame_audit_sha256: census.audit_sha256.clone(),
        cutoff_utc: ids.cutoff_utc.clone(),
        frames: census.frames.clone(),
        excluded_method_ids: census.excluded_method_ids.clone(),
        historical_identity_proof: SourceExposureHistoricalProof::NotIssued,
        candidate_admission_issued: false,
        publication_qualified: false,
        audit_sha256: String::new(),
    };
    audit.audit_sha256 = bounded_commit(&audit, MAX_AUDIT_BYTES)?;
    Ok(audit)
}

pub fn verify_source_exposure_known_id_candidates(
    protocol: &HistoricalV3Protocol,
    base: &VerifiedSourceExposureBaseLedger,
    observations: &VerifiedSourceExposureObservationLedger,
    coverage: &VerifiedHistoricalV3PriorTemporalCoverage,
    known: &VerifiedSourceExposureKnownIds,
    frames: &VerifiedSourceExposureCandidateFrames,
    saved: &SourceExposureKnownIdCandidateAudit,
) -> Result<VerifiedSourceExposureKnownIdCandidates, String> {
    let audit = bind_source_exposure_known_id_candidates(
        protocol,
        base,
        observations,
        coverage,
        known,
        frames,
    )?;
    if &audit != saved {
        return Err(
            "known-ID candidate audit does not replay from verified original inputs".into(),
        );
    }
    Ok(VerifiedSourceExposureKnownIdCandidates { audit })
}

pub fn read_source_exposure_known_id_candidates(
    path: &Path,
) -> Result<SourceExposureKnownIdCandidateAudit, String> {
    read_structural(path, MAX_AUDIT_BYTES)
}

pub fn write_source_exposure_known_id_candidates_new(
    path: &Path,
    audit: &SourceExposureKnownIdCandidateAudit,
) -> Result<(), String> {
    require_absolute(path)?;
    write_compact_json_new(path, audit, MAX_AUDIT_BYTES)
}
