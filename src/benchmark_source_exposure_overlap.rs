use super::source_exposure_known_ids::{bounded_commit, read_structural, require_absolute};
use super::source_exposure_output::write_compact_json_new;
use super::{
    HISTORICAL_V3_SOURCE_EXPOSURE_PROTOCOL_SCHEMA_VERSION, HistoricalV3Protocol,
    SourceExposureClaimKind, SourceExposureHistoricalProof, SourceExposureKnowledge,
    SourceExposureOverlapDisposition, SourceExposureOverlapScope, SourceExposureRetainedMatchRule,
    SourceExposureRetainedOverlapAudit, VerifiedSourceExposureCandidateSource,
    VerifiedSourceExposureRetainedSourceIndex, validate_historical_v3_protocol,
};
use std::path::Path;

#[path = "benchmark_source_exposure_overlap_matching.rs"]
mod matching;

const CONTRACT: &str = "sniffbench-source-exposure-retained-overlap-v1";
const MAX_AUDIT_BYTES: u64 = 128 * 1024 * 1024;

pub struct VerifiedSourceExposureRetainedOverlap {
    audit: SourceExposureRetainedOverlapAudit,
}
impl VerifiedSourceExposureRetainedOverlap {
    pub fn audit(&self) -> &SourceExposureRetainedOverlapAudit {
        &self.audit
    }
}

pub fn derive_source_exposure_retained_overlap(
    protocol: &HistoricalV3Protocol,
    source: &VerifiedSourceExposureCandidateSource,
    prior: &VerifiedSourceExposureRetainedSourceIndex,
) -> Result<SourceExposureRetainedOverlapAudit, String> {
    validate_historical_v3_protocol(protocol)?;
    let candidate = source.audit();
    let retained = prior.index();
    let frame = &candidate.collection_audit.frame_audit;
    if protocol.schema_version != HISTORICAL_V3_SOURCE_EXPOSURE_PROTOCOL_SCHEMA_VERSION
        || frame.protocol_sha256 != protocol.protocol_sha256
        || retained.base_ledger_sha256 != frame.base_ledger_sha256
        || retained.observation_ledger_sha256 != frame.observation_ledger_sha256
        || retained.cutoff_utc != frame.cutoff_utc
        || retained.excluded_method_ids != frame.excluded_method_ids
        || candidate.parser_recipe != retained.parser_recipe
    {
        return Err(
            "retained overlap requires the exact verified v10 source/prior evidence chain".into(),
        );
    }
    let matches = matching::derive(&candidate.files, retained)?;
    let disposition = if matches.is_empty() {
        SourceExposureOverlapDisposition::NoRecordedExactOverlap
    } else {
        SourceExposureOverlapDisposition::RecordedExactOverlap
    };
    let mut audit = SourceExposureRetainedOverlapAudit {
        schema_version: 1,
        contract: CONTRACT.into(),
        claim_kind: SourceExposureClaimKind::SourceExposure,
        scope: SourceExposureOverlapScope::RecordedRetainedByteFingerprintsOnly,
        match_rule: SourceExposureRetainedMatchRule::ExactNonemptyFileAndParsedMethodBytesV1,
        candidate_source: candidate.clone(),
        retained_index: retained.clone(),
        disposition,
        matches,
        exposure_knowledge: SourceExposureKnowledge::IncompleteKnownExposureOnly,
        historical_identity_proof: SourceExposureHistoricalProof::NotIssued,
        candidate_admission_issued: false,
        publication_qualified: false,
        audit_sha256: String::new(),
    };
    audit.audit_sha256 = bounded_commit(&audit, MAX_AUDIT_BYTES)?;
    Ok(audit)
}

pub fn verify_source_exposure_retained_overlap(
    protocol: &HistoricalV3Protocol,
    source: &VerifiedSourceExposureCandidateSource,
    prior: &VerifiedSourceExposureRetainedSourceIndex,
    saved: &SourceExposureRetainedOverlapAudit,
) -> Result<VerifiedSourceExposureRetainedOverlap, String> {
    let audit = derive_source_exposure_retained_overlap(protocol, source, prior)?;
    if &audit != saved {
        return Err("retained overlap audit does not rederive from its verified original-input capabilities".into());
    }
    Ok(VerifiedSourceExposureRetainedOverlap { audit })
}

/// This structural reader cannot issue a verified overlap capability.
pub fn read_source_exposure_retained_overlap(
    path: &Path,
) -> Result<SourceExposureRetainedOverlapAudit, String> {
    read_structural(path, MAX_AUDIT_BYTES)
}
pub fn write_source_exposure_retained_overlap_new(
    path: &Path,
    audit: &SourceExposureRetainedOverlapAudit,
) -> Result<(), String> {
    require_absolute(path)?;
    write_compact_json_new(path, audit, MAX_AUDIT_BYTES)
}

#[cfg(test)]
#[path = "benchmark_source_exposure_overlap_tests.rs"]
mod tests;
