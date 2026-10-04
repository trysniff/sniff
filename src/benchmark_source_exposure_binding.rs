use super::history_v3_census_v2_binding::replay_public_id_census_v2_frames;
use super::{
    HISTORICAL_V3_SOURCE_EXPOSURE_PROTOCOL_SCHEMA_VERSION, HistoricalV3Protocol,
    HistoricalV3PublicIdCensusV2Artifact, SourceExposureBaseBindingAudit,
    SourceExposureBindingScope, SourceExposureClaimKind, SourceExposureHistoricalProof,
    VerifiedSourceExposureBaseLedger, validate_historical_v3_protocol,
};
use sha2::{Digest, Sha256};

const CONTRACT: &str = "sniffbench-source-exposure-base-binding-v1";

/// Replays only frozen-prior exclusions and the census. Supplemental exposure,
/// reuse and publication admission are deliberately not issued by this audit.
pub fn bind_source_exposure_base_frames(
    protocol: &HistoricalV3Protocol,
    base: &VerifiedSourceExposureBaseLedger,
    artifact: &HistoricalV3PublicIdCensusV2Artifact<'_>,
) -> Result<SourceExposureBaseBindingAudit, String> {
    validate_historical_v3_protocol(protocol)?;
    if protocol.schema_version != HISTORICAL_V3_SOURCE_EXPOSURE_PROTOCOL_SCHEMA_VERSION {
        return Err("source-exposure base binder requires an explicit v10 protocol".to_string());
    }
    let policy = protocol
        .source_exposure_policy
        .as_ref()
        .ok_or("missing v10 exposure policy")?;
    if policy.base_ledger_sha256 != base.ledger().ledger_sha256 {
        return Err("source-exposure protocol changed its verified base ledger".to_string());
    }
    let (frames, population) =
        replay_public_id_census_v2_frames(protocol, base.prior_seal(), artifact)?;
    let mut audit = SourceExposureBaseBindingAudit {
        schema_version: 1,
        contract: CONTRACT.to_string(),
        claim_kind: SourceExposureClaimKind::SourceExposure,
        scope: SourceExposureBindingScope::BasePriorExclusionsOnly,
        protocol_sha256: protocol.protocol_sha256.clone(),
        base_ledger_sha256: base.ledger().ledger_sha256.clone(),
        source_manifest_sha256: artifact.manifest.manifest_sha256.clone(),
        resolvable_population: population,
        frames,
        historical_identity_proof: SourceExposureHistoricalProof::NotIssued,
        publication_qualified: false,
        audit_sha256: String::new(),
    };
    audit.audit_sha256 = audit_sha256(&audit)?;
    Ok(audit)
}

pub fn validate_source_exposure_base_binding_audit(
    protocol: &HistoricalV3Protocol,
    base: &VerifiedSourceExposureBaseLedger,
    artifact: &HistoricalV3PublicIdCensusV2Artifact<'_>,
    audit: &SourceExposureBaseBindingAudit,
) -> Result<(), String> {
    let expected = bind_source_exposure_base_frames(protocol, base, artifact)?;
    if audit != &expected {
        return Err("source-exposure base-binding audit does not replay".to_string());
    }
    Ok(())
}

fn audit_sha256(audit: &SourceExposureBaseBindingAudit) -> Result<String, String> {
    let mut committed = audit.clone();
    committed.audit_sha256.clear();
    let bytes = serde_json::to_vec(&committed).map_err(|error| error.to_string())?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

#[cfg(test)]
#[path = "benchmark_source_exposure_binding_tests.rs"]
pub(crate) mod tests;
