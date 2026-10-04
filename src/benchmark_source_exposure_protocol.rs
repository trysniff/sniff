use super::{
    HISTORICAL_V3_PUBLIC_ID_CENSUS_V2_PROTOCOL_SCHEMA_VERSION,
    HISTORICAL_V3_SOURCE_EXPOSURE_PROTOCOL_SCHEMA_VERSION, HistoricalV3Protocol,
    HistoricalV3SourceKind, SourceExposureClaimKind, SourceExposureProtocolPolicy,
    VerifiedSourceExposureBaseLedger, seal_historical_v3_protocol, validate_historical_v3_protocol,
};

pub(super) const PROTOCOL_CONTRACT: &str = "sniffbench-source-exposure-protocol-v10";
const POLICY_CONTRACT: &str = "sniffbench-source-exposure-policy-v1";
const V9_CONTRACT: &str = "sniffbench-historical-v3-public-id-census-v2-protocol-v9";

/// Explicit opt-in only. Supplemental commitment is not supplemental evidence
/// admission, and sealing does not prove public precommit or authorize a run.
pub fn prepare_source_exposure_protocol(
    inherited_v9: &HistoricalV3Protocol,
    base: &VerifiedSourceExposureBaseLedger,
    supplemental_exposure_ledger_sha256: &str,
    protocol_id: &str,
) -> Result<HistoricalV3Protocol, String> {
    validate_historical_v3_protocol(inherited_v9)?;
    if inherited_v9.schema_version != HISTORICAL_V3_PUBLIC_ID_CENSUS_V2_PROTOCOL_SCHEMA_VERSION
        || inherited_v9.source_kind != Some(HistoricalV3SourceKind::PublicIdCensusV2)
        || inherited_v9.prior_benchmark_identity_seal_sha256 != base.ledger().prior_seal_sha256
    {
        return Err(
            "source-exposure protocol requires its verified base and inherited v9 recipe"
                .to_string(),
        );
    }
    let mut protocol = inherited_v9.clone();
    protocol.schema_version = HISTORICAL_V3_SOURCE_EXPOSURE_PROTOCOL_SCHEMA_VERSION;
    protocol.protocol_contract = PROTOCOL_CONTRACT.to_string();
    protocol.protocol_id = protocol_id.to_string();
    protocol.source_exposure_policy = Some(SourceExposureProtocolPolicy {
        contract: POLICY_CONTRACT.to_string(),
        claim_kind: SourceExposureClaimKind::SourceExposure,
        base_ledger_sha256: base.ledger().ledger_sha256.clone(),
        supplemental_exposure_ledger_sha256: supplemental_exposure_ledger_sha256.to_string(),
        inherited_v9_protocol_id: inherited_v9.protocol_id.clone(),
        inherited_v9_protocol_sha256: inherited_v9.protocol_sha256.clone(),
        historical_identity_disjointness_claim_forbidden: true,
        unknown_exposure_is_not_clean: true,
        retained_source_reuse_check_required: true,
        prior_observation_disclosure_required: true,
    });
    seal_historical_v3_protocol(protocol)
}

pub(super) fn validate_source_exposure_protocol_policy(
    protocol: &HistoricalV3Protocol,
) -> Result<(), String> {
    let policy = protocol
        .source_exposure_policy
        .as_ref()
        .ok_or("source-exposure v10 protocol lacks its explicit exposure policy")?;
    if policy.contract != POLICY_CONTRACT
        || policy.inherited_v9_protocol_id.trim().is_empty()
        || protocol.protocol_id == policy.inherited_v9_protocol_id
        || !policy.historical_identity_disjointness_claim_forbidden
        || !policy.unknown_exposure_is_not_clean
        || !policy.retained_source_reuse_check_required
        || !policy.prior_observation_disclosure_required
    {
        return Err(
            "source-exposure policy must preserve its separate claim and evidence requirements"
                .to_string(),
        );
    }
    for hash in [
        &policy.base_ledger_sha256,
        &policy.supplemental_exposure_ledger_sha256,
        &policy.inherited_v9_protocol_sha256,
    ] {
        if hash.len() != 64
            || !hash
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(
                "source-exposure policy requires lowercase SHA-256 commitments".to_string(),
            );
        }
    }
    // Reconstruct the sealed parent, so rehashing v10 cannot retune its recipe.
    let mut inherited = protocol.clone();
    inherited.schema_version = HISTORICAL_V3_PUBLIC_ID_CENSUS_V2_PROTOCOL_SCHEMA_VERSION;
    inherited.protocol_contract = V9_CONTRACT.to_string();
    inherited.protocol_id = policy.inherited_v9_protocol_id.clone();
    inherited.protocol_sha256 = policy.inherited_v9_protocol_sha256.clone();
    inherited.source_exposure_policy = None;
    validate_historical_v3_protocol(&inherited)
        .map_err(|error| format!("source-exposure inherited v9 recipe does not replay: {error}"))
}
