use super::history_v2_slot_store_support::require_plain_directory;
use super::history_v3_time::parse_utc_second;
use super::source_exposure_observation_records::{require_sha256, validate_record};
use super::source_exposure_output::{require_portable_relative_path, write_compact_json_new};
use super::source_seal::artifact_io::{read_artifact_with_limit, read_plain_file};
use super::{
    HISTORICAL_V3_SOURCE_EXPOSURE_PROTOCOL_SCHEMA_VERSION, HistoricalV3Protocol,
    SourceExposureBoundObservation, SourceExposureClaimKind, SourceExposureHistoricalProof,
    SourceExposureKnowledge, SourceExposureObservationArtifact, SourceExposureObservationCatalog,
    SourceExposureObservationLedger, SourceExposureObservationRecord,
    SourceExposureObservationScope, VerifiedSourceExposureBaseLedger,
    validate_historical_v3_protocol,
};
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::Path;

const CONTRACT: &str = "sniffbench-source-exposure-observation-ledger-v1";
pub(super) const CATALOG_CONTRACT: &str = "sniffbench-source-exposure-observation-catalog-v1";
const MAX_CATALOG_BYTES: u64 = 4 * 1024 * 1024;
const MAX_RECORD_BYTES: u64 = 128 * 1024;
const MAX_EVIDENCE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_REPLAY_BYTES: u64 = 128 * 1024 * 1024;
const MAX_LEDGER_BYTES: u64 = 32 * 1024 * 1024;

pub struct SourceExposureObservationInputs<'a> {
    pub artifact_root: &'a Path,
    pub catalog_artifact_path: &'a str,
    pub catalog_sha256: &'a str,
}

/// Original-byte replay only, not complete observation or historical identity proof.
pub struct VerifiedSourceExposureObservationLedger {
    ledger: SourceExposureObservationLedger,
}

impl VerifiedSourceExposureObservationLedger {
    pub fn ledger(&self) -> &SourceExposureObservationLedger {
        &self.ledger
    }
}

pub fn derive_source_exposure_observation_ledger(
    base: &VerifiedSourceExposureBaseLedger,
    inputs: &SourceExposureObservationInputs<'_>,
    previous: Option<&VerifiedSourceExposureObservationLedger>,
) -> Result<SourceExposureObservationLedger, String> {
    if !inputs.artifact_root.is_absolute() {
        return Err("source-exposure observation root must be absolute".to_string());
    }
    require_plain_directory(inputs.artifact_root, "source-exposure observation root")?;
    let mut remaining = MAX_REPLAY_BYTES;
    let catalog_bytes = read_committed(
        inputs.artifact_root,
        &SourceExposureObservationArtifact {
            artifact_path: inputs.catalog_artifact_path.to_string(),
            artifact_sha256: inputs.catalog_sha256.to_string(),
        },
        MAX_CATALOG_BYTES,
        &mut remaining,
    )?;
    let catalog: SourceExposureObservationCatalog = parse(&catalog_bytes)?;
    if catalog.schema_version != 1
        || catalog.contract != CATALOG_CONTRACT
        || catalog.observations.is_empty()
        || catalog.observations.len() > 4096
    {
        return Err(
            "source-exposure observation catalog contract or population is invalid".to_string(),
        );
    }
    let closed_at = parse_utc_second(&catalog.closed_at_utc)?;
    let mut paths = BTreeSet::new();
    let mut ids = BTreeSet::new();
    let mut observations = Vec::with_capacity(catalog.observations.len());
    for (index, artifact) in catalog.observations.iter().enumerate() {
        if !paths.insert(&artifact.artifact_path)
            || artifact.artifact_path == inputs.catalog_artifact_path
        {
            return Err("source-exposure observation catalog repeats an input path".to_string());
        }
        let bytes = read_committed(
            inputs.artifact_root,
            artifact,
            MAX_RECORD_BYTES,
            &mut remaining,
        )?;
        let record: SourceExposureObservationRecord = parse(&bytes)?;
        validate_record(&record, closed_at)?;
        if !ids.insert(record.observation_id.clone()) {
            return Err(
                "source-exposure observation catalog repeats an observation ID".to_string(),
            );
        }
        for evidence in record
            .retained_source_blobs
            .iter()
            .chain(record.receipts.iter().map(|receipt| &receipt.artifact))
        {
            read_committed(
                inputs.artifact_root,
                evidence,
                MAX_EVIDENCE_BYTES,
                &mut remaining,
            )?;
        }
        observations.push(SourceExposureBoundObservation {
            catalog_entry_index: index,
            artifact: artifact.clone(),
            record,
        });
    }
    require_append_only(base, previous, &catalog.closed_at_utc, &observations)?;
    let mut repositories = base
        .ledger()
        .excluded_repositories
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    let mut methods = base
        .ledger()
        .excluded_pilot_method_ids
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    let mut content = BTreeSet::new();
    for observation in &observations {
        repositories.insert(observation.record.repository_name.clone());
        methods.extend(observation.record.excluded_method_ids.iter().cloned());
        content.extend(
            observation
                .record
                .retained_source_blobs
                .iter()
                .map(|blob| blob.artifact_sha256.clone()),
        );
    }
    let mut ledger = SourceExposureObservationLedger {
        schema_version: 1,
        contract: CONTRACT.to_string(),
        claim_kind: SourceExposureClaimKind::SourceExposure,
        scope: SourceExposureObservationScope::FrozenPriorAndRecordedObservationsOnly,
        base_ledger_sha256: base.ledger().ledger_sha256.clone(),
        cutoff_utc: base.ledger().cutoff_utc.clone(),
        catalog_sha256: inputs.catalog_sha256.to_string(),
        closed_at_utc: catalog.closed_at_utc,
        previous_ledger_sha256: previous.map(|value| value.ledger.ledger_sha256.clone()),
        unknown_observation_time_count: observations
            .iter()
            .filter(|entry| entry.record.observed_at_utc.is_none())
            .count(),
        observations,
        excluded_repositories: repositories.into_iter().collect(),
        excluded_method_ids: methods.into_iter().collect(),
        retained_source_sha256s: content.into_iter().collect(),
        exposure_knowledge: SourceExposureKnowledge::IncompleteKnownExposureOnly,
        historical_identity_proof: SourceExposureHistoricalProof::NotIssued,
        publication_qualified: false,
        ledger_sha256: String::new(),
    };
    commit_ledger(&mut ledger, MAX_LEDGER_BYTES)?;
    Ok(ledger)
}

pub fn verify_source_exposure_observation_ledger(
    base: &VerifiedSourceExposureBaseLedger,
    inputs: &SourceExposureObservationInputs<'_>,
    previous: Option<&VerifiedSourceExposureObservationLedger>,
    saved: &SourceExposureObservationLedger,
) -> Result<VerifiedSourceExposureObservationLedger, String> {
    let ledger = derive_source_exposure_observation_ledger(base, inputs, previous)?;
    if saved != &ledger {
        return Err(
            "source-exposure observation ledger does not replay from its original catalog/evidence"
                .to_string(),
        );
    }
    Ok(VerifiedSourceExposureObservationLedger { ledger })
}

pub fn validate_source_exposure_observation_policy(
    protocol: &HistoricalV3Protocol,
    base: &VerifiedSourceExposureBaseLedger,
    observations: &VerifiedSourceExposureObservationLedger,
) -> Result<(), String> {
    validate_historical_v3_protocol(protocol)?;
    let policy = protocol
        .source_exposure_policy
        .as_ref()
        .ok_or("missing source-exposure policy")?;
    if protocol.schema_version != HISTORICAL_V3_SOURCE_EXPOSURE_PROTOCOL_SCHEMA_VERSION
        || policy.base_ledger_sha256 != base.ledger().ledger_sha256
        || protocol.prior_benchmark_identity_seal_sha256 != base.ledger().prior_seal_sha256
        || observations.ledger.base_ledger_sha256 != base.ledger().ledger_sha256
        || policy.supplemental_exposure_ledger_sha256 != observations.ledger.ledger_sha256
    {
        return Err(
            "source-exposure protocol does not bind the verified supplemental observations"
                .to_string(),
        );
    }
    Ok(())
}

/// Structural read only; issue trust through original catalog/evidence replay.
pub fn read_source_exposure_observation_ledger(
    path: &Path,
) -> Result<SourceExposureObservationLedger, String> {
    if !path.is_absolute() {
        return Err("source-exposure saved ledger path must be absolute".to_string());
    }
    parse(&read_plain_file(
        path,
        MAX_LEDGER_BYTES,
        "source-exposure observation ledger",
    )?)
}

pub fn write_source_exposure_observation_ledger_new(
    path: &Path,
    ledger: &SourceExposureObservationLedger,
) -> Result<(), String> {
    if !path.is_absolute() {
        return Err("source-exposure output ledger path must be absolute".to_string());
    }
    write_compact_json_new(path, ledger, MAX_LEDGER_BYTES)
}

fn commit_ledger(ledger: &mut SourceExposureObservationLedger, limit: u64) -> Result<(), String> {
    ledger.ledger_sha256.clear();
    let bytes = serde_json::to_vec(&ledger).map_err(|error| error.to_string())?;
    // The saved encoding adds the 64-byte commitment and a final newline.
    if (bytes.len() as u64).saturating_add(65) > limit {
        return Err("source-exposure observation ledger exceeds its output bound".to_string());
    }
    ledger.ledger_sha256 = sha256(&bytes);
    Ok(())
}

fn require_append_only(
    base: &VerifiedSourceExposureBaseLedger,
    previous: Option<&VerifiedSourceExposureObservationLedger>,
    closed_at: &str,
    observations: &[SourceExposureBoundObservation],
) -> Result<(), String> {
    if let Some(previous) = previous
        && (previous.ledger.base_ledger_sha256 != base.ledger().ledger_sha256
            || parse_utc_second(closed_at)? <= parse_utc_second(&previous.ledger.closed_at_utc)?
            || observations.len() <= previous.ledger.observations.len()
            || !observations.starts_with(&previous.ledger.observations))
    {
        return Err(
            "source-exposure extension must append to the unchanged verified prior ledger"
                .to_string(),
        );
    }
    Ok(())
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
        return Err("source-exposure observation artifact is empty or changed".to_string());
    }
    Ok(bytes)
}

fn parse<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    let value = super::unique_json::parse(bytes)
        .map_err(|error| format!("invalid source-exposure JSON: {error}"))?;
    serde_json::from_value(value)
        .map_err(|error| format!("invalid source-exposure schema: {error}"))
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[cfg(test)]
#[path = "benchmark_source_exposure_observations_tests.rs"]
pub(crate) mod tests;
