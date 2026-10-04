use super::history_v2_slot_store_support::{require_plain_directory, write_compact_json_new};
use super::source_seal::artifact_io::read_plain_file;
use super::{
    HISTORICAL_V3_REPOSITORY_CREATED_AFTER_UTC, HistoricalV3PriorBenchmarkIdentitySeal,
    ModelReviewAssignments, SourceExposureClaimKind, SourceExposureContentKnowledge,
    SourceExposureHistoricalProof, SourceExposureLedger, SourceExposureLedgerScope,
    SourceExposurePriorMembership, derive_frozen_historical_v3_prior_identity_seal,
    validate_historical_v3_prior_identity_seal,
};
use sha2::{Digest, Sha256};
use std::path::Path;

const CONTRACT: &str = "sniffbench-source-exposure-ledger-v1";
const PILOT_ASSIGNMENTS_SHA256: &str =
    "b7c1c40b8937b223408b074022aa7231eee804763f998ef335444cc0580c388a";
const MAX_LEDGER_BYTES: u64 = 4 * 1024 * 1024;
const MAX_ASSIGNMENTS_BYTES: u64 = 2 * 1024 * 1024;

pub struct FrozenSourceExposureInputs<'a> {
    pub artifact_root: &'a Path,
    pub frame: &'a Path,
    pub exclusions: &'a Path,
    pub selection: &'a Path,
    pub pilot_assignments: &'a Path,
}

/// Issued only by original-input replay; intentionally not deserializable.
pub struct VerifiedSourceExposureBaseLedger {
    ledger: SourceExposureLedger,
    prior_seal: HistoricalV3PriorBenchmarkIdentitySeal,
}

impl VerifiedSourceExposureBaseLedger {
    pub fn ledger(&self) -> &SourceExposureLedger {
        &self.ledger
    }

    pub(super) fn prior_seal(&self) -> &HistoricalV3PriorBenchmarkIdentitySeal {
        &self.prior_seal
    }
}

/// Derives exclusions from exact pinned sources, never from caller-issued names
/// or current GitHub lookups. This does not issue historical existence proof.
pub fn derive_frozen_source_exposure_ledger(
    inputs: &FrozenSourceExposureInputs<'_>,
) -> Result<SourceExposureLedger, String> {
    replay_frozen_inputs(inputs).map(|verified| verified.ledger)
}

fn replay_frozen_inputs(
    inputs: &FrozenSourceExposureInputs<'_>,
) -> Result<VerifiedSourceExposureBaseLedger, String> {
    let seal = derive_frozen_historical_v3_prior_identity_seal(
        inputs.artifact_root,
        inputs.frame,
        inputs.exclusions,
        inputs.selection,
    )?;
    require_frozen_shape(&seal)?;
    if !inputs.pilot_assignments.is_absolute() {
        return Err("source-exposure pilot assignments path must be absolute".to_string());
    }
    let bytes = read_plain_file(
        inputs.pilot_assignments,
        MAX_ASSIGNMENTS_BYTES,
        "source-exposure pilot assignments",
    )?;
    let exclusions = read_pilot_exclusions(&bytes)?;
    Ok(VerifiedSourceExposureBaseLedger {
        ledger: assemble_ledger(&seal, &exclusions)?,
        prior_seal: seal,
    })
}

pub fn validate_frozen_source_exposure_ledger(
    inputs: &FrozenSourceExposureInputs<'_>,
    ledger: &SourceExposureLedger,
) -> Result<(), String> {
    verify_frozen_source_exposure_ledger(inputs, ledger).map(|_| ())
}

pub fn verify_frozen_source_exposure_ledger(
    inputs: &FrozenSourceExposureInputs<'_>,
    ledger: &SourceExposureLedger,
) -> Result<VerifiedSourceExposureBaseLedger, String> {
    let verified = replay_frozen_inputs(inputs)?;
    require_ledger_match(ledger, &verified.ledger)?;
    Ok(verified)
}

#[cfg(test)]
pub(super) fn synthetic_verified_base(
    prior_seal: HistoricalV3PriorBenchmarkIdentitySeal,
) -> VerifiedSourceExposureBaseLedger {
    VerifiedSourceExposureBaseLedger {
        ledger: assemble_ledger(&prior_seal, &["b".repeat(64)]).unwrap(),
        prior_seal,
    }
}

/// Structural read only; original-source replay is required before trusting it.
pub fn read_source_exposure_ledger(path: &Path) -> Result<SourceExposureLedger, String> {
    let bytes = read_plain_file(path, MAX_LEDGER_BYTES, "source-exposure ledger")?;
    serde_json::from_slice(&bytes)
        .map_err(|error| format!("invalid source-exposure ledger: {error}"))
}

pub fn write_source_exposure_ledger_new(
    path: &Path,
    ledger: &SourceExposureLedger,
) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .ok_or("source-exposure output requires an explicit parent directory")?;
    require_plain_directory(parent, "source-exposure output parent")?;
    write_compact_json_new(path, ledger, MAX_LEDGER_BYTES)
}

fn require_frozen_shape(seal: &HistoricalV3PriorBenchmarkIdentitySeal) -> Result<(), String> {
    let expected = [
        ("blind-oss-v1", 12),
        ("historical-v1", 600),
        ("historical-v2", 664),
        ("intentional-boundary-v1", 600),
        ("slopcodebench", 2),
        ("synthetic-gold-v1", 1),
    ];
    if seal.repositories.len() != 1279
        || seal.inputs.len() != expected.len()
        || seal
            .inputs
            .iter()
            .zip(expected)
            .any(|(input, (id, count))| {
                input.artifact_id != id || input.repositories.len() != count
            })
    {
        return Err("source-exposure frozen prior membership changed".to_string());
    }
    Ok(())
}

fn read_pilot_exclusions(bytes: &[u8]) -> Result<Vec<String>, String> {
    if sha256(bytes) != PILOT_ASSIGNMENTS_SHA256 {
        return Err(
            "source-exposure pilot assignments differ from the pinned artifact".to_string(),
        );
    }
    let assignments: ModelReviewAssignments = serde_json::from_slice(bytes)
        .map_err(|error| format!("invalid pinned pilot assignments: {error}"))?;
    if assignments.excluded_method_ids.len() != 6 {
        return Err("source-exposure frozen pilot exclusions changed".to_string());
    }
    Ok(assignments.excluded_method_ids)
}

fn assemble_ledger(
    seal: &HistoricalV3PriorBenchmarkIdentitySeal,
    pilot_exclusions: &[String],
) -> Result<SourceExposureLedger, String> {
    validate_historical_v3_prior_identity_seal(seal)?;
    let prior_memberships = seal
        .inputs
        .iter()
        .flat_map(|input| {
            input.repositories.iter().enumerate().map(|(index, name)| {
                SourceExposurePriorMembership {
                    partition: input.artifact_id.clone(),
                    source_artifact_sha256: input.artifact_sha256.clone(),
                    seal_entry_index: index,
                    prior_name: name.clone(),
                    content_knowledge: SourceExposureContentKnowledge::NotAssessedByThisLedger,
                }
            })
        })
        .collect();
    let mut ledger = SourceExposureLedger {
        schema_version: 1,
        contract: CONTRACT.to_string(),
        claim_kind: SourceExposureClaimKind::SourceExposure,
        scope: SourceExposureLedgerScope::FrozenPriorDeclarationsOnly,
        cutoff_utc: HISTORICAL_V3_REPOSITORY_CREATED_AFTER_UTC.to_string(),
        prior_seal_sha256: seal.seal_sha256.clone(),
        prior_memberships,
        excluded_repositories: seal.repositories.clone(),
        pilot_assignments_sha256: PILOT_ASSIGNMENTS_SHA256.to_string(),
        excluded_pilot_method_ids: pilot_exclusions.to_vec(),
        historical_identity_proof: SourceExposureHistoricalProof::NotIssued,
        publication_qualified: false,
        ledger_sha256: String::new(),
    };
    ledger.ledger_sha256 = sha256(&serde_json::to_vec(&ledger).map_err(|error| error.to_string())?);
    Ok(ledger)
}

fn require_ledger_match(
    ledger: &SourceExposureLedger,
    expected: &SourceExposureLedger,
) -> Result<(), String> {
    if ledger != expected {
        return Err("source-exposure ledger does not replay from original exclusions".to_string());
    }
    Ok(())
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[cfg(test)]
#[path = "benchmark_source_exposure_tests.rs"]
mod tests;
