use super::history_v3_time::parse_utc_second;
use super::source_exposure_output::{encode_bounded, write_compact_json_new};
use super::source_seal::artifact_io::read_plain_file;
use super::{
    HistoricalV3PriorTemporalObligationStatus as Status,
    HistoricalV3PriorTemporalWitness as Witness, SourceExposureClaimKind,
    SourceExposureHistoricalProof, SourceExposureKnownIdLedger, SourceExposureKnownIdScope,
    SourceExposureKnownRepositoryId, VerifiedHistoricalV3PriorTemporalCoverage,
    VerifiedSourceExposureBaseLedger,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

const CONTRACT: &str = "sniffbench-source-exposure-known-id-ledger-v1";
const MAX_LEDGER_BYTES: u64 = 32 * 1024 * 1024;

pub struct VerifiedSourceExposureKnownIds {
    ledger: SourceExposureKnownIdLedger,
}

impl VerifiedSourceExposureKnownIds {
    pub fn ledger(&self) -> &SourceExposureKnownIdLedger {
        &self.ledger
    }
}

pub fn derive_source_exposure_known_ids(
    base: &VerifiedSourceExposureBaseLedger,
    coverage: &VerifiedHistoricalV3PriorTemporalCoverage,
) -> Result<SourceExposureKnownIdLedger, String> {
    let original = coverage.coverage();
    let frozen = base.ledger();
    if original.prior_seal_sha256 != frozen.prior_seal_sha256
        || original.cutoff_utc != frozen.cutoff_utc
        || original.publication_qualified
        || original.obligations.len() != frozen.prior_memberships.len()
    {
        return Err("known-ID ledger requires the exact verified coverage and frozen base".into());
    }
    let cutoff = parse_utc_second(&frozen.cutoff_utc)?;
    let mut known = BTreeMap::<u64, SourceExposureKnownRepositoryId>::new();
    let mut nodes = BTreeMap::new();
    let mut no_id = Vec::new();
    let mut unresolved = Vec::new();
    for (index, (row, membership)) in original
        .obligations
        .iter()
        .zip(&frozen.prior_memberships)
        .enumerate()
    {
        if row.partition != membership.partition
            || row.source_artifact_sha256 != membership.source_artifact_sha256
            || row.seal_entry_index != membership.seal_entry_index
            || row.prior_name != membership.prior_name
        {
            return Err("known-ID coverage membership does not match the frozen base".into());
        }
        let (repository_id, node_id, created) = match &row.evidence {
            Status::UnresolvedOriginalEntity => {
                unresolved.push(index);
                continue;
            }
            Status::SourceReplayed { witness, .. } => match witness {
                Witness::SelectedPr(_) => {
                    no_id.push(index);
                    continue;
                }
                Witness::BlindRepository(witness) => (
                    witness.github_repository_id,
                    &witness.github_node_id,
                    &witness.created_at_utc,
                ),
                Witness::ResearchOrSyntheticRepository(witness) => (
                    witness.github_repository_id,
                    &witness.github_node_id,
                    &witness.created_at_utc,
                ),
            },
        };
        if repository_id == 0 || node_id.is_empty() || parse_utc_second(created)? > cutoff {
            return Err("known-ID witness has invalid identity or post-cutoff creation".into());
        }
        if let Some(previous) = nodes.insert(node_id.clone(), repository_id)
            && previous != repository_id
        {
            return Err("known-ID witnesses disagree on an immutable node identity".into());
        }
        let entry = known
            .entry(repository_id)
            .or_insert_with(|| SourceExposureKnownRepositoryId {
                repository_id,
                node_id: node_id.clone(),
                created_at_utc: created.clone(),
                coverage_obligation_indices: Vec::new(),
            });
        if entry.node_id != *node_id || entry.created_at_utc != *created {
            return Err("known-ID witnesses disagree on an immutable repository identity".into());
        }
        entry.coverage_obligation_indices.push(index);
    }
    if unresolved.len() != original.unresolved_obligation_count
        || original.obligations.len() - unresolved.len()
            != original.source_replayed_obligation_count
    {
        return Err("known-ID coverage counts contradict their retained obligations".into());
    }
    let mut ledger = SourceExposureKnownIdLedger {
        schema_version: 1,
        contract: CONTRACT.into(),
        claim_kind: SourceExposureClaimKind::SourceExposure,
        scope: SourceExposureKnownIdScope::SourceBackedKnownRepositoryIdsOnly,
        base_ledger_sha256: frozen.ledger_sha256.clone(),
        coverage_sha256: original.coverage_sha256.clone(),
        prior_seal_sha256: frozen.prior_seal_sha256.clone(),
        cutoff_utc: frozen.cutoff_utc.clone(),
        obligations: original.obligations.clone(),
        known_repository_ids: known.into_values().collect(),
        replayed_without_repository_id_indices: no_id,
        unresolved_original_entity_indices: unresolved,
        excluded_repositories: frozen.excluded_repositories.clone(),
        excluded_pilot_method_ids: frozen.excluded_pilot_method_ids.clone(),
        historical_identity_proof: SourceExposureHistoricalProof::NotIssued,
        publication_qualified: false,
        ledger_sha256: String::new(),
    };
    ledger.ledger_sha256 = bounded_commit(&ledger, MAX_LEDGER_BYTES)?;
    Ok(ledger)
}

pub fn verify_source_exposure_known_ids(
    base: &VerifiedSourceExposureBaseLedger,
    coverage: &VerifiedHistoricalV3PriorTemporalCoverage,
    saved: &SourceExposureKnownIdLedger,
) -> Result<VerifiedSourceExposureKnownIds, String> {
    let ledger = derive_source_exposure_known_ids(base, coverage)?;
    if &ledger != saved {
        return Err("known-ID ledger does not replay from its original verified inputs".into());
    }
    Ok(VerifiedSourceExposureKnownIds { ledger })
}

/// Structural read only; no capability is issued by parsing.
pub fn read_source_exposure_known_ids(path: &Path) -> Result<SourceExposureKnownIdLedger, String> {
    read_structural(path, MAX_LEDGER_BYTES)
}

pub fn write_source_exposure_known_ids_new(
    path: &Path,
    ledger: &SourceExposureKnownIdLedger,
) -> Result<(), String> {
    require_absolute(path)?;
    write_compact_json_new(path, ledger, MAX_LEDGER_BYTES)
}

pub(super) fn bounded_commit(value: &impl serde::Serialize, limit: u64) -> Result<String, String> {
    let bytes = encode_bounded(
        value,
        limit.checked_sub(64).ok_or("known-ID bound is too small")?,
    )?;
    Ok(format!("{:x}", Sha256::digest(&bytes[..bytes.len() - 1])))
}

pub(super) fn read_structural<T: serde::de::DeserializeOwned>(
    path: &Path,
    limit: u64,
) -> Result<T, String> {
    require_absolute(path)?;
    let bytes = read_plain_file(path, limit, "source-exposure known-ID evidence")?;
    let value = super::unique_json::parse(&bytes).map_err(|error| error.to_string())?;
    serde_json::from_value(value).map_err(|error| error.to_string())
}

pub(super) fn require_absolute(path: &Path) -> Result<(), String> {
    if !path.is_absolute() {
        return Err("source-exposure known-ID evidence requires an absolute path".into());
    }
    Ok(())
}

#[cfg(test)]
#[path = "benchmark_source_exposure_known_ids_tests.rs"]
pub(crate) mod tests;
