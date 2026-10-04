use super::history_v3_time::parse_utc_second;
use super::public_id_census::replay::canonical_name;
use super::{
    SourceExposureObservationKind as Kind, SourceExposureObservationRecord,
    SourceExposureReceiptKind as Receipt, SourceExposureRetainedSourceState as State,
};
use std::collections::BTreeSet;

pub(super) const RECORD_CONTRACT: &str = "sniffbench-source-exposure-observation-record-v1";

pub(super) fn validate_record(
    record: &SourceExposureObservationRecord,
    closed_at: i64,
) -> Result<(), String> {
    if record.schema_version != 1
        || record.contract != RECORD_CONTRACT
        || record.observation_id.is_empty()
        || record.observation_id.len() > 128
        || !record
            .observation_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        || canonical_name(&record.repository_name)? != record.repository_name
    {
        return Err("source-exposure observation identity or contract is invalid".to_string());
    }
    if let Some(timestamp) = &record.observed_at_utc
        && parse_utc_second(timestamp)? > closed_at
    {
        return Err("source-exposure observation is after catalog closure".to_string());
    }
    if record.excluded_method_ids.len() > 256
        || record.retained_source_blobs.len() > 32
        || record.receipts.is_empty()
        || record.receipts.len() > 32
    {
        return Err("source-exposure observation exceeds its evidence/count bounds".to_string());
    }
    let mut methods = BTreeSet::new();
    for method in &record.excluded_method_ids {
        require_sha256(method)?;
        if !methods.insert(method) {
            return Err("source-exposure observation repeats a method exclusion".to_string());
        }
    }
    let required_receipt = match record.kind {
        Kind::SelectionDeclared => Receipt::SelectionRecord,
        Kind::MetadataObserved => Receipt::MetadataRecord,
        Kind::SourceReceived | Kind::PartialOrUnknownTransfer => Receipt::TransferRecord,
        Kind::SourceReviewed => Receipt::ReviewRecord,
        Kind::LabelsObserved => Receipt::LabelRecord,
    };
    if !record
        .receipts
        .iter()
        .any(|receipt| receipt.kind == required_receipt)
    {
        return Err(
            "source-exposure observation lacks its stage-specific recorded receipt".to_string(),
        );
    }
    if (record.retained_source_state == State::Available) == record.retained_source_blobs.is_empty()
        || (matches!(
            record.kind,
            Kind::SelectionDeclared | Kind::MetadataObserved
        ) && record.retained_source_state != State::NotAssessed)
        || (matches!(record.kind, Kind::SourceReceived | Kind::SourceReviewed)
            && record.retained_source_state == State::NotAssessed)
    {
        return Err(
            "source-exposure observation must preserve explicit retained-source knowledge"
                .to_string(),
        );
    }
    let mut paths = BTreeSet::new();
    for artifact in record
        .retained_source_blobs
        .iter()
        .chain(record.receipts.iter().map(|receipt| &receipt.artifact))
    {
        require_sha256(&artifact.artifact_sha256)?;
        if !paths.insert(&artifact.artifact_path) {
            return Err("source-exposure observation repeats an evidence path".to_string());
        }
    }
    Ok(())
}

pub(super) fn require_sha256(value: &str) -> Result<(), String> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err("source-exposure observation requires a lowercase SHA-256".to_string());
    }
    Ok(())
}
