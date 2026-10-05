use super::source_exposure_known_ids::{bounded_commit, read_structural, require_absolute};
use super::source_exposure_output::write_compact_json_new;
use super::{
    SourceExposureClaimKind, SourceExposureHistoricalProof, SourceExposureReviewCensusAudit,
    SourceExposureReviewFile, SourceExposureReviewParserRecipe, SourceExposureReviewSnapshot,
    SourceExposureReviewUnit, SourceExposureRevisionKind, VerifiedSourceExposureCandidateExport,
};
use crate::types::{FileRecord, MethodRecord};
use sha2::{Digest, Sha256};
use std::path::Path;

const CONTRACT: &str = "sniffbench-source-exposure-production-review-census-v1";
const MAX_METHODS: usize = 16384;
const MAX_SOURCE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_METHOD_BYTES: u64 = 256 * 1024 * 1024;
const MAX_AUDIT: u64 = 128 * 1024 * 1024;

/// Parser units only. Borrowing retains the original owned export for consumers.
pub struct VerifiedSourceExposureReviewCensus<'a> {
    audit: SourceExposureReviewCensusAudit,
    export: &'a VerifiedSourceExposureCandidateExport,
    records: Vec<(SourceExposureRevisionKind, Vec<FileRecord>)>,
}

impl VerifiedSourceExposureReviewCensus<'_> {
    pub fn audit(&self) -> &SourceExposureReviewCensusAudit {
        &self.audit
    }

    pub fn file_records(
        &self,
        revision: SourceExposureRevisionKind,
    ) -> Result<&[FileRecord], String> {
        self.export.require_intact()?;
        self.records
            .iter()
            .find(|(side, _)| *side == revision)
            .map(|(_, files)| files.as_slice())
            .ok_or_else(|| "production review census revision is absent".into())
    }
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn source_budget(
    export: &VerifiedSourceExposureCandidateExport,
    limit: u64,
) -> Result<u64, String> {
    let mut remaining = limit;
    for snapshot in &export.audit().snapshots {
        for file in &snapshot.files {
            if crate::parser::supports_source_path(&file.repository_path) {
                remaining = remaining
                    .checked_sub(file.byte_count)
                    .ok_or("production review census exceeds its source-byte bound")?;
            }
        }
    }
    Ok(limit - remaining)
}

fn units(
    revision: SourceExposureRevisionKind,
    record: &FileRecord,
    remaining: &mut u64,
) -> Result<Vec<SourceExposureReviewUnit>, String> {
    record
        .methods
        .iter()
        .enumerate()
        .map(|(method_index, method)| {
            *remaining = remaining
                .checked_sub(method.source.len() as u64)
                .ok_or("production review census exceeds its retained method-byte bound")?;
            unit(revision, &record.file_path, method_index, method)
        })
        .collect()
}

fn unit(
    revision: SourceExposureRevisionKind,
    path: &str,
    method_index: usize,
    method: &MethodRecord,
) -> Result<SourceExposureReviewUnit, String> {
    let source_sha256 = sha256(method.source.as_bytes());
    let identity = serde_json::to_vec(&(
        CONTRACT,
        revision,
        path,
        method_index,
        &method.name,
        method.start_line,
        method.end_line,
        &source_sha256,
    ))
    .map_err(|error| error.to_string())?;
    Ok(SourceExposureReviewUnit {
        parser_unit_id: sha256(&identity),
        method_index,
        name: method.name.clone(),
        start_line: method.start_line,
        end_line: method.end_line,
        source_byte_count: method.source.len(),
        source_sha256,
        is_exported: method.is_exported,
        loc: method.loc,
        param_count: method.param_count,
        nesting_depth: method.nesting_depth,
    })
}

pub fn derive_source_exposure_review_census(
    export: &VerifiedSourceExposureCandidateExport,
) -> Result<VerifiedSourceExposureReviewCensus<'_>, String> {
    export.require_intact()?;
    let source_byte_count = source_budget(export, MAX_SOURCE_BYTES)?;
    let mut remaining = MAX_METHOD_BYTES;
    let mut snapshots = Vec::new();
    let mut records = Vec::new();
    let mut source_file_count = 0;
    let mut method_count = 0;
    for snapshot in &export.audit().snapshots {
        let mut files = Vec::new();
        let mut parsed_files = Vec::new();
        for file in &snapshot.files {
            if !crate::parser::supports_source_path(&file.repository_path) {
                continue;
            }
            let bytes = export.read_file(snapshot.revision, &file.repository_path)?;
            let record = crate::parser::parse_source_for_review_checked_with_method_limit(
                &file.repository_path,
                &bytes,
                MAX_METHODS,
            )?;
            let methods = units(snapshot.revision, &record, &mut remaining)?;
            method_count += methods.len();
            source_file_count += 1;
            files.push(SourceExposureReviewFile {
                repository_path: file.repository_path.clone(),
                blob_oid: file.blob_oid.clone(),
                source_byte_count: file.byte_count,
                source_sha256: sha256(&bytes),
                language: record.language.clone(),
                methods,
            });
            parsed_files.push(record);
        }
        snapshots.push(SourceExposureReviewSnapshot {
            revision: snapshot.revision,
            commit_oid: snapshot.commit_oid.clone(),
            files,
        });
        records.push((snapshot.revision, parsed_files));
    }
    export.require_intact()?;
    let original = export.audit();
    let mut audit = SourceExposureReviewCensusAudit {
        schema_version: 1,
        contract: CONTRACT.into(),
        claim_kind: SourceExposureClaimKind::SourceExposure,
        parser_recipe: SourceExposureReviewParserRecipe::ProductionNamedCallableReviewV1,
        export_audit_sha256: original.audit_sha256.clone(),
        protocol_sha256: original.protocol_sha256.clone(),
        collection_audit_sha256: original.collection_audit_sha256.clone(),
        source_audit_sha256: original.source_audit_sha256.clone(),
        stream_rank: original.stream_rank,
        rank_sha256: original.rank_sha256.clone(),
        identity: original.identity.clone(),
        snapshots,
        source_file_count,
        method_count,
        source_byte_count,
        method_source_byte_count: MAX_METHOD_BYTES - remaining,
        compiler_context_complete: false,
        historical_identity_proof: SourceExposureHistoricalProof::NotIssued,
        candidate_admission_issued: false,
        publication_qualified: false,
        audit_sha256: String::new(),
    };
    audit.audit_sha256 = bounded_commit(&audit, MAX_AUDIT)?;
    Ok(VerifiedSourceExposureReviewCensus {
        audit,
        export,
        records,
    })
}

pub fn verify_source_exposure_review_census<'a>(
    export: &'a VerifiedSourceExposureCandidateExport,
    saved: &SourceExposureReviewCensusAudit,
) -> Result<VerifiedSourceExposureReviewCensus<'a>, String> {
    let census = derive_source_exposure_review_census(export)?;
    if census.audit() != saved {
        return Err("production review census does not reparse its verified exported bytes".into());
    }
    Ok(census)
}

pub fn read_source_exposure_review_census(
    path: &Path,
) -> Result<SourceExposureReviewCensusAudit, String> {
    read_structural(path, MAX_AUDIT)
}

pub fn write_source_exposure_review_census_new(
    path: &Path,
    audit: &SourceExposureReviewCensusAudit,
) -> Result<(), String> {
    require_absolute(path)?;
    write_compact_json_new(path, audit, MAX_AUDIT)
}

#[cfg(test)]
#[path = "benchmark_source_exposure_review_tests.rs"]
mod tests;
