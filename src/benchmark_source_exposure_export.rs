use super::{
    SourceExposureCandidateSourceInputs, VerifiedSourceExposureCandidateSource, derive_with_store,
    io, runtime::GitStore,
};
use crate::benchmark::release::source_exposure_known_ids::{
    bounded_commit, read_structural, require_absolute,
};
use crate::benchmark::release::source_exposure_output::write_compact_json_new;
use crate::benchmark::release::{
    HistoricalV3Protocol, SourceExposureClaimKind, SourceExposureHistoricalProof,
    SourceExposureRevisionKind, VerifiedSourceExposureCandidateCollection,
};
use cap_std::{ambient_authority, fs::Dir};
use std::path::{Path, PathBuf};

#[path = "benchmark_source_exposure_export_schema.rs"]
mod schema;
pub use schema::*;
#[path = "benchmark_source_exposure_export_files.rs"]
mod files;
#[path = "benchmark_source_exposure_export_read.rs"]
mod read;

const CONTRACT: &str = "sniffbench-source-exposure-candidate-export-v1";
const MAX_AUDIT: u64 = 128 * 1024 * 1024;
const MAX_EXPORTED_BYTES: u64 = 3 * io::MAX_OBJECT_TOTAL;

/// Owned, replay-issued roots. Structural JSON cannot construct this capability.
pub struct VerifiedSourceExposureCandidateExport {
    audit: SourceExposureCandidateExportAudit,
    directory: Dir,
    store: GitStore,
}

impl VerifiedSourceExposureCandidateExport {
    pub fn audit(&self) -> &SourceExposureCandidateExportAudit {
        &self.audit
    }

    pub(crate) fn read_file(
        &self,
        revision: SourceExposureRevisionKind,
        path: &str,
    ) -> Result<Vec<u8>, String> {
        files::validate_root_binding(&self.directory, self.store.path())?;
        let snapshot = self
            .audit
            .snapshots
            .iter()
            .find(|s| s.revision == revision)
            .ok_or("candidate export revision is absent")?;
        let receipt = snapshot
            .files
            .iter()
            .find(|f| f.repository_path == path)
            .ok_or("candidate export file is absent")?;
        let bytes = read::from_revision(&self.directory, snapshot, receipt)?;
        files::validate_root_binding(&self.directory, self.store.path())?;
        Ok(bytes)
    }

    pub fn require_posix_modes(&self) -> Result<(), String> {
        self.require_intact()?;
        if self.audit.mode_fidelity != SourceExposureExportModeFidelity::PosixPermissionsEnforced {
            return Err(
                "candidate byte export does not prove POSIX execution permissions on this platform"
                    .into(),
            );
        }
        Ok(())
    }

    pub fn require_intact(&self) -> Result<(), String> {
        files::validate_root_binding(&self.directory, self.store.path())?;
        for snapshot in &self.audit.snapshots {
            files::validate_snapshot(&self.directory, snapshot)?;
        }
        Ok(())
    }

    /// Source-byte roots only, not execution authority. Revalidate every revision.
    pub fn revision_root(&self, revision: SourceExposureRevisionKind) -> Result<PathBuf, String> {
        self.require_intact()?;
        Ok(self.store.path().join(files::revision_name(revision)))
    }
}

pub fn export_source_exposure_candidate(
    protocol: &HistoricalV3Protocol,
    collection: &VerifiedSourceExposureCandidateCollection,
    source: &VerifiedSourceExposureCandidateSource,
    inputs: &SourceExposureCandidateSourceInputs<'_>,
) -> Result<VerifiedSourceExposureCandidateExport, String> {
    let (replayed, store) = derive_with_store(protocol, collection, inputs)?;
    if &replayed != source.audit() {
        return Err(
            "candidate export source capability does not replay from original inputs".into(),
        );
    }
    let snapshots = files::plan(&replayed)?;
    let directory = Dir::open_ambient_dir(store.path(), ambient_authority())
        .map_err(|error| error.to_string())?;
    let mut exported_byte_count = 0;
    for snapshot in &snapshots {
        files::write_snapshot(&directory, snapshot, inputs.artifact_root)?;
        for file in &snapshot.files {
            exported_byte_count += file.byte_count;
        }
    }
    let mut audit = SourceExposureCandidateExportAudit {
        schema_version: 1,
        contract: CONTRACT.into(),
        claim_kind: SourceExposureClaimKind::SourceExposure,
        scope: SourceExposureExportScope::ReplayedCompleteRegularTreeBytesOnly,
        mode_fidelity: if cfg!(unix) {
            SourceExposureExportModeFidelity::PosixPermissionsEnforced
        } else {
            SourceExposureExportModeFidelity::GitModesRecordedOnly
        },
        protocol_sha256: protocol.protocol_sha256.clone(),
        collection_audit_sha256: collection.audit().audit_sha256.clone(),
        source_audit_sha256: replayed.audit_sha256,
        stream_rank: replayed.catalog.stream_rank,
        rank_sha256: replayed.catalog.rank_sha256,
        identity: replayed.catalog.identity,
        object_format: replayed.catalog.object_format,
        snapshots,
        exported_byte_count,
        historical_identity_proof: SourceExposureHistoricalProof::NotIssued,
        candidate_admission_issued: false,
        publication_qualified: false,
        audit_sha256: String::new(),
    };
    audit.audit_sha256 = bounded_commit(&audit, MAX_AUDIT)?;
    let export = VerifiedSourceExposureCandidateExport {
        audit,
        directory,
        store,
    };
    export.require_intact()?;
    Ok(export)
}

pub fn verify_source_exposure_candidate_export(
    protocol: &HistoricalV3Protocol,
    collection: &VerifiedSourceExposureCandidateCollection,
    source: &VerifiedSourceExposureCandidateSource,
    inputs: &SourceExposureCandidateSourceInputs<'_>,
    saved: &SourceExposureCandidateExportAudit,
) -> Result<VerifiedSourceExposureCandidateExport, String> {
    let export = export_source_exposure_candidate(protocol, collection, source, inputs)?;
    if export.audit() != saved {
        return Err("candidate export audit does not replay from complete original trees".into());
    }
    Ok(export)
}

pub fn read_source_exposure_candidate_export(
    path: &Path,
) -> Result<SourceExposureCandidateExportAudit, String> {
    read_structural(path, MAX_AUDIT)
}

pub fn write_source_exposure_candidate_export_new(
    path: &Path,
    audit: &SourceExposureCandidateExportAudit,
) -> Result<(), String> {
    require_absolute(path)?;
    write_compact_json_new(path, audit, MAX_AUDIT)
}

#[cfg(test)]
#[path = "benchmark_source_exposure_export_tests.rs"]
mod tests;
