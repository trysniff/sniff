use super::super::{
    SourceExposureGitObjectCatalog, SourceExposureGitObjectKind, SourceExposureRevisionFile,
};
use super::io;
use std::collections::BTreeMap;
use std::path::Path;

pub(super) fn derive(
    root: &Path,
    catalog: &SourceExposureGitObjectCatalog,
) -> Result<Vec<SourceExposureRevisionFile>, String> {
    let blobs = catalog
        .objects
        .iter()
        .filter(|o| o.kind == SourceExposureGitObjectKind::Blob)
        .map(|o| (o.oid.as_str(), &o.artifact))
        .collect::<BTreeMap<_, _>>();
    let mut remaining = io::MAX_PARSED_SOURCE;
    let mut files = Vec::new();
    for snapshot in &catalog.snapshots {
        for entry in &snapshot.entries {
            if !crate::parser::supports_source_path(&entry.repository_path) {
                continue;
            }
            if entry.kind != "blob" || !matches!(entry.mode.as_str(), "100644" | "100755") {
                return Err(
                    "candidate source path must be a regular captured blob, not a symlink/gitlink"
                        .into(),
                );
            }
            let artifact = blobs
                .get(entry.oid.as_str())
                .ok_or("candidate source tree blob lacks its original artifact")?;
            let bytes = io::read_committed(root, artifact, io::MAX_OBJECT.min(remaining.max(1)))?;
            io::consume(&mut remaining, bytes.len())?;
            let (language, methods) = super::super::source_exposure_fingerprints::derive(
                &entry.repository_path,
                &bytes,
                io::MAX_METHODS,
            )?;
            files.push(SourceExposureRevisionFile {
                revision: snapshot.revision,
                repository_path: entry.repository_path.clone(),
                blob_oid: entry.oid.clone(),
                artifact: (*artifact).clone(),
                language,
                source_byte_count: bytes.len(),
                methods,
            });
        }
    }
    Ok(files)
}
