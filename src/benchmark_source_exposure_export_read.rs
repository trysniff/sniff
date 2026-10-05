use super::{SourceExposureExportFile, SourceExposureExportSnapshot, files, io};
use crate::benchmark::release::source_seal::artifact_io::open_plain_file;
use cap_fs_ext::DirExt;
use cap_std::fs::Dir;
use std::io::Read;
use std::path::Path;

pub(super) fn from_revision(
    directory: &Dir,
    snapshot: &SourceExposureExportSnapshot,
    receipt: &SourceExposureExportFile,
) -> Result<Vec<u8>, String> {
    let mut parent = directory
        .open_dir_nofollow(files::revision_name(snapshot.revision))
        .map_err(|error| error.to_string())?;
    let mut components = receipt.repository_path.split('/').collect::<Vec<_>>();
    let name = components
        .pop()
        .ok_or("candidate export lacks a filename")?;
    for component in components {
        parent = parent
            .open_dir_nofollow(component)
            .map_err(|error| error.to_string())?;
    }
    from_parent(&parent, name, receipt)
}

pub(super) fn from_parent(
    parent: &Dir,
    name: &str,
    receipt: &SourceExposureExportFile,
) -> Result<Vec<u8>, String> {
    let file = open_plain_file(
        parent,
        Path::new(name),
        receipt.byte_count,
        "candidate export file",
    )?;
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    if !metadata.is_file() || metadata.len() != receipt.byte_count {
        return Err("candidate export file kind or size changed".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o7777;
        if mode
            != if receipt.mode == "100755" {
                0o755
            } else {
                0o644
            }
        {
            return Err("candidate export executable mode changed".into());
        }
    }
    let mut bytes = Vec::new();
    file.take(receipt.byte_count + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() as u64 != receipt.byte_count
        || io::sha256(&bytes) != receipt.original_artifact.artifact_sha256
    {
        return Err("candidate export bytes changed".into());
    }
    Ok(bytes)
}
