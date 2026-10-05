use super::{MAX_EXPORTED_BYTES, SourceExposureExportFile, SourceExposureExportSnapshot, io};
use crate::benchmark::release::source_exposure_output::require_portable_relative_path;
use crate::benchmark::release::source_seal::artifact_io::open_plain_file;
use crate::benchmark::release::{
    SourceExposureCandidateSourceAudit, SourceExposureGitTreeEntry, SourceExposureRevisionKind,
};
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, OpenOptions};
use same_file::Handle;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::Path;

pub(super) fn revision_name(revision: SourceExposureRevisionKind) -> &'static str {
    match revision {
        SourceExposureRevisionKind::Base => "base",
        SourceExposureRevisionKind::Head => "head",
        SourceExposureRevisionKind::Merge => "merge",
    }
}

fn require_paths(entries: &[SourceExposureGitTreeEntry]) -> Result<(), String> {
    if entries.len() > io::MAX_TREE_ENTRIES {
        return Err("candidate export tree exceeds its entry bound".into());
    }
    let mut coordinates = BTreeMap::new();
    for entry in entries {
        require_portable_relative_path(&entry.repository_path)?;
        if entry.kind != "blob" || !matches!(entry.mode.as_str(), "100644" | "100755") {
            return Err("candidate export requires additional evidence for non-regular tree entries; no partial export".into());
        }
        let components = entry.repository_path.split('/').collect::<Vec<_>>();
        let mut prefix = String::new();
        for (index, component) in components.iter().enumerate() {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(component);
            let file = index + 1 == components.len();
            let key = prefix.to_ascii_lowercase();
            if let Some((previous, was_file)) = coordinates.get(&key) {
                if previous != &prefix || *was_file || file {
                    return Err(
                        "candidate export has a case-fold, duplicate or file/directory collision"
                            .into(),
                    );
                }
            } else {
                coordinates.insert(key, (prefix.clone(), file));
            }
        }
    }
    Ok(())
}

pub(super) fn plan(
    source: &SourceExposureCandidateSourceAudit,
) -> Result<Vec<SourceExposureExportSnapshot>, String> {
    let objects = source
        .objects
        .iter()
        .map(|receipt| (&receipt.object.oid, receipt))
        .collect::<BTreeMap<_, _>>();
    let mut remaining = MAX_EXPORTED_BYTES;
    let mut result = Vec::new();
    for snapshot in &source.catalog.snapshots {
        require_paths(&snapshot.entries)?;
        let mut files = Vec::new();
        for entry in &snapshot.entries {
            let receipt = objects
                .get(&entry.oid)
                .ok_or("candidate export lacks an original blob receipt")?;
            let size = receipt.original_byte_count as u64;
            if size > io::MAX_OBJECT {
                return Err("candidate export blob exceeds its byte bound".into());
            }
            remaining = remaining
                .checked_sub(size)
                .ok_or("candidate export exceeds its aggregate byte bound")?;
            files.push(SourceExposureExportFile {
                repository_path: entry.repository_path.clone(),
                mode: entry.mode.clone(),
                blob_oid: entry.oid.clone(),
                original_artifact: receipt.object.artifact.clone(),
                byte_count: size,
            });
        }
        result.push(SourceExposureExportSnapshot {
            revision: snapshot.revision,
            commit_oid: snapshot.commit_oid.clone(),
            tree_oid: snapshot.tree_oid.clone(),
            files,
        });
    }
    Ok(result)
}

pub(super) fn write_snapshot(
    directory: &Dir,
    snapshot: &SourceExposureExportSnapshot,
    artifacts: &Path,
) -> Result<(), String> {
    let name = revision_name(snapshot.revision);
    directory
        .create_dir(name)
        .map_err(|error| error.to_string())?;
    let root = directory
        .open_dir_nofollow(name)
        .map_err(|error| error.to_string())?;
    for receipt in &snapshot.files {
        let bytes = io::read_committed(artifacts, &receipt.original_artifact, io::MAX_OBJECT)?;
        if bytes.len() as u64 != receipt.byte_count {
            return Err("candidate export original blob length changed".into());
        }
        let mut components = receipt.repository_path.split('/').collect::<Vec<_>>();
        let name = components
            .pop()
            .ok_or("candidate export lacks a filename")?;
        let mut parent = root.try_clone().map_err(|error| error.to_string())?;
        for component in components {
            match parent.create_dir(component) {
                Ok(()) => (),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(error) => return Err(error.to_string()),
            }
            parent = parent
                .open_dir_nofollow(component)
                .map_err(|error| error.to_string())?;
        }
        let mut options = OpenOptions::new();
        options
            .write(true)
            .create_new(true)
            .follow(FollowSymlinks::No);
        let mut file = parent
            .open_with(name, &options)
            .map_err(|error| error.to_string())?
            .into_std();
        file.write_all(&bytes).map_err(|error| error.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(
                if receipt.mode == "100755" {
                    0o755
                } else {
                    0o644
                },
            ))
            .map_err(|error| error.to_string())?;
        }
        file.sync_all().map_err(|error| error.to_string())?;
    }
    Ok(())
}

pub(super) fn validate_root_binding(directory: &Dir, path: &Path) -> Result<(), String> {
    super::io::require_root(path, "owned candidate export root")?;
    let pinned = Handle::from_file(
        directory
            .try_clone()
            .map_err(|error| error.to_string())?
            .into_std_file(),
    )
    .map_err(|error| error.to_string())?;
    if pinned != Handle::from_path(path).map_err(|error| error.to_string())? {
        return Err("owned candidate export root changed its binding".into());
    }
    Ok(())
}

pub(super) fn validate_snapshot(
    directory: &Dir,
    snapshot: &SourceExposureExportSnapshot,
) -> Result<(), String> {
    let root = directory
        .open_dir_nofollow(revision_name(snapshot.revision))
        .map_err(|error| error.to_string())?;
    let expected = snapshot
        .files
        .iter()
        .map(|file| (file.repository_path.as_str(), file))
        .collect::<BTreeMap<_, _>>();
    let directories = expected
        .keys()
        .flat_map(|path| {
            path.match_indices('/')
                .map(|(index, _)| path[..index].to_string())
                .collect::<Vec<_>>()
        })
        .collect::<BTreeSet<_>>();
    let mut seen = BTreeSet::new();
    let mut pending = vec![(root, String::new())];
    while let Some((parent, prefix)) = pending.pop() {
        for entry in parent.entries().map_err(|error| error.to_string())? {
            let name = entry.map_err(|error| error.to_string())?.file_name();
            let name = name
                .to_str()
                .ok_or("candidate export contains a non-UTF8 path")?;
            let path = if prefix.is_empty() {
                name.into()
            } else {
                format!("{prefix}/{name}")
            };
            let metadata = parent
                .symlink_metadata(name)
                .map_err(|error| error.to_string())?;
            if metadata.file_type().is_symlink() {
                return Err("candidate export contains redirected content".into());
            }
            if metadata.is_dir() {
                if !directories.contains(&path) {
                    return Err("candidate export contains an extra directory".into());
                }
                pending.push((
                    parent
                        .open_dir_nofollow(name)
                        .map_err(|error| error.to_string())?,
                    path,
                ));
            } else {
                let receipt = expected
                    .get(path.as_str())
                    .ok_or("candidate export contains an extra file")?;
                let file = open_plain_file(
                    &parent,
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
                seen.insert(path);
            }
        }
    }
    if seen.iter().map(String::as_str).collect::<BTreeSet<_>>()
        != expected.keys().copied().collect()
    {
        return Err("candidate export is missing original tree files".into());
    }
    Ok(())
}

#[cfg(test)]
#[path = "benchmark_source_exposure_export_boundaries.rs"]
mod boundaries;
