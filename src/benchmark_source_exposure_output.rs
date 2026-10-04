use super::history_v2_slot_store_support::require_plain_directory;
use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt};
use cap_std::ambient_authority;
use cap_std::fs::{Dir, OpenOptions};
use same_file::Handle;
use serde::Serialize;
use std::io::{self, Write};
use std::path::Path;

pub(super) fn require_portable_relative_path(path: &str) -> Result<(), String> {
    if path.is_empty()
        || !path.is_ascii()
        || path.bytes().any(|byte| {
            matches!(byte, b':' | b'\\' | b'<' | b'>' | b'"' | b'|' | b'?' | b'*')
                || byte.is_ascii_control()
        })
        || path.split('/').any(|part| !portable_component(part))
    {
        return Err("source-exposure artifact requires a portable relative path".to_string());
    }
    Ok(())
}

fn portable_component(part: &str) -> bool {
    if part.is_empty() || part == "." || part == ".." || part.ends_with(['.', ' ']) {
        return false;
    }
    let stem = part
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches([' ', '.'])
        .to_ascii_uppercase();
    !["CON", "PRN", "AUX", "NUL"].contains(&stem.as_str())
        && !matches!(
            stem.as_bytes(),
            [b'C', b'O', b'M', b'0'..=b'9'] | [b'L', b'P', b'T', b'0'..=b'9']
        )
}

/// Create through a pinned parent. Never unlink by an ambient name on failure:
/// it may now identify somebody else's file. A failed partial output is untrusted.
pub(super) fn write_compact_json_new<T: Serialize>(
    path: &Path,
    value: &T,
    limit: u64,
) -> Result<(), String> {
    write_with_hooks(path, value, limit, || Ok(()), || Ok(()))
}

fn write_with_hooks<T: Serialize>(
    path: &Path,
    value: &T,
    limit: u64,
    after_pin: impl FnOnce() -> Result<(), String>,
    after_create: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let bytes = encode_bounded(value, limit)?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or("source-exposure output requires an explicit parent directory")?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("source-exposure output requires a UTF-8 filename")?;
    require_portable_relative_path(name)?;
    require_plain_directory(parent, "source-exposure output parent")?;
    let directory = Dir::open_ambient_dir(parent, ambient_authority())
        .map_err(|error| format!("failed to pin source-exposure output parent: {error}"))?;
    let parent_identity = Handle::from_file(
        directory
            .try_clone()
            .map_err(|error| error.to_string())?
            .into_std_file(),
    )
    .map_err(|error| error.to_string())?;
    after_pin()?;
    require_parent_binding(parent, &parent_identity)?;
    let mut options = OpenOptions::new();
    options
        .write(true)
        .create_new(true)
        .follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = directory
        .open_with(name, &options)
        .map_err(|error| format!("failed to create source-exposure output: {error}"))?
        .into_std();
    let identity = Handle::from_file(file.try_clone().map_err(|error| error.to_string())?)
        .map_err(|error| error.to_string())?;
    after_create()?;
    file.write_all(&bytes)
        .and_then(|_| file.sync_all())
        .map_err(|error| format!("failed to persist source-exposure output: {error}"))?;
    require_parent_binding(parent, &parent_identity)?;
    let mut options = OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_fs_ext::OpenOptionsSyncExt;
        options.nonblock(true);
    }
    let current = directory
        .open_with(name, &options)
        .map_err(|error| format!("failed to reidentify source-exposure output: {error}"))?
        .into_std();
    let metadata = current.metadata().map_err(|error| error.to_string())?;
    if !metadata.is_file()
        || metadata.len() != bytes.len() as u64
        || Handle::from_file(current).map_err(|error| error.to_string())? != identity
    {
        return Err("source-exposure output changed its file binding".to_string());
    }
    require_parent_binding(parent, &parent_identity)
}

fn require_parent_binding(parent: &Path, identity: &Handle) -> Result<(), String> {
    require_plain_directory(parent, "source-exposure output parent")?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if std::fs::symlink_metadata(parent)
            .map_err(|error| error.to_string())?
            .file_attributes()
            & 0x0000_0400
            != 0
        {
            return Err("source-exposure output parent is a reparse point".to_string());
        }
    }
    if &Handle::from_path(parent).map_err(|error| error.to_string())? != identity {
        return Err("source-exposure output parent changed its identity".to_string());
    }
    Ok(())
}

pub(super) fn encode_bounded(value: &impl Serialize, limit: u64) -> Result<Vec<u8>, String> {
    let mut writer = BoundedBuffer {
        bytes: Vec::new(),
        limit,
        exceeded: false,
    };
    serde_json::to_writer(&mut writer, value).map_err(|error| error.to_string())?;
    writer.write_all(b"\n").map_err(|error| error.to_string())?;
    if writer.exceeded {
        return Err("source-exposure output exceeds its byte bound".to_string());
    }
    Ok(writer.bytes)
}

struct BoundedBuffer {
    bytes: Vec<u8>,
    limit: u64,
    exceeded: bool,
}

impl Write for BoundedBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.exceeded
            || (self.bytes.len() as u64).saturating_add(bytes.len() as u64) > self.limit
        {
            self.exceeded = true;
            return Err(io::Error::other(
                "source-exposure output exceeds its byte bound",
            ));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
#[path = "benchmark_source_exposure_output_tests.rs"]
mod tests;
