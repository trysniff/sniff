use super::super::source_exposure_output::write_compact_json_new;
use super::super::source_seal::artifact_io::read_plain_file;
use super::*;

/// Structural parsing does not issue a verified capability.
pub fn read_source_exposure_retained_index(
    path: &Path,
) -> Result<SourceExposureRetainedSourceIndex, String> {
    require_absolute(path)?;
    parse(&read_plain_file(
        path,
        MAX_INDEX_BYTES,
        "retained-source index",
    )?)
}

pub fn write_source_exposure_retained_index_new(
    path: &Path,
    index: &SourceExposureRetainedSourceIndex,
) -> Result<(), String> {
    require_absolute(path)?;
    write_compact_json_new(path, index, MAX_INDEX_BYTES)
}

fn require_absolute(path: &Path) -> Result<(), String> {
    if !path.is_absolute() {
        return Err("retained-source saved index requires an absolute path".into());
    }
    Ok(())
}
