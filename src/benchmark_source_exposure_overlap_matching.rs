use super::super::{
    SourceExposureExactOverlap, SourceExposureRetainedSourceIndex, SourceExposureRevisionFile,
};
use std::collections::BTreeMap;

pub(super) const MAX_FILES: usize = 65536;
pub(super) const MAX_METHODS: usize = 262144;
pub(super) const MAX_PAIRS: usize = 65536;

pub(super) fn check_inventory(
    file_count: usize,
    mut methods: impl Iterator<Item = usize>,
) -> Result<(), String> {
    if file_count > MAX_FILES {
        return Err("retained overlap file inventory exceeds its count bound".into());
    }
    let count = methods
        .try_fold(0usize, |total, count| total.checked_add(count))
        .ok_or("retained overlap method count overflow")?;
    if count > MAX_METHODS {
        return Err("retained overlap aggregate method inventory exceeds its count bound".into());
    }
    Ok(())
}

fn key(hash: &str, bytes: usize) -> Option<(&str, usize)> {
    (bytes != 0).then_some((hash, bytes))
}

pub(super) fn require_capacity(current: usize, additional: usize) -> Result<(), String> {
    if current
        .checked_add(additional)
        .is_none_or(|total| total > MAX_PAIRS)
    {
        return Err(
            "retained overlap pair expansion exceeds its bound; no partial audit issued".into(),
        );
    }
    Ok(())
}

pub(super) fn derive(
    candidate: &[SourceExposureRevisionFile],
    retained: &SourceExposureRetainedSourceIndex,
) -> Result<Vec<SourceExposureExactOverlap>, String> {
    check_inventory(candidate.len(), candidate.iter().map(|f| f.methods.len()))?;
    check_inventory(
        retained.files.len(),
        retained.files.iter().map(|f| f.methods.len()),
    )?;
    let mut files = BTreeMap::<(&str, usize), Vec<usize>>::new();
    let mut methods = BTreeMap::<(&str, usize), Vec<(usize, usize)>>::new();
    for (file_index, file) in retained.files.iter().enumerate() {
        if let Some(key) = key(&file.artifact.artifact_sha256, file.source_byte_count) {
            files.entry(key).or_default().push(file_index);
        }
        for (method_index, method) in file.methods.iter().enumerate() {
            if let Some(key) = key(&method.source_sha256, method.source_byte_count) {
                methods
                    .entry(key)
                    .or_default()
                    .push((file_index, method_index));
            }
        }
    }
    let mut matches = Vec::new();
    for (candidate_file_index, file) in candidate.iter().enumerate() {
        if let Some(rows) = key(&file.artifact.artifact_sha256, file.source_byte_count)
            .and_then(|key| files.get(&key))
        {
            require_capacity(matches.len(), rows.len())?;
            matches.extend(rows.iter().map(|retained_file_index| {
                SourceExposureExactOverlap::File {
                    candidate_file_index,
                    retained_file_index: *retained_file_index,
                }
            }));
        }
        for (candidate_method_index, method) in file.methods.iter().enumerate() {
            if let Some(rows) = key(&method.source_sha256, method.source_byte_count)
                .and_then(|key| methods.get(&key))
            {
                require_capacity(matches.len(), rows.len())?;
                matches.extend(
                    rows.iter()
                        .map(|(retained_file_index, retained_method_index)| {
                            SourceExposureExactOverlap::ParsedMethod {
                                candidate_file_index,
                                candidate_method_index,
                                retained_file_index: *retained_file_index,
                                retained_method_index: *retained_method_index,
                            }
                        }),
                );
            }
        }
    }
    Ok(matches)
}
