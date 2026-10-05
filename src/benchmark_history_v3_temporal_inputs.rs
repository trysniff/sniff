use super::super::source_seal::artifact_io::read_artifact_with_limit;
use super::sha256;
use std::path::Path;

const ORIGINALS: [(&str, &str); 4] = [
    (
        "sniffbench/non-blind-v1-selection-policy.json",
        "43269a234b55ff406edf1893584418d0eefc3a79eada16764c2114fd7f88c44d",
    ),
    (
        "sniffbench/historical-v2-prior-exclusions.json",
        "74bccb100eb48ab87952bd7eec137b2285edbc68d2547715bc0e06a80e029f76",
    ),
    (
        "sniffbench/historical-v3-blind-prior-identities-response.json",
        "2e11d32941f4a9addc88b72301f3312a02ac938e9b3d18107df475d180992141",
    ),
    (
        "sniffbench/historical-v3-small-prior-identities-response.json",
        "45d43ea544fe3ee6ecb407657f7bf56a918646b49d4ef74b8f4b673d536c0885",
    ),
];

pub(super) fn read(root: &Path, maximum_bytes: u64) -> Result<[Vec<u8>; 4], String> {
    if !root.is_absolute() {
        return Err("original temporal-coverage source repository must be absolute".into());
    }
    let read = |(path, expected): (&str, &str)| {
        let bytes = read_artifact_with_limit(root, path, maximum_bytes)?;
        if sha256(&bytes) != expected {
            return Err(format!("original temporal-coverage bytes changed: {path}"));
        }
        Ok(bytes)
    };
    Ok([
        read(ORIGINALS[0])?,
        read(ORIGINALS[1])?,
        read(ORIGINALS[2])?,
        read(ORIGINALS[3])?,
    ])
}

#[cfg(test)]
#[path = "benchmark_history_v3_temporal_inputs_tests.rs"]
mod tests;
