use super::SourceExposureRetainedMethod;
use sha2::{Digest, Sha256};

pub(super) fn derive(
    path: &str,
    bytes: &[u8],
    limit: usize,
) -> Result<(String, Vec<SourceExposureRetainedMethod>), String> {
    let parsed = crate::parser::parse_source_checked_with_method_limit(path, bytes, limit)?;
    if parsed.methods.len() > limit {
        return Err("source file exceeds its method-count bound".into());
    }
    let methods = parsed
        .methods
        .into_iter()
        .enumerate()
        .map(|(method_index, method)| SourceExposureRetainedMethod {
            method_index,
            name: method.name,
            start_line: method.start_line,
            end_line: method.end_line,
            source_byte_count: method.source.len(),
            source_sha256: format!("{:x}", Sha256::digest(method.source.as_bytes())),
        })
        .collect();
    Ok((parsed.language, methods))
}
