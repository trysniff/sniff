#[path = "parser_impl.rs"]
mod parser_impl;

use crate::types::{FileRecord, LocalFileSymbols};
use std::path::Path;

pub fn supports_source_path(file_path: &str) -> bool {
    Path::new(file_path)
        .extension()
        .and_then(|extension| extension.to_str())
        .and_then(crate::languages::get_adapter)
        .is_some()
}

pub fn parse_file(file_path: &str) -> FileRecord {
    parser_impl::parse_file(file_path)
}

pub fn parse_file_checked(file_path: &str) -> Result<FileRecord, String> {
    parser_impl::parse_file_checked(file_path)
}

pub fn parse_source_checked(file_path: &str, source_bytes: &[u8]) -> Result<FileRecord, String> {
    parser_impl::parse_source_checked(file_path, source_bytes)
}

/// Production review census. Legacy entry points retain their sealed recipes.
pub fn parse_file_for_review_checked(file_path: &str) -> Result<FileRecord, String> {
    parser_impl::parse_file_for_review_checked(file_path)
}

pub fn parse_source_for_review_checked(
    file_path: &str,
    source_bytes: &[u8],
) -> Result<FileRecord, String> {
    parser_impl::parse_source_for_review_checked(file_path, source_bytes)
}

#[cfg(any(test, feature = "sniffbench-frame"))]
pub(crate) fn parse_source_for_review_checked_with_method_limit(
    file_path: &str,
    source_bytes: &[u8],
    maximum_methods: usize,
) -> Result<FileRecord, String> {
    parser_impl::parse_source_for_review_checked_with_method_limit(
        file_path,
        source_bytes,
        maximum_methods,
    )
}

pub(crate) fn parse_source_checked_with_method_limit(
    file_path: &str,
    source_bytes: &[u8],
    maximum_methods: usize,
) -> Result<FileRecord, String> {
    parser_impl::parse_source_checked_with_method_limit(file_path, source_bytes, maximum_methods)
}

pub fn parse_file_symbols(file_path: &str) -> LocalFileSymbols {
    parser_impl::parse_file_symbols(file_path)
}

pub fn parse_file_symbols_checked(file_path: &str) -> Result<LocalFileSymbols, String> {
    parser_impl::parse_file_symbols_checked(file_path)
}

pub fn parse_source_symbols_checked(
    file_path: &str,
    source_bytes: &[u8],
) -> Result<LocalFileSymbols, String> {
    parser_impl::parse_source_symbols_checked(file_path, source_bytes)
}

pub(crate) fn parse_tree_sitter_source_checked(
    file_path: &str,
    source_bytes: &[u8],
) -> Result<tree_sitter::Tree, String> {
    parser_impl::parse_tree_sitter_source_checked(file_path, source_bytes)
}

#[cfg(test)]
#[path = "tests/parser_review_limits.rs"]
mod review_limit_tests;
