use super::*;
use std::fs;
use std::path::Path;

#[path = "parser_impl_file_methods.rs"]
mod methods;
#[path = "parser_impl_file_symbols.rs"]
mod symbols;

fn load_file_context(file_path: &str) -> Option<(Vec<u8>, LanguageAdapter)> {
    load_file_context_checked(file_path).ok()
}

fn load_file_context_checked(file_path: &str) -> Result<(Vec<u8>, LanguageAdapter), String> {
    let path = Path::new(file_path);
    let source_bytes =
        fs::read(path).map_err(|err| format!("failed to read source file {file_path}: {err}"))?;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .ok_or_else(|| format!("source file has no supported extension: {file_path}"))?;
    let adapter = languages::get_adapter(ext)
        .ok_or_else(|| format!("unsupported source extension for {file_path}"))?;
    Ok((source_bytes, adapter))
}

fn is_python_stub(file_path: &str) -> bool {
    Path::new(file_path)
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("pyi"))
}

pub(in crate::parser) fn parse_file(file_path: &str) -> FileRecord {
    let mut record = FileRecord {
        file_path: file_path.to_string(),
        source: String::new(),
        language: String::new(),
        methods: Vec::new(),
    };

    let Some((source_bytes, adapter)) = load_file_context(file_path) else {
        return record;
    };

    record.source = String::from_utf8_lossy(&source_bytes).into_owned();
    record.language = adapter.name.clone();
    let _ = methods::parse_methods_for_language(&mut record, file_path, &adapter);
    if is_python_stub(file_path) {
        record.methods.clear();
    }

    record
}

pub(in crate::parser) fn parse_file_checked(file_path: &str) -> Result<FileRecord, String> {
    let (source_bytes, adapter) = load_file_context_checked(file_path)?;
    parse_source_with_adapter_checked(file_path, &source_bytes, &adapter)
}

pub(in crate::parser) fn parse_file_for_review_checked(
    file_path: &str,
) -> Result<FileRecord, String> {
    let (source_bytes, adapter) = load_file_context_checked(file_path)?;
    parse_review_with_adapter_checked(file_path, &source_bytes, &adapter, None)
}

pub(in crate::parser) fn parse_source_for_review_checked(
    file_path: &str,
    source_bytes: &[u8],
) -> Result<FileRecord, String> {
    parse_review_source_with_limit_checked(file_path, source_bytes, None)
}

#[cfg(any(test, feature = "sniffbench-frame"))]
pub(in crate::parser) fn parse_source_for_review_checked_with_method_limit(
    file_path: &str,
    source_bytes: &[u8],
    maximum_methods: usize,
) -> Result<FileRecord, String> {
    parse_review_source_with_limit_checked(file_path, source_bytes, Some(maximum_methods))
}

fn parse_review_source_with_limit_checked(
    file_path: &str,
    source_bytes: &[u8],
    maximum_methods: Option<usize>,
) -> Result<FileRecord, String> {
    let extension = Path::new(file_path)
        .extension()
        .and_then(|extension| extension.to_str())
        .ok_or_else(|| format!("source file has no supported extension: {file_path}"))?;
    let adapter = languages::get_adapter(extension)
        .ok_or_else(|| format!("unsupported source extension for {file_path}"))?;
    parse_review_with_adapter_checked(file_path, source_bytes, &adapter, maximum_methods)
}

fn parse_review_with_adapter_checked(
    file_path: &str,
    source_bytes: &[u8],
    adapter: &LanguageAdapter,
    maximum_methods: Option<usize>,
) -> Result<FileRecord, String> {
    if !matches!(
        adapter.name.as_str(),
        "python" | "javascript" | "typescript"
    ) {
        return parse_source_with_adapter_and_limit_checked(
            file_path,
            source_bytes,
            adapter,
            maximum_methods,
        );
    }
    let source = std::str::from_utf8(source_bytes)
        .map_err(|err| format!("source file is not valid UTF-8 {file_path}: {err}"))?;
    let mut record = FileRecord {
        file_path: file_path.into(),
        source: source.into(),
        language: adapter.name.clone(),
        methods: Vec::new(),
    };
    if matches!(adapter.name.as_str(), "javascript" | "typescript") {
        methods::parse_js_ts_review_methods(&mut record, file_path, maximum_methods)?;
        return Ok(record);
    }
    if is_python_stub(file_path) && maximum_methods.is_some() {
        rustpython_parser::parse(source, rustpython_parser::Mode::Module, file_path)
            .map_err(|error| format!("failed to parse {file_path}: {error}"))?;
        return Ok(record);
    }
    match maximum_methods {
        Some(maximum) => {
            python_review_methods::extract_with_method_limit(&mut record, Some(maximum))?
        }
        None => python_review_methods::extract(&mut record)?,
    }
    if is_python_stub(file_path) {
        record.methods.clear();
    }
    Ok(record)
}

pub(in crate::parser) fn parse_source_checked(
    file_path: &str,
    source_bytes: &[u8],
) -> Result<FileRecord, String> {
    parse_source_with_limit_checked(file_path, source_bytes, None)
}

pub(in crate::parser) fn parse_source_checked_with_method_limit(
    file_path: &str,
    source_bytes: &[u8],
    maximum_methods: usize,
) -> Result<FileRecord, String> {
    parse_source_with_limit_checked(file_path, source_bytes, Some(maximum_methods))
}

fn parse_source_with_limit_checked(
    file_path: &str,
    source_bytes: &[u8],
    maximum_methods: Option<usize>,
) -> Result<FileRecord, String> {
    let path = Path::new(file_path);
    let ext = path
        .extension()
        .and_then(|extension| extension.to_str())
        .ok_or_else(|| format!("source file has no supported extension: {file_path}"))?;
    let adapter = languages::get_adapter(ext)
        .ok_or_else(|| format!("unsupported source extension for {file_path}"))?;
    parse_source_with_adapter_and_limit_checked(file_path, source_bytes, &adapter, maximum_methods)
}

fn parse_source_with_adapter_checked(
    file_path: &str,
    source_bytes: &[u8],
    adapter: &LanguageAdapter,
) -> Result<FileRecord, String> {
    parse_source_with_adapter_and_limit_checked(file_path, source_bytes, adapter, None)
}

fn parse_source_with_adapter_and_limit_checked(
    file_path: &str,
    source_bytes: &[u8],
    adapter: &LanguageAdapter,
    maximum_methods: Option<usize>,
) -> Result<FileRecord, String> {
    let source = std::str::from_utf8(source_bytes)
        .map_err(|err| format!("source file is not valid UTF-8 {file_path}: {err}"))?
        .to_string();
    let mut record = FileRecord {
        file_path: file_path.to_string(),
        source,
        language: adapter.name.clone(),
        methods: Vec::new(),
    };
    methods::parse_methods_for_language_with_limit(
        &mut record,
        file_path,
        adapter,
        maximum_methods,
    )?;
    if is_python_stub(file_path) {
        record.methods.clear();
    }
    Ok(record)
}

pub(in crate::parser) fn parse_file_symbols_checked(
    file_path: &str,
) -> Result<LocalFileSymbols, String> {
    let (source_bytes, adapter) = load_file_context_checked(file_path)?;
    parse_source_symbols_with_adapter_checked(file_path, &source_bytes, &adapter)
}

pub(in crate::parser) fn parse_source_symbols_checked(
    file_path: &str,
    source_bytes: &[u8],
) -> Result<LocalFileSymbols, String> {
    let path = Path::new(file_path);
    let ext = path
        .extension()
        .and_then(|extension| extension.to_str())
        .ok_or_else(|| format!("source file has no supported extension: {file_path}"))?;
    let adapter = languages::get_adapter(ext)
        .ok_or_else(|| format!("unsupported source extension for {file_path}"))?;
    parse_source_symbols_with_adapter_checked(file_path, source_bytes, &adapter)
}

fn parse_source_symbols_with_adapter_checked(
    file_path: &str,
    source_bytes: &[u8],
    adapter: &LanguageAdapter,
) -> Result<LocalFileSymbols, String> {
    let source_text = std::str::from_utf8(source_bytes)
        .map_err(|err| format!("source file is not valid UTF-8 {file_path}: {err}"))?;

    // Validate the same syntax used by the method extractor before building
    // the graph, so graph failures cannot silently become zero references.
    let mut validation_record = FileRecord {
        file_path: file_path.to_string(),
        source: source_text.to_string(),
        language: adapter.name.clone(),
        methods: Vec::new(),
    };
    methods::parse_methods_for_language(&mut validation_record, file_path, adapter)?;

    Ok(symbols::parse_symbols_for_language(
        source_text,
        source_bytes,
        file_path,
        adapter,
    ))
}

pub(in crate::parser) fn parse_file_symbols(file_path: &str) -> LocalFileSymbols {
    let Some((source_bytes, adapter)) = load_file_context(file_path) else {
        return LocalFileSymbols {
            file_path: file_path.to_string(),
            definitions: Vec::new(),
            imports: Vec::new(),
            exports: Vec::new(),
            modules: Vec::new(),
            types: Vec::new(),
            references: Vec::new(),
        };
    };

    let source_text = String::from_utf8_lossy(&source_bytes).into_owned();
    symbols::parse_symbols_for_language(&source_text, &source_bytes, file_path, &adapter)
}

#[cfg(test)]
#[path = "tests/parser_impl_file.rs"]
mod tests;
