use crate::semantic_index::{
    RepositoryPath, SemanticIndex, SemanticLocation, SemanticResolution, SemanticSymbolCategory,
    SemanticSymbolId, SemanticSymbolOrigin, SemanticUnresolvedReason,
};
use crate::types::{FileRecord, MethodRecord};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[path = "semantic_method_join_python.rs"]
mod python_exclusions;
#[cfg(test)]
#[path = "tests/semantic_method_join_python_review.rs"]
mod python_review_tests;
#[path = "semantic_method_join_rust_cfg.rs"]
mod rust_cfg;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SemanticMethodKey {
    pub file: RepositoryPath,
    pub name: String,
    pub start_line: u32,
    pub end_line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticMethodBinding {
    pub method: SemanticMethodKey,
    pub symbol: SemanticResolution<SemanticSymbolId>,
    pub definition: Option<SemanticLocation>,
    pub coverage: SemanticMethodCoverage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SemanticMethodCoverage {
    Indexed,
    CompilerExcluded { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticMethodJoin {
    pub bindings: BTreeMap<SemanticMethodKey, SemanticMethodBinding>,
}

type DefinitionLineIndex<'a> =
    BTreeMap<RepositoryPath, BTreeMap<u32, Vec<(&'a SemanticSymbolId, &'a SemanticLocation)>>>;

/// Compiler-resolved facts keyed by the exact AST method identity used by the
/// analyzer. The text is deliberately rendered from typed SCIP data here so
/// prompts cannot silently replace compiler facts with name-based guesses.
pub type CompilerMethodContexts = BTreeMap<String, String>;

#[path = "semantic_method_relationships.rs"]
mod relationships;
#[cfg(test)]
pub use relationships::CompilerRelationshipKind;
pub use relationships::{CompilerMethodReference, compiler_method_references};

pub fn method_context_key(file_path: &str, method_name: &str, start_line: usize) -> String {
    format!(
        "{}::{}:{}",
        file_path.replace('\\', "/"),
        method_name,
        start_line
    )
}

/// Re-index compiler method contexts from `file::name:line` keys to reviewed
/// `MethodReviewRecord::unit_id` keys so downstream synthesis and
/// counterfactual proof stages can look up compiler facts by `unit_id`.
pub(crate) fn compiler_contexts_by_unit_id(
    records: &[crate::report_types::MethodReviewRecord],
    contexts: &CompilerMethodContexts,
) -> CompilerMethodContexts {
    let mut mapped = CompilerMethodContexts::new();
    for record in records {
        if let Some(context) = contexts.get(&record.unit_id).or_else(|| {
            contexts.get(&method_context_key(
                &record.file_path,
                &record.method_name,
                record.start_line,
            ))
        }) {
            mapped.insert(record.unit_id.clone(), context.clone());
        }
    }
    mapped
}

#[path = "semantic_method_context.rs"]
mod context;
pub(crate) use context::has_direct_forwarding;
#[cfg(test)]
pub use context::render_compiler_method_contexts;

#[path = "semantic_method_evidence.rs"]
mod evidence;
pub(crate) use evidence::{CompilerMethodEvidence, build_compiler_method_evidence};

impl SemanticMethodJoin {
    pub fn resolved_count(&self) -> usize {
        self.bindings
            .values()
            .filter(|binding| matches!(binding.symbol, SemanticResolution::Resolved { .. }))
            .count()
    }

    pub fn unresolved_count(&self) -> usize {
        self.bindings
            .values()
            .filter(|binding| {
                matches!(binding.coverage, SemanticMethodCoverage::Indexed)
                    && matches!(binding.symbol, SemanticResolution::Unresolved { .. })
            })
            .count()
    }

    pub fn compiler_excluded_count(&self) -> usize {
        self.bindings
            .values()
            .filter(|binding| {
                matches!(
                    binding.coverage,
                    SemanticMethodCoverage::CompilerExcluded { .. }
                )
            })
            .count()
    }

    pub fn require_complete(&self) -> Result<(), String> {
        let unresolved = self
            .bindings
            .values()
            .filter_map(|binding| match (&binding.coverage, &binding.symbol) {
                (SemanticMethodCoverage::CompilerExcluded { .. }, _) => None,
                (_, SemanticResolution::Resolved { .. }) => None,
                (_, SemanticResolution::Unresolved { detail, .. }) => Some(detail.as_str()),
            })
            .take(8)
            .collect::<Vec<_>>();
        if unresolved.is_empty() {
            return Ok(());
        }
        let remaining = self.unresolved_count().saturating_sub(unresolved.len());
        let suffix = (remaining > 0).then(|| format!("; and {remaining} more"));
        Err(format!(
            "semantic AST-to-SCIP join is incomplete for {} method(s): {}{}",
            self.unresolved_count(),
            unresolved.join("; "),
            suffix.unwrap_or_default()
        ))
    }
}

pub fn join_methods(
    repository_root: &Path,
    files: &[FileRecord],
    index: &SemanticIndex,
) -> Result<SemanticMethodJoin, String> {
    let root = fs::canonicalize(repository_root).map_err(|error| {
        format!(
            "failed to resolve semantic method join repository root {}: {error}",
            repository_root.display()
        )
    })?;
    let definition_lines = definition_line_index(index);
    let mut bindings = BTreeMap::new();
    for file in files {
        let path = repository_relative_path(&root, Path::new(&file.file_path))?;
        for method in &file.methods {
            let key = method_key(path.clone(), method)?;
            let binding = bind_method(&key, file, method, index, &definition_lines);
            if bindings.insert(key.clone(), binding).is_some() {
                return Err(format!(
                    "duplicate AST method identity in semantic join: {}::{}:{}-{}",
                    key.file.0, key.name, key.start_line, key.end_line
                ));
            }
        }
    }
    Ok(SemanticMethodJoin { bindings })
}

fn definition_line_index(index: &SemanticIndex) -> DefinitionLineIndex<'_> {
    let mut lines = DefinitionLineIndex::new();
    for (symbol_id, symbol) in &index.symbols {
        for definition in &symbol.definitions {
            lines
                .entry(definition.document.clone())
                .or_default()
                .entry(definition.range.start.line)
                .or_default()
                .push((symbol_id, definition));
        }
    }
    lines
}

fn method_key(path: RepositoryPath, method: &MethodRecord) -> Result<SemanticMethodKey, String> {
    let start_line = u32::try_from(method.start_line).map_err(|_| {
        format!(
            "AST method {} in {} has a start line outside SCIP range",
            method.name, method.file_path
        )
    })?;
    let end_line = u32::try_from(method.end_line).map_err(|_| {
        format!(
            "AST method {} in {} has an end line outside SCIP range",
            method.name, method.file_path
        )
    })?;
    if start_line == 0 || end_line < start_line {
        return Err(format!(
            "AST method {} in {} has invalid range {}-{}",
            method.name, method.file_path, start_line, end_line
        ));
    }
    Ok(SemanticMethodKey {
        file: path,
        name: method.name.clone(),
        start_line,
        end_line,
    })
}

fn bind_method(
    key: &SemanticMethodKey,
    file: &FileRecord,
    method: &MethodRecord,
    index: &SemanticIndex,
    definition_lines: &DefinitionLineIndex<'_>,
) -> SemanticMethodBinding {
    let unresolved = |reason: SemanticUnresolvedReason, detail: String| SemanticMethodBinding {
        method: key.clone(),
        symbol: SemanticResolution::Unresolved {
            reason,
            raw_target: Some(method.name.clone()),
            detail,
        },
        definition: None,
        coverage: SemanticMethodCoverage::Indexed,
    };

    let Some(document) = index.documents.get(&key.file) else {
        return unresolved(
            SemanticUnresolvedReason::MissingIndexerFact,
            format!("{} has no SCIP document", key.file.0),
        );
    };
    let (definition_line, compiler_excluded) =
        rust_cfg::method_info(file, method).unwrap_or((key.start_line.saturating_sub(1), None));
    let js_like = file.language.eq_ignore_ascii_case("javascript")
        || file.language.eq_ignore_ascii_case("typescript");
    let python_like = file.language.eq_ignore_ascii_case("python");
    let source_name_range = if js_like {
        Some(method_name_range(file, method))
    } else if python_like {
        Some(python_method_name_range(file, method))
    } else {
        None
    };
    let mut candidates = BTreeMap::<SemanticSymbolId, SemanticLocation>::new();
    for (symbol_id, definition) in definition_lines
        .get(&document.path)
        .and_then(|lines| lines.get(&definition_line))
        .into_iter()
        .flatten()
    {
        let symbol = index
            .symbols
            .get(symbol_id)
            .expect("definition index references an indexed symbol");
        let callable = matches!(
            symbol.kind.category,
            SemanticSymbolCategory::Callable
                | SemanticSymbolCategory::Constructor
                | SemanticSymbolCategory::Method
        );
        let exact_name_range_match =
            source_name_range
                .flatten()
                .is_some_and(|(line, start, end)| {
                    symbol.definitions.iter().any(|definition| {
                        definition.document == document.path
                            && definition.range.start.line == line
                            && definition.range.start.character == start
                            && definition.range.end.character == end
                    })
                });
        let named_javascript_definition = js_like
            && !method.name.starts_with("<anonymous@")
            && (symbol.display_name.as_deref() == Some(method.name.as_str())
                || exact_name_range_match);
        let named_python_definition = python_like
            && (symbol.display_name.as_deref() == Some(method.name.as_str())
                || exact_name_range_match);
        if !callable && !named_javascript_definition && !named_python_definition {
            continue;
        }
        candidates.insert(symbol.id.clone(), (*definition).clone());
    }
    if candidates.len() > 1
        && let Some((line, start, end)) = source_name_range.flatten()
    {
        let exact = candidates
            .iter()
            .filter(|(_, definition)| {
                definition.document == document.path
                    && definition.range.start.line == line
                    && definition.range.start.character == start
                    && definition.range.end.character == end
            })
            .map(|(id, definition)| (id.clone(), definition.clone()))
            .collect::<BTreeMap<_, _>>();
        if exact.len() == 1 {
            candidates = exact;
        }
    }

    if candidates.is_empty() && python_like {
        let overload_lines = python_exclusions::overload_sibling_lines(file, method);
        if !overload_lines.is_empty() {
            for overload_line in overload_lines {
                for (symbol_id, definition) in definition_lines
                    .get(&document.path)
                    .and_then(|lines| lines.get(&overload_line))
                    .into_iter()
                    .flatten()
                {
                    let symbol = index
                        .symbols
                        .get(symbol_id)
                        .expect("definition index references an indexed symbol");
                    let callable = matches!(
                        symbol.kind.category,
                        SemanticSymbolCategory::Callable
                            | SemanticSymbolCategory::Constructor
                            | SemanticSymbolCategory::Method
                    );
                    let named_python = symbol.display_name.as_deref() == Some(method.name.as_str());
                    if callable || named_python {
                        candidates.insert(symbol.id.clone(), (*definition).clone());
                    }
                }
            }
            if candidates.is_empty() {
                let reason =
                    "Python @overload-backed implementation has no separate scip-python definition"
                        .to_string();
                return SemanticMethodBinding {
                    method: key.clone(),
                    symbol: SemanticResolution::Unresolved {
                        reason: SemanticUnresolvedReason::MissingIndexerFact,
                        raw_target: Some(method.name.clone()),
                        detail: format!(
                            "{}::{} is compiler-excluded: {reason}",
                            key.file.0, key.name
                        ),
                    },
                    definition: None,
                    coverage: SemanticMethodCoverage::CompilerExcluded { reason },
                };
            }
        }
    }

    if candidates.is_empty() {
        if let Some(reason) = compiler_excluded_reason(file, method) {
            return SemanticMethodBinding {
                method: key.clone(),
                symbol: SemanticResolution::Unresolved {
                    reason: SemanticUnresolvedReason::MissingIndexerFact,
                    raw_target: Some(method.name.clone()),
                    detail: format!(
                        "{}::{} is compiler-excluded: {reason}",
                        key.file.0, key.name
                    ),
                },
                definition: None,
                coverage: SemanticMethodCoverage::CompilerExcluded { reason },
            };
        }
        if let Some(reason) = compiler_excluded.filter(|_| {
            matches!(
                index.variant,
                crate::semantic_index::SemanticIndexVariant::Unqualified
            )
        }) {
            return SemanticMethodBinding {
                method: key.clone(),
                symbol: SemanticResolution::Unresolved {
                    reason: SemanticUnresolvedReason::MissingIndexerFact,
                    raw_target: Some(method.name.clone()),
                    detail: format!(
                        "{}::{} is compiler-excluded: {reason}",
                        key.file.0, key.name
                    ),
                },
                definition: None,
                coverage: SemanticMethodCoverage::CompilerExcluded { reason },
            };
        }
        return unresolved(
            SemanticUnresolvedReason::MissingDefinition,
            format!(
                "{}::{} starts on line {} but SCIP has no exact callable definition range",
                key.file.0, key.name, key.start_line
            ),
        );
    }
    if candidates.len() > 1 {
        return unresolved(
            SemanticUnresolvedReason::Ambiguous,
            format!(
                "{}::{} line {} matches {} SCIP callable definitions",
                key.file.0,
                key.name,
                key.start_line,
                candidates.len()
            ),
        );
    }

    let (symbol_id, definition) = candidates.into_iter().next().expect("candidate exists");
    let symbol = index
        .symbols
        .get(&symbol_id)
        .expect("candidate symbol exists in index");
    if symbol.origin != SemanticSymbolOrigin::Repository {
        return unresolved(
            SemanticUnresolvedReason::MissingDefinition,
            format!("{} is not a repository-defined SCIP symbol", symbol_id.0),
        );
    }
    if !symbol.ambiguity_notes.is_empty() {
        return unresolved(
            SemanticUnresolvedReason::Ambiguous,
            format!(
                "{} has {} unresolved SCIP ambiguity note(s)",
                symbol_id.0,
                symbol.ambiguity_notes.len()
            ),
        );
    }

    SemanticMethodBinding {
        method: key.clone(),
        symbol: SemanticResolution::Resolved { value: symbol_id },
        definition: Some(definition),
        coverage: SemanticMethodCoverage::Indexed,
    }
}

fn compiler_excluded_reason(file: &FileRecord, method: &MethodRecord) -> Option<String> {
    let language = file.language.to_ascii_lowercase();
    if language == "javascript" || language == "typescript" {
        if method.name.starts_with("<anonymous@") {
            return Some(
                "scip-typescript does not emit a stable callable definition for inline anonymous function expressions"
                    .to_string(),
            );
        }
        let first_line = method
            .start_line
            .checked_sub(1)
            .and_then(|line| file.source.lines().nth(line))
            .map(str::trim_start);
        if is_js_ts_arrow_or_anonymous_default(file, method, first_line) {
            return Some(
                "scip-typescript emitted no stable callable definition for this function expression"
                    .to_string(),
            );
        }
        if let Some(first_line) = first_line {
            let name_call = format!("{}(", method.name);
            let name_generic = format!("{}<", method.name);
            let quoted_double_call = format!("\"{}\"(", method.name);
            let quoted_single_call = format!("'{}'(", method.name);
            let top_level_declaration = first_line.starts_with("function ")
                || first_line.starts_with("async function ")
                || first_line.starts_with("export function ")
                || first_line.starts_with("export async function ")
                || first_line.starts_with("const ")
                || first_line.starts_with("let ")
                || first_line.starts_with("var ");
            if (method.name == "constructor" && first_line.contains("constructor"))
                || (!top_level_declaration
                    && (first_line.contains(&name_call)
                        || first_line.contains(&name_generic)
                        || first_line.contains(&quoted_double_call)
                        || first_line.contains(&quoted_single_call)))
                || (first_line.contains("function ") && first_line.contains(&method.name))
            {
                return Some(
                    "scip-typescript emitted no stable definition occurrence for this member or returned function construct"
                        .to_string(),
                );
            }
        }
    }
    if language == "python" {
        return python_exclusions::excluded_reason(file, method);
    }
    None
}

fn is_js_ts_arrow_or_anonymous_default(
    file: &FileRecord,
    method: &MethodRecord,
    first_line: Option<&str>,
) -> bool {
    let Some(first_line) = first_line else {
        return false;
    };
    if first_line.contains("=>") {
        return true;
    }
    if method.name == "default"
        && (first_line.starts_with("export default function(")
            || first_line.starts_with("export default async function("))
    {
        return true;
    }
    let Some(start_idx) = method.start_line.checked_sub(1) else {
        return false;
    };
    let max_lines = method
        .end_line
        .saturating_sub(method.start_line)
        .saturating_add(1)
        .min(20);
    let mut paren_depth: usize = 0;
    let mut seen_paren = false;
    for line in file.source.lines().skip(start_idx).take(max_lines) {
        let bytes = line.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'(' => {
                    paren_depth += 1;
                    seen_paren = true;
                }
                b')' => {
                    paren_depth = paren_depth.saturating_sub(1);
                }
                b'=' if paren_depth == 0 && i + 1 < bytes.len() && bytes[i + 1] == b'>' => {
                    return true;
                }
                b'{' if paren_depth == 0 && seen_paren => {
                    return false;
                }
                _ => {}
            }
            i += 1;
        }
    }
    false
}

fn python_method_name_range(file: &FileRecord, method: &MethodRecord) -> Option<(u32, u32, u32)> {
    let line_number = method.start_line.checked_sub(1)?;
    let line = file.source.lines().nth(line_number)?;
    let def_offset = line.find("def ")?;
    let after_def = &line[def_offset + 4..];
    let trimmed = after_def.trim_start();
    let leading_spaces = after_def.len() - trimmed.len();
    if !trimmed.starts_with(&method.name) {
        return None;
    }
    let byte_start = def_offset + 4 + leading_spaces;
    let start = line[..byte_start].encode_utf16().count() as u32;
    let width = method.name.encode_utf16().count() as u32;
    Some((line_number as u32, start, start + width))
}

fn method_name_range(file: &FileRecord, method: &MethodRecord) -> Option<(u32, u32, u32)> {
    let line_number = method.start_line.checked_sub(1)?;
    let line = file.source.lines().nth(line_number)?;
    let byte_start = line.find(&method.name)?;
    let start = line[..byte_start].encode_utf16().count() as u32;
    let width = method.name.encode_utf16().count() as u32;
    Some((line_number as u32, start, start + width))
}

fn repository_relative_path(root: &Path, file: &Path) -> Result<RepositoryPath, String> {
    let canonical = fs::canonicalize(file).map_err(|error| {
        format!(
            "failed to resolve semantic AST source {}: {error}",
            file.display()
        )
    })?;
    let relative = canonical.strip_prefix(root).map_err(|_| {
        format!(
            "semantic AST source {} is outside repository root {}",
            file.display(),
            root.display()
        )
    })?;
    let text = relative.to_string_lossy().replace('\\', "/");
    if text.is_empty() || text.starts_with("../") || text.contains('\0') {
        return Err(format!(
            "semantic AST source has unsafe repository-relative path: {}",
            relative.display()
        ));
    }
    Ok(RepositoryPath(text))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::semantic_index::{
        SemanticCallEdge, SemanticDispatch, SemanticDocument, SemanticIndexProvenance,
        SemanticOccurrence, SemanticOccurrenceRole, SemanticPosition, SemanticPositionEncoding,
        SemanticSignature, SemanticSourceRange, SemanticSymbol, SemanticSymbolKind,
        SemanticVisibility,
    };
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static FIXTURE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    pub(super) fn fixture(
        notes: Vec<String>,
        definition_line: u32,
        second_definition: bool,
        test_only: bool,
    ) -> (std::path::PathBuf, Vec<FileRecord>, SemanticIndex) {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = FIXTURE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "sniff-semantic-method-join-{}-{nonce}-{sequence}",
            std::process::id()
        ));
        fs::create_dir_all(root.join("src")).unwrap();
        let path = root.join("src").join("lib.rs");
        let source = if test_only {
            "#[cfg(test)]\nfn process(value: i32) -> i32 { value }\n"
        } else {
            "fn process(value: i32) -> i32 { value }\n"
        };
        fs::write(&path, source).unwrap();
        let document_path = RepositoryPath("src/lib.rs".to_string());
        let location = |line| SemanticLocation {
            document: document_path.clone(),
            range: SemanticSourceRange {
                start: SemanticPosition { line, character: 3 },
                end: SemanticPosition {
                    line,
                    character: 10,
                },
            },
        };
        let id = SemanticSymbolId("rust test process".to_string());
        let mut definitions = BTreeSet::from([location(definition_line)]);
        if second_definition {
            definitions.insert(SemanticLocation {
                document: document_path.clone(),
                range: SemanticSourceRange {
                    start: SemanticPosition {
                        line: definition_line,
                        character: 20,
                    },
                    end: SemanticPosition {
                        line: definition_line,
                        character: 27,
                    },
                },
            });
        }
        let symbol = SemanticSymbol {
            id: id.clone(),
            provider_identity: id.0.clone(),
            display_name: Some("process".to_string()),
            kind: SemanticSymbolKind {
                category: SemanticSymbolCategory::Callable,
                provider_name: "function".to_string(),
            },
            documentation: Vec::new(),
            signatures: BTreeSet::from([SemanticSignature {
                language: "rust".to_string(),
                text: "fn process(value: i32) -> i32".to_string(),
                referenced_symbols: BTreeSet::new(),
            }]),
            owner: None,
            definitions,
            visibility: SemanticVisibility::Private,
            surfaces: BTreeSet::new(),
            origin: SemanticSymbolOrigin::Repository,
            ambiguity_notes: notes,
        };
        let file = FileRecord {
            file_path: path.to_string_lossy().to_string(),
            source: source.to_string(),
            language: "rust".to_string(),
            methods: vec![MethodRecord {
                name: "process".to_string(),
                file_path: path.to_string_lossy().to_string(),
                source: source.to_string(),
                loc: 1,
                param_count: 1,
                start_line: if test_only { 2 } else { 1 },
                end_line: if test_only { 2 } else { 1 },
                is_exported: false,
                language: "rust".to_string(),
                nesting_depth: 0,
                references: Vec::new(),
                real_ref_count: 0,
            }],
        };
        let mut symbols = BTreeMap::new();
        if !test_only {
            symbols.insert(id, symbol.clone());
        }
        if second_definition && !test_only {
            let duplicate_id = SemanticSymbolId("rust test process duplicate".to_string());
            let mut duplicate = symbol;
            duplicate.id = duplicate_id.clone();
            duplicate.provider_identity = duplicate_id.0.clone();
            symbols.insert(duplicate_id, duplicate);
        }
        let index = SemanticIndex {
            format_version: crate::semantic_index::SEMANTIC_INDEX_FORMAT_VERSION,
            repository_root: root.to_string_lossy().replace('\\', "/"),
            provenance: SemanticIndexProvenance {
                format: "scip".to_string(),
                tool_name: "test".to_string(),
                tool_version: None,
                arguments: Vec::new(),
                source_text_encoding: None,
                invocations: vec![crate::semantic_index::SemanticIndexerInvocation {
                    arguments: Vec::new(),
                    context: Default::default(),
                    contribution: crate::semantic_index::SemanticIndexerContribution::CompleteIndex,
                    output_sha256: "0".repeat(64),
                }],
                diagnostics: Vec::new(),
            },
            variant: crate::semantic_index::SemanticIndexVariant::Unqualified,
            documents: BTreeMap::from([(
                document_path.clone(),
                SemanticDocument {
                    path: document_path,
                    language: "rust".to_string(),
                    position_encoding: SemanticPositionEncoding::Utf8,
                    embedded_text: None,
                    occurrences: Vec::new(),
                },
            )]),
            symbols,
            relationships: BTreeSet::new(),
            imports: BTreeSet::new(),
            calls: BTreeSet::new(),
            test_relationships: BTreeSet::new(),
            unresolved_edges: BTreeSet::new(),
        };
        (root, vec![file], index)
    }

    #[test]
    fn joins_a_method_by_exact_definition_line() {
        let (root, files, index) = fixture(Vec::new(), 0, false, false);
        let join = join_methods(&root, &files, &index).unwrap();
        assert_eq!(join.resolved_count(), 1);
        assert_eq!(join.unresolved_count(), 0);
        join.require_complete().unwrap();
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn renders_compiler_facts_for_the_exact_joined_method() {
        let (root, files, index) = fixture(Vec::new(), 0, false, false);
        let join = join_methods(&root, &files, &index).unwrap();
        let contexts = render_compiler_method_contexts(&root, &files, &index, &join).unwrap();
        let key = method_context_key(&files[0].file_path, "process", 1);
        let context = contexts.get(&key).expect("compiler method context");
        assert!(context.contains("compiler symbol: resolved rust test process"));
        assert!(context.contains("compiler signature: fn process(value: i32) -> i32"));
        let _ = fs::remove_dir_all(root);
    }

    pub(super) fn reference_fixture() -> (
        std::path::PathBuf,
        Vec<FileRecord>,
        SemanticIndex,
        SemanticMethodJoin,
    ) {
        let (root, mut files, mut index) = fixture(Vec::new(), 0, false, false);
        let target_path = root.join("src").join("target.rs");
        let target_source = "fn target(value: i32) -> i32 { value }\n";
        fs::write(&target_path, target_source).unwrap();
        let mut target_file = files[0].clone();
        target_file.file_path = target_path.to_string_lossy().to_string();
        target_file.source = target_source.to_string();
        target_file.methods[0].name = "target".to_string();
        target_file.methods[0].file_path = target_file.file_path.clone();
        target_file.methods[0].source = target_source.to_string();
        let target_document = RepositoryPath("src/target.rs".to_string());
        let target_id = SemanticSymbolId("rust test target".to_string());
        let mut target_symbol = index.symbols.values().next().unwrap().clone();
        target_symbol.id = target_id.clone();
        target_symbol.provider_identity = target_id.0.clone();
        target_symbol.display_name = Some("target".to_string());
        target_symbol.definitions = BTreeSet::from([SemanticLocation {
            document: target_document.clone(),
            range: SemanticSourceRange {
                start: SemanticPosition {
                    line: 0,
                    character: 3,
                },
                end: SemanticPosition {
                    line: 0,
                    character: 9,
                },
            },
        }]);
        index.symbols.insert(target_id.clone(), target_symbol);
        index.documents.insert(
            target_document.clone(),
            SemanticDocument {
                path: target_document,
                language: "rust".to_string(),
                position_encoding: SemanticPositionEncoding::Utf8,
                embedded_text: None,
                occurrences: Vec::new(),
            },
        );
        index
            .documents
            .get_mut(&RepositoryPath("src/lib.rs".to_string()))
            .unwrap()
            .occurrences
            .push(SemanticOccurrence {
                range: SemanticSourceRange {
                    start: SemanticPosition {
                        line: 0,
                        character: 30,
                    },
                    end: SemanticPosition {
                        line: 0,
                        character: 36,
                    },
                },
                symbol: Some(target_id),
                roles: BTreeSet::from([SemanticOccurrenceRole::Read]),
                override_documentation: Vec::new(),
            });
        files.push(target_file);
        let join = join_methods(&root, &files, &index).unwrap();
        join.require_complete().unwrap();
        (root, files, index, join)
    }

    #[test]
    fn compiler_relationships_join_cross_file_occurrences_by_symbol() {
        let (root, files, index, join) = reference_fixture();
        let references = compiler_method_references(&root, &files, &index, &join).unwrap();
        assert_eq!(references.len(), 1);
        assert_eq!(references[0].kind, CompilerRelationshipKind::Reference);
        assert_eq!(references[0].file.0, "src/lib.rs");
        assert!(references[0].source_method.contains("lib.rs::process:1"));
        assert!(references[0].target_method.contains("target.rs::target:1"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn explicit_compiler_call_edges_remain_distinct_from_references() {
        let (root, files, mut index, join) = reference_fixture();
        let path = RepositoryPath("src/lib.rs".to_string());
        index.documents.get_mut(&path).unwrap().occurrences.clear();
        index.calls.insert(SemanticCallEdge {
            caller: SemanticSymbolId("rust test process".to_string()),
            callsite: SemanticLocation {
                document: path,
                range: SemanticSourceRange {
                    start: SemanticPosition {
                        line: 0,
                        character: 30,
                    },
                    end: SemanticPosition {
                        line: 0,
                        character: 36,
                    },
                },
            },
            callee: SemanticResolution::Resolved {
                value: SemanticSymbolId("rust test target".to_string()),
            },
            dispatch: SemanticDispatch::Static,
        });
        let references = compiler_method_references(&root, &files, &index, &join).unwrap();
        assert_eq!(references.len(), 1);
        assert_eq!(references[0].kind, CompilerRelationshipKind::Call);
        let mut misplaced = index.calls.iter().next().unwrap().clone();
        index.calls.clear();
        misplaced.callsite.document = RepositoryPath("src/target.rs".to_string());
        index.calls.insert(misplaced);
        assert!(
            compiler_method_references(&root, &files, &index, &join)
                .unwrap()
                .is_empty()
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn compiler_relationships_do_not_guess_missing_or_ambiguous_occurrences() {
        let (root, files, mut index, mut join) = reference_fixture();
        let path = RepositoryPath("src/lib.rs".to_string());
        index.documents.get_mut(&path).unwrap().occurrences[0].symbol = None;
        assert!(
            compiler_method_references(&root, &files, &index, &join)
                .unwrap()
                .is_empty()
        );
        index.documents.get_mut(&path).unwrap().occurrences[0].symbol =
            Some(SemanticSymbolId("rust test target".to_string()));
        index.documents.get_mut(&path).unwrap().occurrences[0].roles =
            BTreeSet::from([SemanticOccurrenceRole::Import]);
        assert!(
            compiler_method_references(&root, &files, &index, &join)
                .unwrap()
                .is_empty()
        );
        index.documents.get_mut(&path).unwrap().occurrences[0]
            .roles
            .clear();
        let source = join
            .bindings
            .values()
            .find(|binding| binding.method.file == path)
            .unwrap()
            .clone();
        let mut ambiguous_owner = source.clone();
        ambiguous_owner.method.name = "same_span".to_string();
        join.bindings
            .insert(ambiguous_owner.method.clone(), ambiguous_owner);
        assert!(
            compiler_method_references(&root, &files, &index, &join)
                .unwrap()
                .is_empty()
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn refuses_ambiguous_definitions_instead_of_picking_one() {
        let (root, files, index) = fixture(Vec::new(), 0, true, false);
        let join = join_methods(&root, &files, &index).unwrap();
        assert_eq!(join.unresolved_count(), 1);
        assert!(join.require_complete().is_err());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn refuses_a_symbol_with_untrusted_facts() {
        let (root, files, index) =
            fixture(vec!["conflicting signature".to_string()], 0, false, false);
        let join = join_methods(&root, &files, &index).unwrap();
        assert_eq!(join.unresolved_count(), 1);
        assert!(join.require_complete().is_err());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn does_not_fallback_to_a_different_definition_line() {
        let (root, files, index) = fixture(Vec::new(), 4, false, false);
        let join = join_methods(&root, &files, &index).unwrap();
        assert_eq!(join.unresolved_count(), 1);
        assert!(join.require_complete().is_err());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn records_cfg_test_methods_as_explicitly_compiler_excluded() {
        let (root, files, index) = fixture(Vec::new(), 1, false, true);
        let join = join_methods(&root, &files, &index).unwrap();
        assert_eq!(join.resolved_count(), 0);
        assert_eq!(join.compiler_excluded_count(), 1);
        assert_eq!(join.unresolved_count(), 0);
        join.require_complete().unwrap();
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn recognizes_inactive_builtin_target_cfg_as_compiler_excluded() {
        let inactive_os = if cfg!(windows) { "linux" } else { "windows" };
        let source = format!("#[cfg(target_os = \"{inactive_os}\")]\nfn process() {{}}\n");
        let file = FileRecord {
            file_path: "src/lib.rs".to_string(),
            source: source.clone(),
            language: "rust".to_string(),
            methods: Vec::new(),
        };
        let method = MethodRecord {
            name: "process".to_string(),
            file_path: file.file_path.clone(),
            source,
            loc: 1,
            param_count: 0,
            start_line: 2,
            end_line: 2,
            is_exported: false,
            language: "rust".to_string(),
            nesting_depth: 0,
            references: Vec::new(),
            real_ref_count: 0,
        };

        let (_, exclusion) = rust_cfg::method_info(&file, &method).unwrap();

        assert!(
            exclusion
                .as_deref()
                .is_some_and(|reason| reason.contains("target_os"))
        );
    }

    #[test]
    fn unknown_feature_cfg_does_not_excuse_missing_compiler_facts() {
        let source = "#[cfg(feature = \"optional-provider\")]\nfn process() {}\n";
        let file = FileRecord {
            file_path: "src/lib.rs".to_string(),
            source: source.to_string(),
            language: "rust".to_string(),
            methods: Vec::new(),
        };
        let method = MethodRecord {
            name: "process".to_string(),
            file_path: file.file_path.clone(),
            source: source.to_string(),
            loc: 1,
            param_count: 0,
            start_line: 2,
            end_line: 2,
            is_exported: false,
            language: "rust".to_string(),
            nesting_depth: 0,
            references: Vec::new(),
            real_ref_count: 0,
        };

        let (_, exclusion) = rust_cfg::method_info(&file, &method).unwrap();

        assert_eq!(exclusion, None);
    }

    #[test]
    fn nested_foreign_declarations_inherit_inactive_target_cfg() {
        let inactive_os = if cfg!(windows) { "macos" } else { "windows" };
        let source = format!(
            "#[cfg(target_os = \"{inactive_os}\")]\nfn inspect() {{\n    unsafe extern \"C\" {{\n        fn platform_call(value: i32) -> i32;\n    }}\n}}\n"
        );
        let file = FileRecord {
            file_path: "src/lib.rs".to_string(),
            source: source.clone(),
            language: "rust".to_string(),
            methods: Vec::new(),
        };
        let method = MethodRecord {
            name: "platform_call".to_string(),
            file_path: file.file_path.clone(),
            source,
            loc: 1,
            param_count: 1,
            start_line: 4,
            end_line: 4,
            is_exported: false,
            language: "rust".to_string(),
            nesting_depth: 0,
            references: Vec::new(),
            real_ref_count: 0,
        };

        let (_, exclusion) = rust_cfg::method_info(&file, &method).unwrap();

        assert!(exclusion.is_some());
    }

    #[test]
    fn foreign_module_declarations_inherit_inactive_target_cfg() {
        let inactive_os = if cfg!(windows) { "macos" } else { "windows" };
        let source = format!(
            "#[cfg(target_os = \"{inactive_os}\")]\nunsafe extern \"C\" {{\n    fn platform_call(value: i32) -> i32;\n}}\n"
        );
        let file = FileRecord {
            file_path: "src/lib.rs".to_string(),
            source: source.clone(),
            language: "rust".to_string(),
            methods: Vec::new(),
        };
        let method = MethodRecord {
            name: "platform_call".to_string(),
            file_path: file.file_path.clone(),
            source,
            loc: 1,
            param_count: 1,
            start_line: 3,
            end_line: 3,
            is_exported: false,
            language: "rust".to_string(),
            nesting_depth: 0,
            references: Vec::new(),
            real_ref_count: 0,
        };

        let (_, exclusion) = rust_cfg::method_info(&file, &method).unwrap();

        assert!(exclusion.is_some());
    }

    #[test]
    fn records_inline_javascript_callbacks_as_explicitly_compiler_excluded() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("sniff-semantic-method-join-js-{nonce}"));
        fs::create_dir_all(root.join("src")).unwrap();
        let path = root.join("src").join("main.js");
        let source = "items.map((item) => item)\n";
        fs::write(&path, source).unwrap();
        let file_path = path.to_string_lossy().to_string();
        let file = FileRecord {
            file_path: file_path.clone(),
            source: source.to_string(),
            language: "javascript".to_string(),
            methods: vec![MethodRecord {
                name: "<anonymous@1>".to_string(),
                file_path,
                source: source.to_string(),
                loc: 1,
                param_count: 1,
                start_line: 1,
                end_line: 1,
                is_exported: false,
                language: "javascript".to_string(),
                nesting_depth: 0,
                references: Vec::new(),
                real_ref_count: 0,
            }],
        };
        let document_path = RepositoryPath("src/main.js".to_string());
        let index = SemanticIndex {
            format_version: crate::semantic_index::SEMANTIC_INDEX_FORMAT_VERSION,
            repository_root: root.to_string_lossy().replace('\\', "/"),
            provenance: SemanticIndexProvenance {
                format: "scip".to_string(),
                tool_name: "scip-typescript".to_string(),
                tool_version: None,
                arguments: Vec::new(),
                source_text_encoding: None,
                invocations: vec![crate::semantic_index::SemanticIndexerInvocation {
                    arguments: Vec::new(),
                    context: Default::default(),
                    contribution: crate::semantic_index::SemanticIndexerContribution::CompleteIndex,
                    output_sha256: "0".repeat(64),
                }],
                diagnostics: Vec::new(),
            },
            variant: crate::semantic_index::SemanticIndexVariant::Unqualified,
            documents: BTreeMap::from([(
                document_path.clone(),
                SemanticDocument {
                    path: document_path,
                    language: "javascript".to_string(),
                    position_encoding: SemanticPositionEncoding::Utf16,
                    embedded_text: None,
                    occurrences: Vec::new(),
                },
            )]),
            symbols: BTreeMap::new(),
            relationships: BTreeSet::new(),
            imports: BTreeSet::new(),
            calls: BTreeSet::new(),
            test_relationships: BTreeSet::new(),
            unresolved_edges: BTreeSet::new(),
        };

        let join = join_methods(&root, &[file], &index).unwrap();
        assert_eq!(join.resolved_count(), 0);
        assert_eq!(join.compiler_excluded_count(), 1);
        assert_eq!(join.unresolved_count(), 0);
        join.require_complete().unwrap();
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn multiline_default_export_arrow_function_is_compiler_excluded() {
        let source = "export default (\n  userOptions?: Record<string, string>,\n  extra?: boolean,\n) => {\n  return { userOptions, extra };\n};\n";
        let file = FileRecord {
            file_path: "packages/compiler-sfc/src/assetUrl.ts".to_string(),
            source: source.to_string(),
            language: "typescript".to_string(),
            methods: vec![],
        };
        let method = MethodRecord {
            name: "default".to_string(),
            file_path: file.file_path.clone(),
            source: source.to_string(),
            loc: 6,
            param_count: 2,
            start_line: 1,
            end_line: 6,
            is_exported: true,
            language: "typescript".to_string(),
            nesting_depth: 0,
            references: Vec::new(),
            real_ref_count: 0,
        };
        assert!(
            compiler_excluded_reason(&file, &method).is_some(),
            "multi-line anonymous default arrow export should be recognized as arrow expression"
        );
    }

    #[test]
    fn string_literal_object_method_is_compiler_excluded() {
        let source = "metabench('valid', {\n  \"=== INVALID\"() {\n    return 1;\n  },\n});\n";
        let file = FileRecord {
            file_path: "packages/bench/bench-invalid.ts".to_string(),
            source: source.to_string(),
            language: "typescript".to_string(),
            methods: vec![],
        };
        let method = MethodRecord {
            name: "=== INVALID".to_string(),
            file_path: file.file_path.clone(),
            source: "\"=== INVALID\"() {\n    return 1;\n  }".to_string(),
            loc: 3,
            param_count: 0,
            start_line: 2,
            end_line: 4,
            is_exported: false,
            language: "typescript".to_string(),
            nesting_depth: 1,
            references: Vec::new(),
            real_ref_count: 0,
        };
        assert!(compiler_excluded_reason(&file, &method).is_some());
    }
}
