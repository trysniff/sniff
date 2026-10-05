use super::*;
use crate::semantic_index::{SemanticCallEdge, SemanticDispatch};
use protobuf::{EnumOrUnknown, Message, MessageField};
use scip::types::{
    Document, Index, Metadata, Occurrence, PositionEncoding, SingleLineRange, SymbolInformation,
    TextEncoding, ToolInfo, symbol_information::Kind,
};

fn fixture() -> (tempfile::TempDir, FileRecord, SemanticIndex) {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("example.py");
    let source = "def leaf():\n    return 1\ndef outer():\n    @decorate(leaf())\n    def same(value=leaf()):\n        return leaf()\n    return same\ndef other():\n    async def same():\n        return leaf()\n    return same\n";
    fs::write(&path, source).unwrap();
    let file = crate::parser::parse_file_for_review_checked(path.to_str().unwrap()).unwrap();
    let mut tool = ToolInfo::new();
    tool.name = "scip-python".into();
    let mut metadata = Metadata::new();
    metadata.tool_info = MessageField::some(tool);
    metadata.text_document_encoding = EnumOrUnknown::new(TextEncoding::UTF8);
    let mut document = Document::new();
    document.relative_path = "example.py".into();
    document.language = "python".into();
    document.position_encoding =
        EnumOrUnknown::new(PositionEncoding::UTF8CodeUnitOffsetFromLineStart);
    for (method, identity) in file.methods.iter().zip([
        "leaf().",
        "outer().",
        "outer().same().",
        "other().",
        "other().same().",
    ]) {
        let id = format!("scip-python python demo 1 example/{identity}");
        let mut symbol = SymbolInformation::new();
        symbol.symbol = id.clone();
        symbol.display_name = method.name.clone();
        symbol.kind = EnumOrUnknown::new(Kind::Function);
        document.symbols.push(symbol);
        let line = file.source.lines().nth(method.start_line - 1).unwrap();
        let character = line.find(&method.name).unwrap() as i32;
        document.occurrences.push(occurrence(
            &id,
            method.start_line as i32 - 1,
            character,
            method.name.len() as i32,
            1,
        ));
    }
    // Explicit synthetic SCIP exercises the real ingestion/join boundary, not compiler execution.
    for (line, character) in [(3, 14), (4, 19), (5, 15)] {
        document.occurrences.push(occurrence(
            "scip-python python demo 1 example/leaf().",
            line,
            character,
            4,
            0,
        ));
    }
    let mut input = Index::new();
    input.metadata = MessageField::some(metadata);
    input.documents.push(document);
    let index = crate::semantic_index_scip::ingest_scip_bytes(
        root.path(),
        &input.write_to_bytes().unwrap(),
    )
    .unwrap();
    (root, file, index)
}

fn occurrence(id: &str, line: i32, character: i32, length: i32, roles: i32) -> Occurrence {
    let mut value = Occurrence::new();
    value.symbol = id.into();
    value.symbol_roles = roles;
    let mut range = SingleLineRange::new();
    range.line = line;
    range.start_character = character;
    range.end_character = character + length;
    value.set_single_line_range(range);
    value
}

#[test]
fn nested_same_name_python_methods_join_distinct_scip_identities_and_require_every_definition() {
    let (root, file, index) = fixture();
    let files = [file];
    let join = join_methods(root.path(), &files, &index).unwrap();
    join.require_complete().unwrap();
    assert_eq!(join.resolved_count(), 5);
    let nested = join
        .bindings
        .values()
        .filter(|binding| binding.method.name == "same")
        .collect::<Vec<_>>();
    assert_eq!(nested.len(), 2);
    assert_ne!(nested[0].symbol, nested[1].symbol);
    let contexts = render_compiler_method_contexts(root.path(), &files, &index, &join).unwrap();
    assert_eq!(contexts.len(), 5);
    let mut missing = index.clone();
    missing
        .symbols
        .retain(|id, _| !id.0.ends_with("other().same()."));
    let incomplete = join_methods(root.path(), &files, &missing).unwrap();
    assert_eq!(incomplete.unresolved_count(), 1);
    assert!(incomplete.require_complete().unwrap_err().contains("same"));
}

#[test]
fn nested_body_and_defaults_keep_ambiguous_reference_ownership_until_compiler_caller_is_supplied() {
    let (root, file, mut index) = fixture();
    let files = [file];
    let join = join_methods(root.path(), &files, &index).unwrap();
    join.require_complete().unwrap();
    let references = compiler_method_references(root.path(), &files, &index, &join).unwrap();
    assert_eq!(references.len(), 1);
    assert_eq!(
        references[0].line, 4,
        "decorator executes in the outer scope"
    );
    assert!(references[0].source_method.ends_with("::outer:3"));
    // Both the default (parent execution) and nested body overlap in line spans.
    assert!(
        !references
            .iter()
            .any(|reference| [5, 6].contains(&reference.line))
    );
    let occurrence = index.documents[&RepositoryPath("example.py".into())]
        .occurrences
        .iter()
        .find(|occurrence| occurrence.range.start.line == 5)
        .unwrap();
    let resolved_symbol = |start_line| {
        let binding = join
            .bindings
            .values()
            .find(|binding| binding.method.start_line == start_line)
            .unwrap();
        let SemanticResolution::Resolved { value } = &binding.symbol else {
            panic!("fixture requires an ingested identity")
        };
        value.clone()
    };
    index.calls.insert(SemanticCallEdge {
        caller: resolved_symbol(5),
        callsite: SemanticLocation {
            document: RepositoryPath("example.py".into()),
            range: occurrence.range,
        },
        callee: SemanticResolution::Resolved {
            value: resolved_symbol(1),
        },
        dispatch: SemanticDispatch::Static,
    });
    let references = compiler_method_references(root.path(), &files, &index, &join).unwrap();
    assert_eq!(references.len(), 2);
    assert!(references.iter().any(|reference| reference.line == 6
        && reference.kind == CompilerRelationshipKind::Call
        && reference.source_method.ends_with("::same:5")));
}
