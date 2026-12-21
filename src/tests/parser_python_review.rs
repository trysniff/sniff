use crate::parser::{parse_source_checked, parse_source_for_review_checked};

fn review(source: &str) -> crate::types::FileRecord {
    parse_source_for_review_checked("example.py", source.as_bytes()).unwrap()
}

#[test]
fn nested_sync_async_and_same_names_are_distinct_review_units() {
    let source = "def outer():\n    def same():\n        return 1\n    async def nested():\n        return same()\n    return nested\n\ndef other():\n    def same():\n        return 2\n    return same\n";
    let record = review(source);
    assert_eq!(
        record
            .methods
            .iter()
            .map(|m| (m.name.as_str(), m.start_line, m.end_line))
            .collect::<Vec<_>>(),
        vec![
            ("outer", 1, 6),
            ("same", 2, 3),
            ("nested", 4, 5),
            ("other", 8, 11),
            ("same", 9, 10)
        ]
    );
    assert!(record.methods[0].is_exported);
    assert!(record.methods[3].is_exported);
    for index in [1, 2, 4] {
        assert!(!record.methods[index].is_exported);
    }
    assert_eq!(
        parse_source_checked("example.py", source.as_bytes())
            .unwrap()
            .methods
            .len(),
        2
    );
}

#[test]
fn classes_and_control_flow_do_not_hide_named_callables() {
    let record = review(
        "if enabled:\n    def conditional():\n        return 1\nclass Public:\n    def method(self):\n        class Local:\n            async def method(self):\n                return 2\n        return Local\nclass _Private:\n    def method(self):\n        return 3\ntry:\n    async def guarded():\n        return 4\nexcept Exception:\n    def recovered():\n        return 5\n",
    );
    assert_eq!(
        record
            .methods
            .iter()
            .map(|m| m.start_line)
            .collect::<Vec<_>>(),
        [2, 5, 7, 11, 14, 17]
    );
    assert_eq!(
        record
            .methods
            .iter()
            .map(|m| m.is_exported)
            .collect::<Vec<_>>(),
        [true, true, false, false, true, true]
    );
}

#[test]
fn match_cases_include_functions_async_methods_and_nested_case_bodies() {
    let record = review(
        "match value:\n    case 1:\n        def selected():\n            match value:\n                case _:\n                    async def nested(): return 1\n            return nested\n    case _:\n        class Service:\n            def method(self): return 2\n",
    );
    assert_eq!(
        record
            .methods
            .iter()
            .map(|method| (method.name.as_str(), method.start_line, method.is_exported))
            .collect::<Vec<_>>(),
        [
            ("selected", 3, true),
            ("nested", 6, false),
            ("method", 10, true)
        ]
    );
}

#[test]
fn loops_with_and_exception_group_bodies_keep_all_named_definitions() {
    let record = review(
        "for value in values:\n    def looped(): return value\nelse:\n    async def exhausted(): return 0\nwhile active:\n    def waiting(): return 1\nwith resource:\n    def managed(): return 2\ntry:\n    def attempted(): return 3\nexcept* Exception:\n    async def recovered(): return 4\nelse:\n    def completed(): return 5\nfinally:\n    def finalized(): return 6\nasync def outer():\n    async for value in values:\n        def iterated(): return value\n    async with resource:\n        async def entered(): return 7\n",
    );
    assert_eq!(
        record
            .methods
            .iter()
            .map(|method| method.name.as_str())
            .collect::<Vec<_>>(),
        [
            "looped",
            "exhausted",
            "waiting",
            "managed",
            "attempted",
            "recovered",
            "completed",
            "finalized",
            "outer",
            "iterated",
            "entered"
        ]
    );
    assert!(record.methods[..9].iter().all(|method| method.is_exported));
    assert!(record.methods[9..].iter().all(|method| !method.is_exported));
}

#[test]
fn explicit_module_exports_apply_to_functions_and_class_surfaces_not_nested_locals() {
    let record = review(
        "__all__: list[str] = ['_api'] + ('Service',)\n__all__ += ['added']\ndef _api():\n    def added():\n        return 1\n    return added\ndef hidden():\n    return 2\ndef added():\n    return 3\nclass Service:\n    def exposed(self):\n        return 4\n    def _private(self):\n        return 5\nclass Internal:\n    def hidden(self):\n        return 6\n",
    );
    assert_eq!(
        record
            .methods
            .iter()
            .map(|m| m.is_exported)
            .collect::<Vec<_>>(),
        [true, false, false, true, true, false, false]
    );
}

#[test]
fn multiline_parameters_and_crlf_ranges_are_ast_exact() {
    let source = "@decorate\r\nasync def run(\r\n    first: tuple[int, int], /,\r\n    second=lambda x, y: (x, y),\r\n    *items, flag=True, **options,\r\n):\r\n    text = 'def fake(): pass'\r\n    def child(): return text\r\n    return child\r\n# outside\r\n";
    let record = review(source);
    let method = &record.methods[0];
    assert_eq!(
        (
            method.start_line,
            method.end_line,
            method.loc,
            method.param_count
        ),
        (2, 9, 8, 5)
    );
    assert_eq!(
        method.source,
        source
            .lines()
            .skip(1)
            .take(8)
            .map(|line| format!("{line}\r\n"))
            .collect::<String>()
    );
    assert_eq!(record.methods.len(), 2);
    assert_eq!(record.methods[1].source, "    def child(): return text\r\n");
    assert!(!method.source.contains("@decorate"));
    assert!(!method.source.contains("# outside"));
}

#[test]
fn invalid_review_source_fails_without_legacy_or_partial_inventory() {
    for source in [b"def good(): pass\ndef bad(:\n".as_slice(), b"\xff"] {
        assert!(parse_source_for_review_checked("example.py", source).is_err());
    }
    assert!(parse_source_for_review_checked("unsupported.txt", b"plain").is_err());
    assert!(crate::parser::parse_file_for_review_checked("missing-review-census.py").is_err());
}

#[test]
fn stub_files_remain_contract_evidence_not_body_review_units() {
    let source = b"class API:\n    def run(self) -> int: ...\ndef api() -> API: ...\n";
    assert!(
        parse_source_for_review_checked("api.pyi", source)
            .unwrap()
            .methods
            .is_empty()
    );
}

#[test]
fn package_init_non_underscore_top_level_symbols_remain_exported_despite_all() {
    let source = "__all__ = ['Model']\nclass Model:\n    def run(self):\n        return 1\ndef get_embedding_models():\n    return []\ndef _internal_helper():\n    return None\n";
    let record = parse_source_for_review_checked("llm/__init__.py", source.as_bytes()).unwrap();
    let exported: Vec<(&str, bool)> = record
        .methods
        .iter()
        .map(|m| (m.name.as_str(), m.is_exported))
        .collect();
    assert_eq!(
        exported,
        vec![
            ("run", true),
            ("get_embedding_models", true),
            ("_internal_helper", false),
        ]
    );
    let syms =
        crate::parser::parse_source_symbols_checked("llm/__init__.py", source.as_bytes()).unwrap();
    let get_def = syms
        .definitions
        .iter()
        .find(|d| d.name == "get_embedding_models")
        .expect("get_embedding_models def");
    assert!(get_def.is_exported);
    let priv_def = syms
        .definitions
        .iter()
        .find(|d| d.name == "_internal_helper")
        .expect("_internal_helper def");
    assert!(!priv_def.is_exported);
}

#[test]
fn other_language_review_censuses_preserve_checked_extraction() {
    for (path, source) in [
        ("a.rs", "fn run() {}"),
        ("a.ts", "export function run() {}"),
        ("a.js", "function run() {}"),
        ("a.go", "package main\nfunc run() {}"),
        ("a.kt", "fun run() {}"),
    ] {
        let legacy = parse_source_checked(path, source.as_bytes()).unwrap();
        let current = parse_source_for_review_checked(path, source.as_bytes()).unwrap();
        assert_eq!(
            serde_json::to_value(legacy).unwrap(),
            serde_json::to_value(current).unwrap(),
            "{path}"
        );
    }
}
