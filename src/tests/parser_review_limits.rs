use super::{
    parse_file_for_review_checked, parse_source_checked_with_method_limit,
    parse_source_for_review_checked, parse_source_for_review_checked_with_method_limit,
};

#[test]
fn same_line_js_ts_review_occurrences_are_not_legacy_line_fingerprints() {
    let directory = tempfile::tempdir().unwrap();
    for (path, source, name) in [
        (
            "named.js",
            "function same() {} function same() {}\n",
            "same",
        ),
        (
            "named.ts",
            "function same(): void {} function same(): void {}\n",
            "same",
        ),
        (
            "classes.ts",
            "class One { same() {} } class Two { same() {} }\n",
            "same",
        ),
        (
            "objects.js",
            "const one = {same() {}}; const two = {same() {}};\n",
            "same",
        ),
        (
            "arrows.js",
            "const values = [() => 1, () => 2];\n",
            "<anonymous@1>",
        ),
        (
            "callbacks.ts",
            "const values = [function same() {}, function same() {}];\n",
            "same",
        ),
    ] {
        let original = parse_source_for_review_checked(path, source.as_bytes()).unwrap();
        assert_eq!(original.methods.len(), 2, "{path}");
        assert!(
            original
                .methods
                .iter()
                .all(|m| m.name == name && m.start_line == 1 && m.end_line == 1),
            "{path}"
        );
        let bounded =
            parse_source_for_review_checked_with_method_limit(path, source.as_bytes(), 2).unwrap();
        assert_eq!(
            serde_json::to_value(&bounded).unwrap(),
            serde_json::to_value(&original).unwrap(),
            "{path}"
        );
        assert!(
            parse_source_for_review_checked_with_method_limit(path, source.as_bytes(), 1)
                .unwrap_err()
                .contains("bound"),
            "{path}"
        );
        assert_eq!(
            parse_source_checked_with_method_limit(path, source.as_bytes(), 2)
                .unwrap()
                .methods
                .len(),
            1,
            "legacy {path}"
        );
        let full_path = directory.path().join(path);
        std::fs::write(&full_path, source).unwrap();
        let mut from_file = parse_file_for_review_checked(full_path.to_str().unwrap()).unwrap();
        from_file.file_path = path.into();
        for method in &mut from_file.methods {
            method.file_path = path.into();
        }
        assert_eq!(
            serde_json::to_value(from_file).unwrap(),
            serde_json::to_value(original).unwrap(),
            "file {path}"
        );
    }
}

#[test]
fn six_language_exact_limit_matches_unbounded_review() {
    for (path, source) in [
        ("value.go", "package value\nfunc One() {}\nfunc Two() {}\n"),
        ("value.js", "function one() {}\nfunction two() {}\n"),
        (
            "value.ts",
            "function one(): void {}\nfunction two(): void {}\n",
        ),
        ("value.kt", "fun one() {}\nfun two() {}\n"),
        ("value.py", "def one(): pass\ndef two(): pass\n"),
        ("value.rs", "fn one() {}\nfn two() {}\n"),
    ] {
        let original = parse_source_for_review_checked(path, source.as_bytes()).unwrap();
        assert_eq!(original.methods.len(), 2, "{path}");
        let bounded =
            parse_source_for_review_checked_with_method_limit(path, source.as_bytes(), 2).unwrap();
        assert_eq!(
            serde_json::to_value(bounded).unwrap(),
            serde_json::to_value(original).unwrap()
        );
        assert!(
            parse_source_for_review_checked_with_method_limit(path, source.as_bytes(), 1)
                .unwrap_err()
                .contains("bound")
        );
    }
}

#[test]
fn python_match_nested_and_exports_do_not_use_legacy_visitor() {
    let source = b"__all__ = ['selected']\nmatch value:\n    case _:\n        def selected():\n            async def nested(): return 1\n            return nested\n";
    let record = parse_source_for_review_checked_with_method_limit("value.py", source, 2).unwrap();
    assert_eq!(
        record
            .methods
            .iter()
            .map(|m| (m.name.as_str(), m.is_exported))
            .collect::<Vec<_>>(),
        [("selected", true), ("nested", false)]
    );
    assert!(parse_source_for_review_checked_with_method_limit("value.py", source, 1).is_err());
    assert!(
        parse_source_checked_with_method_limit("value.py", source, 2)
            .unwrap()
            .methods
            .is_empty()
    );
}

#[test]
fn methodless_and_stub_sources_never_need_a_clean_fallback() {
    for (path, source) in [
        ("value.py", "value = 1\n"),
        ("value.pyi", "def value() -> int: ...\n"),
        ("value.rs", "const VALUE: i32 = 1;\n"),
    ] {
        let record =
            parse_source_for_review_checked_with_method_limit(path, source.as_bytes(), 0).unwrap();
        assert!(record.methods.is_empty());
        assert_eq!(record.source, source);
        assert_eq!(
            serde_json::to_value(record).unwrap(),
            serde_json::to_value(parse_source_for_review_checked(path, source.as_bytes()).unwrap())
                .unwrap()
        );
    }
}

#[test]
fn invalid_source_and_unsupported_paths_fail_with_a_limit() {
    for (path, source) in [
        ("value.py", &b"def ("[..]),
        ("value.pyi", &b"def ("[..]),
        ("value.py", &b"\xff"[..]),
        ("value.unknown", &b"value"[..]),
    ] {
        assert!(parse_source_for_review_checked_with_method_limit(path, source, 0).is_err());
    }
}

#[test]
fn zero_budget_rejects_first_unit_without_partial_success() {
    let source = b"def one():\n    def two(): pass\n    return two\n";
    assert!(parse_source_for_review_checked_with_method_limit("value.py", source, 0).is_err());
    assert_eq!(
        parse_source_for_review_checked("value.py", source)
            .unwrap()
            .methods
            .len(),
        2
    );
}
