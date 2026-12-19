use super::*;

#[test]
fn rust_associated_method_evidence_is_owner_qualified() {
    let target = MethodRecord {
        name: "new".to_string(),
        file_path: "src/line_index.rs".to_string(),
        source: "pub fn new(source: &str) -> Self {\n    Self { source }\n}".to_string(),
        loc: 3,
        param_count: 1,
        start_line: 2,
        end_line: 4,
        is_exported: true,
        language: "rust".to_string(),
        nesting_depth: 0,
        references: Vec::new(),
        real_ref_count: 0,
    };
    let target_file = FileRecord {
        file_path: target.file_path.clone(),
        source: format!("impl LineIndex {{\n{}\n}}", target.source),
        language: "rust".to_string(),
        methods: vec![target.clone()],
    };
    let unrelated_method = MethodRecord {
        name: "allocate".to_string(),
        file_path: "src/unrelated.rs".to_string(),
        source: "fn allocate() {\n    let _ = Vec::new();\n    let _ = Arc::new(0);\n}".to_string(),
        loc: 4,
        param_count: 0,
        start_line: 1,
        end_line: 4,
        is_exported: false,
        language: "rust".to_string(),
        nesting_depth: 0,
        references: Vec::new(),
        real_ref_count: 0,
    };
    let unrelated_file = FileRecord {
        file_path: unrelated_method.file_path.clone(),
        source: unrelated_method.source.clone(),
        language: "rust".to_string(),
        methods: vec![unrelated_method],
    };
    let caller_method = MethodRecord {
        name: "build_index".to_string(),
        file_path: "src/consumer.rs".to_string(),
        source: "fn build_index() {\n    let _ = LineIndex::new(\"source\");\n}".to_string(),
        loc: 3,
        param_count: 0,
        start_line: 1,
        end_line: 3,
        is_exported: false,
        language: "rust".to_string(),
        nesting_depth: 0,
        references: Vec::new(),
        real_ref_count: 0,
    };
    let caller_file = FileRecord {
        file_path: caller_method.file_path.clone(),
        source: caller_method.source.clone(),
        language: "rust".to_string(),
        methods: vec![caller_method],
    };
    let fixture_method = MethodRecord {
        name: "assert_report".to_string(),
        file_path: "src/fixture.rs".to_string(),
        source:
            "fn assert_report(report: &str) {\n    assert!(report.contains(\"LineIndex::new\"));\n}"
                .to_string(),
        loc: 3,
        param_count: 1,
        start_line: 1,
        end_line: 3,
        is_exported: false,
        language: "rust".to_string(),
        nesting_depth: 0,
        references: Vec::new(),
        real_ref_count: 0,
    };
    let fixture_file = FileRecord {
        file_path: fixture_method.file_path.clone(),
        source: fixture_method.source.clone(),
        language: "rust".to_string(),
        methods: vec![fixture_method],
    };
    let mut graph = SymbolGraph::new(".");
    graph.add_file(crate::types::LocalFileSymbols {
        file_path: target_file.file_path.clone(),
        definitions: vec![crate::types::SymbolDefinition {
            id: 1,
            name: "new".to_string(),
            kind: crate::types::SymbolKind::Method,
            start_line: 2,
            end_line: 4,
            is_exported: true,
            owner_type: Some("LineIndex".to_string()),
            receiver_type: None,
            value_type: None,
        }],
        imports: Vec::new(),
        exports: Vec::new(),
        modules: Vec::new(),
        types: vec![crate::types::TypeRecord {
            name: "LineIndex".to_string(),
            bases: Vec::new(),
            constructor_is_private: false,
        }],
        references: Vec::new(),
    });
    graph.add_file(crate::types::LocalFileSymbols {
        file_path: "src/other_index.rs".to_string(),
        definitions: vec![crate::types::SymbolDefinition {
            id: 2,
            name: "new".to_string(),
            kind: crate::types::SymbolKind::Method,
            start_line: 2,
            end_line: 4,
            is_exported: true,
            owner_type: Some("OtherIndex".to_string()),
            receiver_type: None,
            value_type: None,
        }],
        imports: Vec::new(),
        exports: Vec::new(),
        modules: Vec::new(),
        types: vec![crate::types::TypeRecord {
            name: "OtherIndex".to_string(),
            bases: Vec::new(),
            constructor_is_private: false,
        }],
        references: Vec::new(),
    });
    graph.add_file(crate::types::LocalFileSymbols {
        file_path: unrelated_file.file_path.clone(),
        definitions: vec![crate::types::SymbolDefinition {
            id: 3,
            name: "allocate".to_string(),
            kind: crate::types::SymbolKind::Function,
            start_line: 1,
            end_line: 4,
            is_exported: false,
            owner_type: None,
            receiver_type: None,
            value_type: None,
        }],
        imports: Vec::new(),
        exports: Vec::new(),
        modules: Vec::new(),
        types: Vec::new(),
        references: vec![
            crate::types::SymbolReference {
                name: "Vec::new".to_string(),
                line: 2,
                snippet: "let _ = Vec::new();".to_string(),
                is_member_call: false,
                is_callable_value: false,
                resolved_symbol: None,
            },
            crate::types::SymbolReference {
                name: "Arc::new".to_string(),
                line: 3,
                snippet: "let _ = Arc::new(0);".to_string(),
                is_member_call: false,
                is_callable_value: false,
                resolved_symbol: None,
            },
        ],
    });
    graph.add_file(crate::types::LocalFileSymbols {
        file_path: caller_file.file_path.clone(),
        definitions: vec![crate::types::SymbolDefinition {
            id: 4,
            name: "build_index".to_string(),
            kind: crate::types::SymbolKind::Function,
            start_line: 1,
            end_line: 3,
            is_exported: false,
            owner_type: None,
            receiver_type: None,
            value_type: None,
        }],
        imports: Vec::new(),
        exports: Vec::new(),
        modules: Vec::new(),
        types: Vec::new(),
        references: vec![crate::types::SymbolReference {
            name: "LineIndex::new".to_string(),
            line: 2,
            snippet: "let _ = LineIndex::new(\"source\");".to_string(),
            is_member_call: false,
            is_callable_value: false,
            resolved_symbol: None,
        }],
    });
    graph.add_file(crate::types::LocalFileSymbols {
        file_path: fixture_file.file_path.clone(),
        definitions: vec![crate::types::SymbolDefinition {
            id: 5,
            name: "assert_report".to_string(),
            kind: crate::types::SymbolKind::Function,
            start_line: 1,
            end_line: 3,
            is_exported: false,
            owner_type: None,
            receiver_type: None,
            value_type: None,
        }],
        imports: Vec::new(),
        exports: Vec::new(),
        modules: Vec::new(),
        types: Vec::new(),
        references: Vec::new(),
    });
    let files = vec![
        target_file.clone(),
        unrelated_file,
        caller_file,
        fixture_file,
    ];

    let dossier = build_method_dossier(&target_file, &target, &graph, &files, Vec::new());

    assert!(dossier.context.contains("src/consumer.rs:2"));
    assert!(dossier.context.contains("LineIndex::new"));
    assert!(!dossier.context.contains("src/unrelated.rs"));
    assert!(!dossier.context.contains("src/fixture.rs"));
    assert!(!dossier.context.contains("OtherIndex"));
    assert!(
        dossier
            .context
            .contains("same-name implementations/overrides: none established")
    );
}

#[test]
fn dossier_records_unresolved_lexical_call_sites_without_calling_them_resolved() {
    let method =
        method("def public_api():\n    from .impl import run as _run\n    return _run()\n");
    let caller = MethodRecord {
        name: "use_api".to_string(),
        file_path: method.file_path.clone(),
        source: "def use_api():\n    return public_api()\n".to_string(),
        loc: 2,
        param_count: 0,
        start_line: 5,
        end_line: 6,
        is_exported: false,
        language: "python".to_string(),
        nesting_depth: 0,
        references: Vec::new(),
        real_ref_count: 0,
    };
    let file = FileRecord {
        file_path: method.file_path.clone(),
        source: format!("{}\n{}", method.source, caller.source),
        language: "python".to_string(),
        methods: vec![method.clone(), caller],
    };
    let graph = SymbolGraph::new(".");

    let dossier = build_method_dossier(&file, &method, &graph, std::slice::from_ref(&file), vec![]);

    assert!(
        dossier
            .context
            .contains("lexical call-site candidates not confirmed by the symbol graph")
    );
    assert!(
        dossier
            .context
            .contains("src/api.py:6: return public_api()")
    );
    assert!(dossier.boundary_requirements.is_empty());
}

#[test]
fn dossier_marks_only_closed_world_private_methods_for_unused_adjudication() {
    let mut private_method = method("def _stale_delegate(value):\n    return value\n");
    private_method.name = "_stale_delegate".to_string();
    private_method.is_exported = false;
    let private_file = file(private_method.clone());
    let private_dossier = build_method_dossier(
        &private_file,
        &private_method,
        &SymbolGraph::new("."),
        std::slice::from_ref(&private_file),
        vec![],
    );
    assert!(private_dossier.repository_private_unused_candidate);

    let exported_method = method("def public_boundary(value):\n    return value\n");
    let exported_file = file(exported_method.clone());
    let exported_dossier = build_method_dossier(
        &exported_file,
        &exported_method,
        &SymbolGraph::new("."),
        std::slice::from_ref(&exported_file),
        vec![],
    );
    assert!(!exported_dossier.repository_private_unused_candidate);

    let mut callback = method("(value) => value.trim()");
    callback.name = "<anonymous@12>".to_string();
    callback.file_path = "src/app.ts".to_string();
    callback.language = "typescript".to_string();
    callback.is_exported = false;
    callback.start_line = 12;
    callback.end_line = 12;
    let callback_file = file(callback.clone());
    let callback_dossier = build_method_dossier(
        &callback_file,
        &callback,
        &SymbolGraph::new("."),
        std::slice::from_ref(&callback_file),
        vec![],
    );
    assert!(!callback_dossier.repository_private_unused_candidate);
    assert!(
            callback_dossier
                .context
                .contains(
                    "inline callback contract: this synthetic anonymous symbol is consumed by its containing expression; zero separate graph callers is expected and does not require a parent caller"
                )
        );

    let mut factory = method(
        "export function createRuntime() {\n  const handlers = { onPing: () => true };\n  return handlers;\n}",
    );
    factory.name = "createRuntime".to_string();
    factory.file_path = "src/runtime.ts".to_string();
    factory.language = "typescript".to_string();
    factory.start_line = 1;
    factory.end_line = 4;
    let mut nested_member = method("() => true");
    nested_member.name = "onPing".to_string();
    nested_member.file_path = factory.file_path.clone();
    nested_member.language = factory.language.clone();
    nested_member.start_line = 2;
    nested_member.end_line = 2;
    nested_member.is_exported = false;
    let nested_file = FileRecord {
        file_path: factory.file_path.clone(),
        source: factory.source.clone(),
        language: factory.language.clone(),
        methods: vec![factory, nested_member.clone()],
    };
    let nested_dossier = build_method_dossier(
        &nested_file,
        &nested_member,
        &SymbolGraph::new("."),
        std::slice::from_ref(&nested_file),
        vec![],
    );
    assert!(!nested_dossier.repository_private_unused_candidate);
    assert!(
        nested_dossier
            .context
            .contains("nested callable has no resolved owner")
    );

    let class_source = "class Boundary {\n  render() { return null; }\n}\n";
    let mut render = method("render() { return null; }");
    render.name = "render".to_string();
    render.file_path = "src/App.tsx".to_string();
    render.language = "typescript".to_string();
    render.start_line = 2;
    render.end_line = 2;
    render.is_exported = false;
    let class_file = FileRecord {
        file_path: render.file_path.clone(),
        source: class_source.to_string(),
        language: render.language.clone(),
        methods: vec![render.clone()],
    };
    let mut class_graph = SymbolGraph::new(".");
    class_graph.add_file(crate::types::LocalFileSymbols {
        file_path: class_file.file_path.clone(),
        definitions: vec![crate::types::SymbolDefinition {
            id: 0,
            name: "render".to_string(),
            kind: crate::types::SymbolKind::Method,
            start_line: 2,
            end_line: 2,
            is_exported: false,
            owner_type: Some("Boundary".to_string()),
            receiver_type: None,
            value_type: None,
        }],
        imports: vec![],
        exports: vec![],
        modules: vec![],
        types: vec![],
        references: vec![],
    });
    let class_dossier = build_method_dossier(
        &class_file,
        &render,
        &class_graph,
        std::slice::from_ref(&class_file),
        vec![],
    );
    assert!(class_dossier.repository_private_unused_candidate);
}

#[test]
fn resolved_callers_satisfy_callback_module_boundary_investigation() {
    let mut target = method("internal fun buildCallbacks(): String = \"ready\"");
    target.name = "buildCallbacks".to_string();
    target.file_path = "src/HostCallbacks.kt".to_string();
    target.language = "kotlin".to_string();
    target.is_exported = false;
    target.real_ref_count = 1;
    target.references = vec![Reference {
        file_path: "src/HostRuntime.kt".to_string(),
        line: 10,
        snippet: "return buildCallbacks()".to_string(),
    }];
    let callback_file = FileRecord {
            file_path: target.file_path.clone(),
            source: "data class HostCallbacks(\n  val first: () -> Unit,\n  val second: () -> Unit,\n  val third: () -> Unit,\n)\n\ninternal fun buildCallbacks(): String = \"ready\"\n".to_string(),
            language: "kotlin".to_string(),
            methods: vec![target.clone()],
        };

    let dossier = build_method_dossier(
        &callback_file,
        &target,
        &SymbolGraph::new("."),
        std::slice::from_ref(&callback_file),
        Vec::new(),
    );

    assert!(dossier.boundary_requirements.is_empty());
}

#[test]
fn kotlin_override_is_direct_protocol_contract_evidence() {
    let mut target =
        method("override suspend fun persistToken(token: String) {\n  store(token)\n}");
    target.name = "persistToken".to_string();
    target.file_path = "src/FakeTokenStore.kt".to_string();
    target.language = "kotlin".to_string();
    target.is_exported = false;
    let target_file = file(target.clone());

    let dossier = build_method_dossier(
        &target_file,
        &target,
        &SymbolGraph::new("."),
        std::slice::from_ref(&target_file),
        Vec::new(),
    );

    assert!(!dossier.repository_private_unused_candidate);
    assert!(dossier.context.contains(
            "the Kotlin declaration explicitly uses `override`, establishing an interface or superclass contract"
        ));
}

#[test]
fn js_ts_exports_in_private_packages_can_be_closed_world_unused() {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("sniff-private-js-package-{nonce}"));
    let package_root = root.join("ui");
    let source_path = package_root.join("src/dead.ts");
    std::fs::create_dir_all(source_path.parent().unwrap()).unwrap();
    std::fs::write(
        package_root.join("package.json"),
        r#"{"name":"private-ui","private":true}"#,
    )
    .unwrap();

    let source = "export function staleAction() { return true; }";
    let method = MethodRecord {
        name: "staleAction".to_string(),
        file_path: source_path.to_string_lossy().to_string(),
        source: source.to_string(),
        loc: 1,
        param_count: 0,
        start_line: 1,
        end_line: 1,
        is_exported: true,
        language: "typescript".to_string(),
        nesting_depth: 0,
        references: Vec::new(),
        real_ref_count: 0,
    };
    let file = FileRecord {
        file_path: method.file_path.clone(),
        source: source.to_string(),
        language: method.language.clone(),
        methods: vec![method.clone()],
    };
    let root_text = root.to_string_lossy().to_string();
    let mut graph = SymbolGraph::new(&root_text);
    graph.add_file(crate::types::LocalFileSymbols {
        file_path: file.file_path.clone(),
        definitions: vec![crate::types::SymbolDefinition {
            id: 1,
            name: method.name.clone(),
            kind: crate::types::SymbolKind::Function,
            start_line: 1,
            end_line: 1,
            is_exported: true,
            owner_type: None,
            receiver_type: None,
            value_type: None,
        }],
        imports: vec![],
        exports: vec![crate::types::ExportRecord {
            exported_name: method.name.clone(),
            local_symbol_name: method.name.clone(),
            source_module: None,
            source_symbol_name: None,
        }],
        modules: vec![],
        types: vec![],
        references: vec![],
    });
    let dossier = build_method_dossier(
        &file,
        &method,
        &graph,
        std::slice::from_ref(&file),
        Vec::new(),
    );

    assert!(dossier.repository_private_unused_candidate);
    assert!(dossier.boundary_requirements.is_empty());
    assert!(dossier.context.contains("module-exported inside a private"));
    assert!(
        dossier
            .context
            .contains("exports and re-exports involving this method")
    );
    std::fs::remove_dir_all(root).ok();
}

#[test]
fn unused_private_factory_return_members_are_coordinated_removal_candidates() {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("sniff-private-returned-member-{nonce}"));
    let package_root = root.join("ui");
    let source_path = package_root.join("src/runtime.ts");
    std::fs::create_dir_all(source_path.parent().unwrap()).unwrap();
    std::fs::write(
        package_root.join("package.json"),
        r#"{"name":"private-ui","private":true}"#,
    )
    .unwrap();

    let source = "export function createRegistry() {\n  function snapshot() {\n    return {};\n  }\n  return {\n    snapshot,\n  };\n}";
    let file_path = source_path.to_string_lossy().to_string();
    let factory = MethodRecord {
        name: "createRegistry".to_string(),
        file_path: file_path.clone(),
        source: source.to_string(),
        loc: 8,
        param_count: 0,
        start_line: 1,
        end_line: 8,
        is_exported: true,
        language: "typescript".to_string(),
        nesting_depth: 0,
        references: Vec::new(),
        real_ref_count: 0,
    };
    let member = MethodRecord {
        name: "snapshot".to_string(),
        file_path: file_path.clone(),
        source: "function snapshot() {\n    return {};\n  }".to_string(),
        loc: 3,
        param_count: 0,
        start_line: 2,
        end_line: 4,
        is_exported: false,
        language: "typescript".to_string(),
        nesting_depth: 0,
        references: vec![crate::types::Reference {
            file_path: file_path.clone(),
            line: 6,
            snippet: "return { snapshot };".to_string(),
        }],
        real_ref_count: 1,
    };
    let file = FileRecord {
        file_path: file_path.clone(),
        source: source.to_string(),
        language: "typescript".to_string(),
        methods: vec![factory, member.clone()],
    };
    let root_text = root.to_string_lossy().to_string();
    let dossier = build_method_dossier(
        &file,
        &member,
        &SymbolGraph::new(&root_text),
        std::slice::from_ref(&file),
        Vec::new(),
    );

    assert!(!dossier.repository_private_unused_candidate);
    assert!(
        dossier
            .context
            .contains("private returned-object surface entries requiring coordinated removal")
    );
    assert!(
        !dossier
            .context
            .contains("nested callable has no resolved owner")
    );

    std::fs::remove_dir_all(root).ok();
}

#[test]
fn inline_object_argument_members_are_consumed_callback_contracts() {
    let source = "export function boot() {\n  init({ beforeSend(event) { return event; } });\n}";
    let callback = MethodRecord {
        name: "beforeSend".to_string(),
        file_path: "src/boot.ts".to_string(),
        source: "beforeSend(event) { return event; }".to_string(),
        loc: 1,
        param_count: 1,
        start_line: 2,
        end_line: 2,
        is_exported: false,
        language: "typescript".to_string(),
        nesting_depth: 0,
        references: Vec::new(),
        real_ref_count: 0,
    };
    let file = FileRecord {
        file_path: callback.file_path.clone(),
        source: source.to_string(),
        language: callback.language.clone(),
        methods: vec![callback.clone()],
    };
    let mut graph = SymbolGraph::new(".");
    graph.add_file(crate::types::LocalFileSymbols {
        file_path: file.file_path.clone(),
        definitions: vec![crate::types::SymbolDefinition {
            id: 1,
            name: callback.name.clone(),
            kind: crate::types::SymbolKind::Method,
            start_line: 2,
            end_line: 2,
            is_exported: false,
            owner_type: Some("<object@2>".to_string()),
            receiver_type: None,
            value_type: None,
        }],
        imports: vec![],
        exports: vec![],
        modules: vec![],
        types: vec![],
        references: vec![],
    });

    let dossier = build_method_dossier(
        &file,
        &callback,
        &graph,
        std::slice::from_ref(&file),
        Vec::new(),
    );

    assert!(!dossier.repository_private_unused_candidate);
    assert!(
        dossier
            .context
            .contains("consumed through its containing expression")
    );
}

#[test]
fn python_dunder_methods_are_not_closed_world_dead_code_candidates() {
    let mut protocol_method = method("def __iter__(self):\n    return iter(self._items)\n");
    protocol_method.name = "__iter__".to_string();
    protocol_method.is_exported = false;
    let file = FileRecord {
        file_path: protocol_method.file_path.clone(),
        source: protocol_method.source.clone(),
        language: protocol_method.language.clone(),
        methods: vec![protocol_method.clone()],
    };
    let graph = SymbolGraph::new(".");

    let dossier = build_method_dossier(
        &file,
        &protocol_method,
        &graph,
        std::slice::from_ref(&file),
        vec![],
    );

    assert!(!dossier.repository_private_unused_candidate);
    assert!(dossier.context.contains(
        "the Python dunder declaration is invoked implicitly through the language data model"
    ));
}

#[test]
fn go_export_and_interface_guards_establish_runtime_boundaries() {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("sniff-go-interface-{nonce}"));
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("solver.go");
    std::fs::write(
        &path,
        r#"package solver

type Solver interface { Present() error }
type solverWrapper struct{}

func (sw solverWrapper) Present() error { return nil }
func New() Solver { return solverWrapper{} }

var _ Solver = (*solverWrapper)(nil)
"#,
    )
    .unwrap();

    let path_text = path.to_string_lossy().to_string();
    let mut file = crate::parser::parse_file_checked(&path_text).expect("parse Go file");
    let mut graph = SymbolGraph::new(root.to_string_lossy().as_ref());
    graph.add_file(crate::parser::parse_file_symbols_checked(&path_text).expect("index Go"));
    graph.resolve_all();
    let context_files = [file.clone()];
    crate::callgraph::build_references_with_context(
        std::slice::from_mut(&mut file),
        &context_files,
        &graph,
    );
    let present = file
        .methods
        .iter()
        .find(|method| method.name == "Present")
        .expect("extract Present")
        .clone();
    let dossier = build_method_dossier(
        &file,
        &present,
        &graph,
        std::slice::from_ref(&file),
        Vec::new(),
    );

    assert!(dossier.context.contains("exported/public declaration"));
    assert!(dossier.context.contains("solverWrapper{}"));
    assert!(dossier.context.contains("(*solverWrapper)(nil)"));
    assert!(!dossier.repository_private_unused_candidate);

    std::fs::remove_dir_all(root).ok();
}

#[test]
fn typed_object_callback_defaults_are_not_private_unused() {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("sniff-object-callback-{nonce}"));
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("normalize.ts");
    std::fs::write(
        &path,
        r#"type RetryOptions = {
	delay: (attemptCount: number) => number;
};

const defaultRetryOptions: RetryOptions = {
	delay: attemptCount => 0.3 * (2 ** (attemptCount - 1)) * 1000,
};

export const normalizeRetryOptions = (): RetryOptions => ({
	...defaultRetryOptions,
});
"#,
    )
    .unwrap();

    let path_text = path.to_string_lossy().to_string();
    let mut file = crate::parser::parse_file_checked(&path_text).expect("parse TypeScript file");
    let mut graph = SymbolGraph::new(root.to_string_lossy().as_ref());
    graph.add_file(
        crate::parser::parse_file_symbols_checked(&path_text).expect("index TypeScript symbols"),
    );
    graph.resolve_all();
    let context_files = [file.clone()];
    crate::callgraph::build_references_with_context(
        std::slice::from_mut(&mut file),
        &context_files,
        &graph,
    );
    let delay = file
        .methods
        .iter()
        .find(|method| method.name == "delay")
        .expect("extract delay callback")
        .clone();
    let dossier = build_method_dossier(
        &file,
        &delay,
        &graph,
        std::slice::from_ref(&file),
        Vec::new(),
    );

    assert!(
        !dossier.repository_private_unused_candidate,
        "object callback was incorrectly considered unused:\n{}",
        dossier.context
    );
    assert!(
        dossier
            .context
            .contains("member of repository object `defaultRetryOptions`")
    );

    std::fs::remove_dir_all(root).ok();
}

#[test]
fn implicit_return_object_members_can_be_closed_world_unused() {
    let source =
        "export const useStore = create()((set) => ({\n  setTier: (tier) => set({ tier }),\n}));";
    let member = MethodRecord {
        name: "setTier".to_string(),
        file_path: "src/store.ts".to_string(),
        source: "setTier: (tier) => set({ tier })".to_string(),
        loc: 1,
        param_count: 1,
        start_line: 2,
        end_line: 2,
        is_exported: false,
        language: "typescript".to_string(),
        nesting_depth: 0,
        references: Vec::new(),
        real_ref_count: 0,
    };
    let file = FileRecord {
        file_path: member.file_path.clone(),
        source: source.to_string(),
        language: member.language.clone(),
        methods: vec![member.clone()],
    };
    let mut graph = SymbolGraph::new(".");
    graph.add_file(crate::types::LocalFileSymbols {
        file_path: file.file_path.clone(),
        definitions: vec![crate::types::SymbolDefinition {
            id: 1,
            name: member.name.clone(),
            kind: crate::types::SymbolKind::Method,
            start_line: 2,
            end_line: 2,
            is_exported: false,
            owner_type: Some("<object@1>".to_string()),
            receiver_type: None,
            value_type: None,
        }],
        imports: vec![],
        exports: vec![],
        modules: vec![],
        types: vec![],
        references: vec![],
    });

    let dossier = build_method_dossier(
        &file,
        &member,
        &graph,
        std::slice::from_ref(&file),
        Vec::new(),
    );

    assert!(dossier.repository_private_unused_candidate);
}

#[test]
fn js_ts_exports_in_publishable_packages_remain_external() {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("sniff-public-js-package-{nonce}"));
    let source_path = root.join("src/api.ts");
    std::fs::create_dir_all(source_path.parent().unwrap()).unwrap();
    std::fs::write(root.join("package.json"), r#"{"name":"public-api"}"#).unwrap();

    let source = "export function publicAction() { return true; }";
    let method = MethodRecord {
        name: "publicAction".to_string(),
        file_path: source_path.to_string_lossy().to_string(),
        source: source.to_string(),
        loc: 1,
        param_count: 0,
        start_line: 1,
        end_line: 1,
        is_exported: true,
        language: "typescript".to_string(),
        nesting_depth: 0,
        references: Vec::new(),
        real_ref_count: 0,
    };
    let file = FileRecord {
        file_path: method.file_path.clone(),
        source: source.to_string(),
        language: method.language.clone(),
        methods: vec![method.clone()],
    };
    let root_text = root.to_string_lossy().to_string();
    let graph = SymbolGraph::new(&root_text);
    let dossier = build_method_dossier(
        &file,
        &method,
        &graph,
        std::slice::from_ref(&file),
        Vec::new(),
    );

    assert!(!dossier.repository_private_unused_candidate);
    std::fs::remove_dir_all(root).ok();
}

#[test]
fn dossier_treats_only_actual_rust_test_methods_as_test_runner_consumers() {
    let source = "#[cfg(test)]\nfn isolated_test() {}\n\nfn production_helper() {}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn runner_test() {}\n}\n";
    let make_method = |name: &str, method_source: &str, line: usize| MethodRecord {
        name: name.to_string(),
        file_path: "src/demo.rs".to_string(),
        source: method_source.to_string(),
        loc: 1,
        param_count: 0,
        start_line: line,
        end_line: line,
        is_exported: false,
        language: "rust".to_string(),
        nesting_depth: 0,
        references: Vec::new(),
        real_ref_count: 0,
    };
    let isolated_test = make_method("isolated_test", "fn isolated_test() {}", 2);
    let production = make_method("production_helper", "fn production_helper() {}", 4);
    let runner_test = make_method("runner_test", "fn runner_test() {}", 9);
    let file = FileRecord {
        file_path: "src/demo.rs".to_string(),
        source: source.to_string(),
        language: "rust".to_string(),
        methods: vec![
            isolated_test.clone(),
            production.clone(),
            runner_test.clone(),
        ],
    };
    let graph = SymbolGraph::new(".");

    let isolated_dossier = build_method_dossier(
        &file,
        &isolated_test,
        &graph,
        std::slice::from_ref(&file),
        vec![],
    );
    let production_dossier = build_method_dossier(
        &file,
        &production,
        &graph,
        std::slice::from_ref(&file),
        vec![],
    );
    let runner_dossier = build_method_dossier(
        &file,
        &runner_test,
        &graph,
        std::slice::from_ref(&file),
        vec![],
    );

    assert!(!isolated_dossier.repository_private_unused_candidate);
    assert!(
        isolated_dossier
            .context
            .contains("method-level role consumer: Rust test method invoked by the test runner")
    );
    assert!(production_dossier.repository_private_unused_candidate);
    assert!(
        !production_dossier
            .context
            .contains("method-level role consumer:")
    );
    assert!(!runner_dossier.repository_private_unused_candidate);
    assert!(
        runner_dossier
            .context
            .contains("method-level role consumer: Rust test method invoked by the test runner")
    );
}

#[test]
fn file_role_alone_does_not_excuse_an_unused_private_script_helper() {
    let mut script_method = method("def run():\n    return 1\n");
    script_method.name = "run".to_string();
    script_method.file_path = "scripts/run.py".to_string();
    script_method.is_exported = false;
    let script_file = file(script_method.clone());
    let script_dossier = build_method_dossier(
        &script_file,
        &script_method,
        &SymbolGraph::new("."),
        std::slice::from_ref(&script_file),
        vec![],
    );

    assert!(script_dossier.repository_private_unused_candidate);
    assert!(
        !script_dossier
            .context
            .contains("method-level role consumer:")
    );
}

#[test]
fn protocol_stub_declaration_is_direct_contract_evidence_in_a_mixed_file() {
    let mut protocol_method = method("def load(self, key: str) -> str: ...\n");
    protocol_method.name = "load".to_string();
    protocol_method.is_exported = false;
    let implementation = MethodRecord {
        name: "load".to_string(),
        source: "def load(self, key: str) -> str:\n    return self.values[key]\n".to_string(),
        start_line: 6,
        end_line: 7,
        ..protocol_method.clone()
    };
    let file = FileRecord {
            file_path: "src/store.py".to_string(),
            source: "from typing import Protocol\n\nclass Store(Protocol):\n    def load(self, key: str) -> str: ...\n\nclass MemoryStore:\n    def load(self, key: str) -> str:\n        return self.values[key]\n".to_string(),
            language: "python".to_string(),
            methods: vec![protocol_method.clone(), implementation],
        };
    let graph = SymbolGraph::new(".");
    let dossier = build_method_dossier(
        &file,
        &protocol_method,
        &graph,
        std::slice::from_ref(&file),
        vec![],
    );

    assert!(dossier.boundary_requirements.is_empty());
    assert!(!dossier.repository_private_unused_candidate);
}

#[test]
fn dossier_imports_are_sorted_deterministically_and_surface_test_only_exports() {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("sniff-dossier-det-{unique}"));
    let src_dir = root.join("src");
    let tests_dir = root.join("tests");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::create_dir_all(&tests_dir).unwrap();
    std::fs::write(
        root.join("package.json"),
        r#"{"name":"app","private":true}"#,
    )
    .unwrap();

    let helper_path = src_dir.join("helper.ts").to_string_lossy().to_string();
    let unused_path = src_dir.join("unused.ts").to_string_lossy().to_string();
    let test_b_path = tests_dir.join("b.test.ts").to_string_lossy().to_string();
    let test_a_path = tests_dir.join("a.test.ts").to_string_lossy().to_string();

    let helper_method = MethodRecord {
        name: "onlyTested".to_string(),
        file_path: helper_path.clone(),
        source: "export function onlyTested() { return 1; }".to_string(),
        loc: 1,
        param_count: 0,
        start_line: 1,
        end_line: 1,
        is_exported: true,
        language: "typescript".to_string(),
        nesting_depth: 0,
        references: vec![Reference {
            file_path: test_a_path.clone(),
            line: 2,
            snippet: "onlyTested();".to_string(),
        }],
        real_ref_count: 1,
    };
    let unused_method = MethodRecord {
        name: "neverCalled".to_string(),
        file_path: unused_path.clone(),
        source: "export function neverCalled() { return 2; }".to_string(),
        loc: 1,
        param_count: 0,
        start_line: 1,
        end_line: 1,
        is_exported: true,
        language: "typescript".to_string(),
        nesting_depth: 0,
        references: Vec::new(),
        real_ref_count: 0,
    };
    let helper_file = FileRecord {
        file_path: helper_path.clone(),
        source: helper_method.source.clone(),
        language: "typescript".to_string(),
        methods: vec![helper_method.clone()],
    };
    let unused_file = FileRecord {
        file_path: unused_path.clone(),
        source: unused_method.source.clone(),
        language: "typescript".to_string(),
        methods: vec![unused_method.clone()],
    };
    let test_a_file = FileRecord {
        file_path: test_a_path.clone(),
        source: "import { onlyTested } from '../src/helper';\nonlyTested();\n".to_string(),
        language: "typescript".to_string(),
        methods: Vec::new(),
    };
    let test_b_file = FileRecord {
        file_path: test_b_path.clone(),
        source: "import { onlyTested } from '../src/helper';\nonlyTested();\n".to_string(),
        language: "typescript".to_string(),
        methods: Vec::new(),
    };
    let all_files = vec![
        helper_file.clone(),
        unused_file.clone(),
        test_b_file,
        test_a_file,
    ];
    let root_text = root.to_string_lossy().to_string();
    let mut graph = SymbolGraph::new(&root_text);
    graph.add_file(crate::types::LocalFileSymbols {
        file_path: helper_path.clone(),
        definitions: vec![crate::types::SymbolDefinition {
            id: 1,
            name: "onlyTested".to_string(),
            kind: crate::types::SymbolKind::Function,
            start_line: 1,
            end_line: 1,
            is_exported: true,
            owner_type: None,
            receiver_type: None,
            value_type: None,
        }],
        imports: Vec::new(),
        exports: Vec::new(),
        references: Vec::new(),
        types: Vec::new(),
        modules: Vec::new(),
    });
    for test_path in [&test_b_path, &test_a_path] {
        graph.add_file(crate::types::LocalFileSymbols {
            file_path: test_path.clone(),
            definitions: Vec::new(),
            imports: vec![crate::types::ImportRecord {
                source_module: "../src/helper".to_string(),
                imported_name: "onlyTested".to_string(),
                local_name: "onlyTested".to_string(),
            }],
            exports: Vec::new(),
            references: Vec::new(),
            types: Vec::new(),
            modules: Vec::new(),
        });
    }
    graph.resolve_all();

    let first = build_method_dossier(&helper_file, &helper_method, &graph, &all_files, Vec::new());
    let second = build_method_dossier(&helper_file, &helper_method, &graph, &all_files, Vec::new());
    assert_eq!(first.context, second.context);
    let import_line_a =
        format!("{test_a_path}: imports onlyTested as onlyTested from ../src/helper");
    let import_line_b =
        format!("{test_b_path}: imports onlyTested as onlyTested from ../src/helper");
    let pos_a = first.context.find(&import_line_a).expect("test a import");
    let pos_b = first.context.find(&import_line_b).expect("test b import");
    assert!(
        pos_a < pos_b,
        "imports must be sorted deterministically by path"
    );
    assert!(
        first
            .context
            .contains("production vs test caller split: 0 non-test production callers")
    );

    let unused_dossier =
        build_method_dossier(&unused_file, &unused_method, &graph, &all_files, Vec::new());
    assert!(
        unused_dossier
            .context
            .contains("private-package export caller status: 0 in-repository callers")
    );

    std::fs::remove_dir_all(root).ok();
}

#[test]
fn unused_parameter_observation_covers_languages_without_false_positives() {
    let make_method =
        |language: &str, file_path: &str, name: &str, source: &str, params: usize| MethodRecord {
            name: name.to_string(),
            file_path: file_path.to_string(),
            source: source.to_string(),
            loc: source.lines().count(),
            param_count: params,
            start_line: 1,
            end_line: source.lines().count(),
            is_exported: true,
            language: language.to_string(),
            nesting_depth: 0,
            references: Vec::new(),
            real_ref_count: 0,
        };

    let py_unused = make_method(
        "python",
        "src/planning.py",
        "verify_release_candidate",
        "def verify_release_candidate(*, client, list_tags_fn, _unused_hint=None):\n    return client.list_tags()\n",
        3,
    );
    let py_file = FileRecord {
        file_path: py_unused.file_path.clone(),
        source: py_unused.source.clone(),
        language: "python".to_string(),
        methods: vec![py_unused.clone()],
    };
    let graph = SymbolGraph::new(".");
    let py_dossier = build_method_dossier(
        &py_file,
        &py_unused,
        &graph,
        std::slice::from_ref(&py_file),
        vec![],
    );
    assert!(
        py_dossier.context.contains(
            "unused parameter observation: parameter(s) never referenced in the method body: list_tags_fn"
        ),
        "expected list_tags_fn unused parameter observation:\n{}",
        py_dossier.context
    );
    assert!(
        !py_dossier.context.contains("_unused_hint"),
        "_unused_hint must be skipped:\n{}",
        py_dossier.context
    );

    for stub_source in [
        "@overload\ndef f(x: int) -> int:\n    ...\n",
        "def f(x: int) -> int:\n    raise NotImplementedError\n",
        "def f(x: int):\n    return locals()\n",
    ] {
        let m = make_method("python", "src/stubs.py", "f", stub_source, 1);
        let f = FileRecord {
            file_path: m.file_path.clone(),
            source: m.source.clone(),
            language: "python".to_string(),
            methods: vec![m.clone()],
        };
        let d = build_method_dossier(&f, &m, &graph, std::slice::from_ref(&f), vec![]);
        assert!(
            !d.context.contains("unused parameter observation:"),
            "stub/dynamic Python function should not emit unused param observation:\n{}",
            d.context
        );
    }

    let ts_unused = make_method(
        "typescript",
        "src/routes/registry.ts",
        "handleRegistryMutationRoutes",
        "export async function handleRegistryMutationRoutes({ request, env, ctx, _skip }: Params) {\n  return env.handle(request);\n}\n",
        1,
    );
    let ts_file = FileRecord {
        file_path: ts_unused.file_path.clone(),
        source: ts_unused.source.clone(),
        language: "typescript".to_string(),
        methods: vec![ts_unused.clone()],
    };
    let ts_dossier = build_method_dossier(
        &ts_file,
        &ts_unused,
        &graph,
        std::slice::from_ref(&ts_file),
        vec![],
    );
    assert!(
        ts_dossier.context.contains(
            "unused parameter observation: parameter(s) never referenced in the method body: ctx"
        ),
        "expected destructured ctx unused param observation:\n{}",
        ts_dossier.context
    );

    let ts_ctor = make_method(
        "typescript",
        "src/service.ts",
        "constructor",
        "constructor(private readonly client: Client, timeoutMs: number) {\n  this.timeout = timeoutMs;\n}\n",
        2,
    );
    let ts_ctor_file = FileRecord {
        file_path: ts_ctor.file_path.clone(),
        source: ts_ctor.source.clone(),
        language: "typescript".to_string(),
        methods: vec![ts_ctor.clone()],
    };
    let ts_ctor_dossier = build_method_dossier(
        &ts_ctor_file,
        &ts_ctor,
        &graph,
        std::slice::from_ref(&ts_ctor_file),
        vec![],
    );
    assert!(
        !ts_ctor_dossier
            .context
            .contains("unused parameter observation:"),
        "TS parameter properties must not be flagged as unused:\n{}",
        ts_ctor_dossier.context
    );

    let rs_unused = make_method(
        "rust",
        "src/lib.rs",
        "compute",
        "pub fn compute(&self, active: i32, stale: i32, _ignored: i32) -> i32 {\n    active + 1\n}\n",
        4,
    );
    let rs_file = FileRecord {
        file_path: rs_unused.file_path.clone(),
        source: rs_unused.source.clone(),
        language: "rust".to_string(),
        methods: vec![rs_unused.clone()],
    };
    let rs_dossier = build_method_dossier(
        &rs_file,
        &rs_unused,
        &graph,
        std::slice::from_ref(&rs_file),
        vec![],
    );
    assert!(
        rs_dossier.context.contains(
            "unused parameter observation: parameter(s) never referenced in the method body: stale"
        ),
        "expected Rust unused param `stale`:\n{}",
        rs_dossier.context
    );

    let go_unused = make_method(
        "go",
        "pkg/run.go",
        "Run",
        "func (s *Svc) Run(ctx, stale string, _ int) string {\n    return ctx\n}\n",
        3,
    );
    let go_file = FileRecord {
        file_path: go_unused.file_path.clone(),
        source: go_unused.source.clone(),
        language: "go".to_string(),
        methods: vec![go_unused.clone()],
    };
    let go_dossier = build_method_dossier(
        &go_file,
        &go_unused,
        &graph,
        std::slice::from_ref(&go_file),
        vec![],
    );
    assert!(
        go_dossier.context.contains(
            "unused parameter observation: parameter(s) never referenced in the method body: stale"
        ),
        "expected Go unused param `stale`:\n{}",
        go_dossier.context
    );

    let kt_override = make_method(
        "kotlin",
        "src/Main.kt",
        "handle",
        "override fun handle(unused: String): Int {\n    return 1\n}\n",
        1,
    );
    let kt_file = FileRecord {
        file_path: kt_override.file_path.clone(),
        source: kt_override.source.clone(),
        language: "kotlin".to_string(),
        methods: vec![kt_override.clone()],
    };
    let kt_dossier = build_method_dossier(
        &kt_file,
        &kt_override,
        &graph,
        std::slice::from_ref(&kt_file),
        vec![],
    );
    assert!(
        !kt_dossier.context.contains("unused parameter observation:"),
        "Kotlin override must not be flagged as unused:\n{}",
        kt_dossier.context
    );
}

#[test]
fn structural_twin_slicer_detects_boilerplate_twins_and_cross_file_guard_drift() {
    let put_source = r#"export async function putKvViaStateGateway(env: Env, key: string, value: string) {
  const response = await invokeStateGateway(env, "/kv/put", { key, value });
  if (!response.ok) {
    const body = await response.text();
    throw new Error(`State gateway put failed (${response.status}): ${body}`);
  }
  const parsed = await response.json();
  if (!parsed || parsed.ok !== true) {
    throw new Error("State gateway put returned invalid payload");
  }
  return parsed.result;
}"#;
    let delete_source = r#"export async function deleteKvViaStateGateway(env: Env, targetKey: string, reason: string) {
  const reply = await invokeStateGateway(env, "/kv/delete", { targetKey, reason });
  if (!reply.ok) {
    const text = await reply.text();
    throw new Error(`State gateway delete failed (${reply.status}): ${text}`);
  }
  const data = await reply.json();
  if (!data || data.ok !== true) {
    throw new Error("State gateway delete returned invalid payload");
  }
  return data.result;
}"#;
    let unrelated_source = r#"export function clampTimeoutMs(raw: number, minMs: number, maxMs: number) {
  if (!Number.isFinite(raw)) {
    return minMs;
  }
  const rounded = Math.trunc(raw);
  if (rounded < minMs) {
    return minMs;
  }
  return rounded > maxMs ? maxMs : rounded;
}"#;
    let put_method = MethodRecord {
        name: "putKvViaStateGateway".to_string(),
        file_path: "src/gateway.ts".to_string(),
        source: put_source.to_string(),
        loc: put_source.lines().count(),
        param_count: 3,
        start_line: 1,
        end_line: put_source.lines().count(),
        is_exported: true,
        language: "typescript".to_string(),
        nesting_depth: 1,
        references: Vec::new(),
        real_ref_count: 0,
    };
    let delete_start = put_method.end_line + 2;
    let delete_method = MethodRecord {
        name: "deleteKvViaStateGateway".to_string(),
        file_path: "src/gateway.ts".to_string(),
        source: delete_source.to_string(),
        loc: delete_source.lines().count(),
        param_count: 3,
        start_line: delete_start,
        end_line: delete_start + delete_source.lines().count() - 1,
        is_exported: true,
        language: "typescript".to_string(),
        nesting_depth: 1,
        references: Vec::new(),
        real_ref_count: 0,
    };
    let unrelated_start = delete_method.end_line + 2;
    let unrelated_method = MethodRecord {
        name: "clampTimeoutMs".to_string(),
        file_path: "src/gateway.ts".to_string(),
        source: unrelated_source.to_string(),
        loc: unrelated_source.lines().count(),
        param_count: 3,
        start_line: unrelated_start,
        end_line: unrelated_start + unrelated_source.lines().count() - 1,
        is_exported: true,
        language: "typescript".to_string(),
        nesting_depth: 1,
        references: Vec::new(),
        real_ref_count: 0,
    };
    let gateway_file = FileRecord {
        file_path: "src/gateway.ts".to_string(),
        source: format!("{put_source}\n\n{delete_source}\n\n{unrelated_source}\n"),
        language: "typescript".to_string(),
        methods: vec![
            put_method.clone(),
            delete_method.clone(),
            unrelated_method.clone(),
        ],
    };

    // Cross-file drifted twin: handleRollback mirrors handleUpdate but is missing the bearer auth guard.
    let update_route = r#"export async function handleUpdateRoute(request: Request, env: Env) {
  const secret = resolveSecret(env);
  if (!secret) {
    return jsonResponse({ ok: false, error: "missing_secret" }, 500);
  }
  if (!isAuthorizedBearer(request, secret)) {
    return jsonResponse({ ok: false, error: "unauthorized" }, 401);
  }
  if (!env.GATEWAY) {
    return jsonResponse({ ok: false, error: "gateway_required" }, 503);
  }
  const body = await request.json();
  const result = await applyMutation(env, "update", body);
  return jsonResponse({ ok: true, result }, 200);
}"#;
    let rollback_route = r#"export async function handleRollbackRoute(request: Request, env: Env) {
  const secret = resolveSecret(env);
  if (!secret) {
    return jsonResponse({ ok: false, error: "missing_secret" }, 500);
  }
  if (!env.GATEWAY) {
    return jsonResponse({ ok: false, error: "gateway_required" }, 503);
  }
  const body = await request.json();
  const result = await applyMutation(env, "rollback", body);
  return jsonResponse({ ok: true, result }, 200);
}"#;
    let update_method = MethodRecord {
        name: "handleUpdateRoute".to_string(),
        file_path: "src/routes/update.ts".to_string(),
        source: update_route.to_string(),
        loc: update_route.lines().count(),
        param_count: 2,
        start_line: 1,
        end_line: update_route.lines().count(),
        is_exported: true,
        language: "typescript".to_string(),
        nesting_depth: 1,
        references: Vec::new(),
        real_ref_count: 0,
    };
    let rollback_method = MethodRecord {
        name: "handleRollbackRoute".to_string(),
        file_path: "src/routes/rollback.ts".to_string(),
        source: rollback_route.to_string(),
        loc: rollback_route.lines().count(),
        param_count: 2,
        start_line: 1,
        end_line: rollback_route.lines().count(),
        is_exported: true,
        language: "typescript".to_string(),
        nesting_depth: 1,
        references: Vec::new(),
        real_ref_count: 0,
    };
    let update_file = FileRecord {
        file_path: update_method.file_path.clone(),
        source: update_route.to_string(),
        language: "typescript".to_string(),
        methods: vec![update_method],
    };
    let rollback_file = FileRecord {
        file_path: rollback_method.file_path.clone(),
        source: rollback_route.to_string(),
        language: "typescript".to_string(),
        methods: vec![rollback_method.clone()],
    };

    let all_files = vec![gateway_file.clone(), update_file, rollback_file.clone()];
    let graph = SymbolGraph::new(".");

    let put_dossier = build_method_dossier(&gateway_file, &put_method, &graph, &all_files, vec![]);
    assert!(
        put_dossier
            .context
            .contains("structural twin observation (boilerplate):"),
        "expected boilerplate twin observation for putKvViaStateGateway:\n{}",
        put_dossier.context
    );
    assert!(
        put_dossier.context.contains("deleteKvViaStateGateway")
            && put_dossier.context.contains("\"/kv/put\"")
            && put_dossier.context.contains("\"/kv/delete\""),
        "expected sibling name and literal diff:\n{}",
        put_dossier.context
    );

    let unrelated_dossier =
        build_method_dossier(&gateway_file, &unrelated_method, &graph, &all_files, vec![]);
    assert!(
        !unrelated_dossier
            .context
            .contains("structural twin observation"),
        "unrelated method should have no twin observation:\n{}",
        unrelated_dossier.context
    );

    let rollback_dossier =
        build_method_dossier(&rollback_file, &rollback_method, &graph, &all_files, vec![]);
    assert!(
        rollback_dossier
            .context
            .contains("structural twin observation (control-flow/guard drift):"),
        "expected cross-file guard drift observation for handleRollbackRoute:\n{}",
        rollback_dossier.context
    );
    assert!(
        rollback_dossier.context.contains("handleUpdateRoute")
            && rollback_dossier
                .context
                .contains("sibling has 1 extra if/guard")
            && rollback_dossier.context.contains("sibling excerpt:"),
        "expected cross-file guard details and sibling excerpt:\n{}",
        rollback_dossier.context
    );
}

#[test]
#[ignore = "set SNIFF_LIVE_TWINS_REPO to inspect structural twins and guard drift on a real repo without LLM calls"]
fn live_repository_reports_structural_twins_and_drift() {
    let repo = std::env::var("SNIFF_LIVE_TWINS_REPO")
        .expect("set SNIFF_LIVE_TWINS_REPO to a repository path");
    let config =
        crate::config_loader::resolve_config(std::path::Path::new(&repo)).expect("resolve config");
    let paths = crate::walker::walk(&repo, &config).expect("walk project");
    let mut files = Vec::new();
    for path in paths {
        if let Ok(record) = crate::parser::parse_file_checked(&path) {
            files.push(record);
        }
    }
    let mut test_runner_methods = std::collections::HashSet::new();
    for file in &files {
        let lower = file.file_path.to_lowercase();
        for line in crate::scorer::method::cfg_test_method_lines(file) {
            test_runner_methods.insert((lower.clone(), line));
        }
    }
    let started = std::time::Instant::now();
    let twins = super::super::twins::build_structural_twin_index(&files, &test_runner_methods);
    let elapsed_ms = started.elapsed().as_millis();
    let total_methods: usize = files.iter().map(|file| file.methods.len()).sum();
    let mut boilerplate = 0usize;
    let mut drift = 0usize;
    let mut rows = Vec::new();
    for ((path, name, line), entries) in &twins {
        for twin in entries {
            match twin.kind {
                super::super::twins::TwinKind::Boilerplate => boilerplate += 1,
                super::super::twins::TwinKind::GuardDrift => drift += 1,
            }
            rows.push((
                if twin.kind == super::super::twins::TwinKind::GuardDrift {
                    "DRIFT"
                } else {
                    "TWIN "
                },
                twin.similarity_pct,
                path.clone(),
                *line,
                name.clone(),
                twin.sibling_file.clone(),
                twin.sibling_start_line,
                twin.sibling_name.clone(),
                twin.guard_drift_details.clone().unwrap_or_default(),
                twin.diff_summary.clone(),
            ));
        }
    }
    rows.sort_by(|a, b| {
        a.0.cmp(b.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    eprintln!(
        "TWINS AUDIT: repo={repo} files={} methods={} matched_methods={} boilerplate_edges={} drift_edges={} elapsed_ms={elapsed_ms}",
        files.len(),
        total_methods,
        twins.len(),
        boilerplate,
        drift
    );
    for row in rows.iter().take(40) {
        eprintln!(
            "  [{}] {:>3}% {}:{} `{}` <-> {}:{} `{}` | {} | {}",
            row.0, row.1, row.2, row.3, row.4, row.5, row.6, row.7, row.8, row.9
        );
    }
}

#[test]
#[ignore = "set SNIFF_LIVE_DOSSIER_REPO to inspect reachability, call chains, and abstraction payoff offline"]
fn live_repository_reports_reachability_and_chains() {
    let repo = std::env::var("SNIFF_LIVE_DOSSIER_REPO")
        .expect("set SNIFF_LIVE_DOSSIER_REPO to a repository path");
    let config =
        crate::config_loader::resolve_config(std::path::Path::new(&repo)).expect("resolve config");
    let paths = crate::walker::walk(&repo, &config).expect("walk files");
    let context_paths = crate::walker::walk_evidence(&repo, &config).expect("walk context files");
    let mut files = Vec::new();
    for path in paths {
        if let Ok(record) = crate::parser::parse_file_checked(&path) {
            files.push(record);
        }
    }
    let mut context_files = files.clone();
    let seen = files
        .iter()
        .map(|f| f.file_path.to_lowercase())
        .collect::<std::collections::HashSet<_>>();
    for path in context_paths {
        if !seen.contains(&path.to_lowercase())
            && let Ok(record) = crate::parser::parse_file_checked(&path)
        {
            context_files.push(record);
        }
    }
    let mut graph = SymbolGraph::new(&repo);
    for file in &context_files {
        if let Ok(symbols) = crate::parser::parse_file_symbols_checked(&file.file_path) {
            graph.add_file(symbols);
        }
    }
    graph.resolve_all();
    let snapshot = context_files.clone();
    crate::callgraph::build_references_with_context(&mut context_files, &snapshot, &graph);
    let started = std::time::Instant::now();
    let index = super::super::build_dossier_repository_index(&graph, &context_files);
    let elapsed_ms = started.elapsed().as_millis();

    let mut reach_rows = index
        .reachability_by_method
        .iter()
        .map(|((path, name, line), finding)| {
            format!("{path}:{line} `{name}` => {}", finding.render())
        })
        .collect::<Vec<_>>();
    reach_rows.sort();

    let mut chain_rows = Vec::new();
    let mut multi_hop = 0usize;
    let mut pass_through = 0usize;
    let mut single_impl = 0usize;
    for ((path, name, line), items) in &index.chains_by_method {
        for item in items {
            match item {
                super::super::chains::ChainFinding::MultiHopForwardingChain { .. } => {
                    multi_hop += 1
                }
                super::super::chains::ChainFinding::InternalPassThroughWrapper { .. } => {
                    pass_through += 1
                }
                super::super::chains::ChainFinding::SingleImplAbstraction { .. } => {
                    single_impl += 1
                }
            }
            chain_rows.push(format!("{path}:{line} `{name}` => {}", item.render()));
        }
    }
    chain_rows.sort();

    eprintln!(
        "REACHABILITY & CHAINS AUDIT: repo={repo} files={} context_files={} reachability={} multi_hop_chains={} internal_pass_through={} single_impl_abstractions={} elapsed_ms={elapsed_ms}",
        files.len(),
        context_files.len(),
        reach_rows.len(),
        multi_hop,
        pass_through,
        single_impl
    );
    eprintln!("--- REACHABILITY (first 25) ---");
    for row in reach_rows.iter().take(25) {
        eprintln!("  {row}");
    }
    eprintln!("--- CHAINS & ABSTRACTIONS (first 35) ---");
    for row in chain_rows.iter().take(35) {
        eprintln!("  {row}");
    }
}

#[test]
fn closed_world_dead_internal_subgraph_enables_private_unused_adjudication() {
    let source = "def _dead_entry():\n    return _dead_leaf()\n\ndef _dead_leaf():\n    return 1\n";
    let dead_entry = MethodRecord {
        name: "_dead_entry".to_string(),
        file_path: "src/app/job.py".to_string(),
        source: "def _dead_entry():\n    return _dead_leaf()".to_string(),
        loc: 2,
        param_count: 0,
        start_line: 1,
        end_line: 2,
        is_exported: false,
        language: "python".to_string(),
        nesting_depth: 0,
        references: vec![],
        real_ref_count: 0,
    };
    let dead_leaf = MethodRecord {
        name: "_dead_leaf".to_string(),
        file_path: "src/app/job.py".to_string(),
        source: "def _dead_leaf():\n    return 1".to_string(),
        loc: 2,
        param_count: 0,
        start_line: 4,
        end_line: 5,
        is_exported: false,
        language: "python".to_string(),
        nesting_depth: 0,
        references: vec![crate::types::Reference {
            file_path: "src/app/job.py".to_string(),
            line: 2,
            snippet: "return _dead_leaf()".to_string(),
        }],
        real_ref_count: 1,
    };
    let file = FileRecord {
        file_path: "src/app/job.py".to_string(),
        source: source.to_string(),
        language: "python".to_string(),
        methods: vec![dead_entry, dead_leaf.clone()],
    };
    let graph = SymbolGraph::new(".");
    let dossier = build_method_dossier(
        &file,
        &dead_leaf,
        &graph,
        std::slice::from_ref(&file),
        Vec::new(),
    );

    assert!(
        dossier
            .context
            .contains("entrypoint reachability: dead internal subgraph"),
        "expected dead internal subgraph fact:\n{}",
        dossier.context
    );
    assert!(
        dossier.repository_private_unused_candidate,
        "closed-world dead internal subgraph with 0 exported roots should allow unused adjudication"
    );
}

#[test]
#[ignore = "set SNIFF_LIVE_DOSSIER_REPO to inspect state machines and interprocedural callee summaries offline"]
fn live_repository_reports_state_machines_and_summaries() {
    let repo = std::env::var("SNIFF_LIVE_DOSSIER_REPO")
        .expect("set SNIFF_LIVE_DOSSIER_REPO to a repository path");
    let config =
        crate::config_loader::resolve_config(std::path::Path::new(&repo)).expect("resolve config");
    let paths = crate::walker::walk(&repo, &config).expect("walk files");
    let context_paths = crate::walker::walk_evidence(&repo, &config).expect("walk context files");
    let mut files = Vec::new();
    for path in paths {
        if let Ok(record) = crate::parser::parse_file_checked(&path) {
            files.push(record);
        }
    }
    let mut context_files = files.clone();
    let seen = files
        .iter()
        .map(|f| f.file_path.to_lowercase())
        .collect::<std::collections::HashSet<_>>();
    for path in context_paths {
        if !seen.contains(&path.to_lowercase())
            && let Ok(record) = crate::parser::parse_file_checked(&path)
        {
            context_files.push(record);
        }
    }
    let mut graph = SymbolGraph::new(&repo);
    for file in &context_files {
        if let Ok(symbols) = crate::parser::parse_file_symbols_checked(&file.file_path) {
            graph.add_file(symbols);
        }
    }
    graph.resolve_all();
    let snapshot = context_files.clone();
    crate::callgraph::build_references_with_context(&mut context_files, &snapshot, &graph);
    let started = std::time::Instant::now();
    let index = super::super::build_dossier_repository_index(&graph, &context_files);
    let elapsed_ms = started.elapsed().as_millis();

    let mut scattered_fields = std::collections::BTreeSet::new();
    let mut flag_soup_rows = Vec::new();
    let mut scattered_rows = Vec::new();
    for ((path, name, line), items) in &index.state_machines_by_method {
        for item in items {
            match item {
                super::super::state_machines::StateMachineFinding::ScatteredStateField(
                    scattered,
                ) => {
                    let key = match &scattered.owner_type {
                        Some(owner) => format!("{owner}.{}", scattered.field_name),
                        None => scattered.field_name.clone(),
                    };
                    if scattered_fields.insert(key) {
                        scattered_rows.push(format!("{path}:{line} `{name}` => {}", item.render()));
                    }
                }
                super::super::state_machines::StateMachineFinding::BooleanFlagSoup { .. } => {
                    flag_soup_rows.push(format!("{path}:{line} `{name}` => {}", item.render()));
                }
            }
        }
    }
    scattered_rows.sort();
    flag_soup_rows.sort();

    let mut summary_rows = index
        .callee_summaries_by_method
        .iter()
        .map(|((path, name, line), items)| {
            let preview = items
                .iter()
                .take(2)
                .map(|e| format!("{} [{}]", e.callee_label, e.summary))
                .collect::<Vec<_>>()
                .join(" | ");
            format!("{path}:{line} `{name}` => {preview}")
        })
        .collect::<Vec<_>>();
    summary_rows.sort();

    eprintln!(
        "STATE MACHINES & SUMMARIES AUDIT: repo={repo} files={} scattered_fields={} flag_soup_methods={} callers_with_callee_summaries={} elapsed_ms={elapsed_ms}",
        files.len(),
        scattered_fields.len(),
        flag_soup_rows.len(),
        summary_rows.len()
    );
    eprintln!("--- SCATTERED STATE FIELDS (unique fields) ---");
    for row in &scattered_rows {
        eprintln!("  {row}");
    }
    eprintln!("--- BOOLEAN FLAG SOUP (first 15) ---");
    for row in flag_soup_rows.iter().take(15) {
        eprintln!("  {row}");
    }
    eprintln!("--- INTERPROCEDURAL CALLEE SUMMARIES (first 15) ---");
    for row in summary_rows.iter().take(15) {
        eprintln!("  {row}");
    }
}

#[test]
#[ignore = "set SNIFF_LIVE_DOSSIER_REPO to inspect type-proven redundancies offline"]
fn live_repository_reports_type_proven_redundancies() {
    let repo = std::env::var("SNIFF_LIVE_DOSSIER_REPO")
        .expect("set SNIFF_LIVE_DOSSIER_REPO to a repository path");
    let config =
        crate::config_loader::resolve_config(std::path::Path::new(&repo)).expect("resolve config");
    let files = crate::walker::walk(&repo, &config).expect("walk files");
    let mut rows = Vec::new();
    let mut method_count = 0usize;
    let started = std::time::Instant::now();
    for path in &files {
        if let Ok(record) = crate::parser::parse_file_checked(path) {
            for method in &record.methods {
                method_count += 1;
                for finding in super::super::type_redundancy::detect_type_proven_redundancies(
                    &record, method, None,
                ) {
                    rows.push(format!(
                        "{}:{} `{}` => {}",
                        record.file_path,
                        method.start_line,
                        method.name,
                        finding.render()
                    ));
                }
            }
        }
    }
    rows.sort();
    let elapsed_ms = started.elapsed().as_millis();
    eprintln!(
        "TYPE-PROVEN REDUNDANCY AUDIT: repo={repo} files={} methods={method_count} findings={} elapsed_ms={elapsed_ms}",
        files.len(),
        rows.len()
    );
    for row in rows.iter().take(40) {
        eprintln!("  {row}");
    }
}

#[test]
#[ignore = "set SNIFF_LIVE_DOSSIER_REPO to inspect DTO / translation echo chambers offline"]
fn live_repository_reports_echo_chambers() {
    let repo = std::env::var("SNIFF_LIVE_DOSSIER_REPO")
        .expect("set SNIFF_LIVE_DOSSIER_REPO to a repository path");
    let config =
        crate::config_loader::resolve_config(std::path::Path::new(&repo)).expect("resolve config");
    let paths = crate::walker::walk(&repo, &config).expect("walk files");
    let mut files = Vec::new();
    let mut test_runner_methods = std::collections::HashSet::new();
    for path in paths {
        if let Ok(record) = crate::parser::parse_file_checked(&path) {
            let lower = record.file_path.to_lowercase();
            for line in crate::scorer::method::cfg_test_method_lines(&record) {
                test_runner_methods.insert((lower.clone(), line));
            }
            files.push(record);
        }
    }
    let started = std::time::Instant::now();
    let idx = super::super::echo_chambers::build_echo_chamber_index(&files, &test_runner_methods);
    let elapsed_ms = started.elapsed().as_millis();
    eprintln!(
        "DTO ECHO CHAMBER AUDIT: repo={repo} files={} clusters={} mapper_findings={} elapsed_ms={elapsed_ms}",
        files.len(),
        idx.clusters.len(),
        idx.by_method.len()
    );
    for cluster in &idx.clusters {
        let names: Vec<&str> = cluster
            .type_members
            .iter()
            .map(|t| t.name.as_str())
            .collect();
        eprintln!(
            "  CLUSTER: {} ({}% overlap, {} types, {} mappers) fields=[{}]",
            names.join(" <-> "),
            cluster.overlap_pct,
            cluster.type_members.len(),
            cluster.mappers.len(),
            cluster.shared_fields.join(", ")
        );
        for t in &cluster.type_members {
            eprintln!(
                "    TYPE: {} @ {}:{} ({} fields)",
                t.name, t.file_path, t.start_line, t.field_count
            );
        }
        for m in &cluster.mappers {
            eprintln!(
                "    MAPPER: {} @ {}:{} ({}/{} 1:1)",
                m.method_name, m.file_path, m.start_line, m.passthrough_fields, m.total_fields
            );
        }
    }
}

#[test]
#[ignore = "set SNIFF_LIVE_DOSSIER_REPO to inspect git co-change shotgun-surgery couplings offline"]
fn live_repository_reports_cochange_coupling() {
    let repo = std::env::var("SNIFF_LIVE_DOSSIER_REPO")
        .expect("set SNIFF_LIVE_DOSSIER_REPO to a repository path");
    let config =
        crate::config_loader::resolve_config(std::path::Path::new(&repo)).expect("resolve config");
    let paths = crate::walker::walk(&repo, &config).expect("walk files");
    let mut files = Vec::new();
    for path in paths {
        if let Ok(record) = crate::parser::parse_file_checked(&path) {
            files.push(record);
        }
    }
    let mut graph = SymbolGraph::new(&repo);
    for file in &files {
        if let Ok(symbols) = crate::parser::parse_file_symbols_checked(&file.file_path) {
            graph.add_file(symbols);
        }
    }
    graph.resolve_all();
    let started = std::time::Instant::now();
    let index = super::super::build_dossier_repository_index(&graph, &files);
    let elapsed_ms = started.elapsed().as_millis();
    eprintln!(
        "CO-CHANGE COUPLING AUDIT: repo={repo} files={} couplings={} method_notes={} python_unused_arg_lint={} elapsed_ms={elapsed_ms}",
        files.len(),
        index.cochange.couplings.len(),
        index.cochange.by_method.len(),
        index.python_unused_arg_lint_enforced
    );
    for c in &index.cochange.couplings {
        eprintln!(
            "  PAIR: {} <-> {} (cochanges={}, conf={}%, jaccard={}%) reason={:?}",
            c.file_a, c.file_b, c.cochange_commits, c.confidence_pct, c.jaccard_pct, c.reason
        );
    }
}
