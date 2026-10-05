use super::*;
use crate::semantic_index::SemanticResolution;
use crate::semantic_method_join::{join_methods, render_compiler_method_contexts};

const SOURCE: &str = "def leaf():\n    return 1\ndef outer():\n    def same():\n        return leaf()\n    return same\ndef other():\n    async def same():\n        return leaf()\n    return same\nif True:\n    async def guarded():\n        return leaf()\nmatch 1:\n    case 1:\n        def from_case():\n            return leaf()\nclass Holder:\n    def member(self):\n        async def nested():\n            return leaf()\n        return nested\ntry:\n    raise ValueError()\nexcept ValueError:\n    def from_handler():\n        return leaf()\n";

#[tokio::test]
#[ignore = "requires the installed checksum-pinned scip-python, Node and native sandbox"]
async fn pinned_python_sandbox_joins_every_nested_review_method() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("example.py");
    fs::write(&path, SOURCE).unwrap();
    let file = crate::parser::parse_file_for_review_checked(path.to_str().unwrap()).unwrap();
    let expected = [
        ("leaf", 1),
        ("outer", 3),
        ("same", 4),
        ("other", 7),
        ("same", 8),
        ("guarded", 12),
        ("from_case", 16),
        ("member", 19),
        ("nested", 20),
        ("from_handler", 26),
    ];
    assert_eq!(
        file.methods
            .iter()
            .map(|method| (method.name.as_str(), method.start_line))
            .collect::<Vec<_>>(),
        expected
    );
    let store = SemanticIndexerStore::for_user().unwrap();
    let spec = pinned_indexer(SemanticIndexerKind::Python).unwrap();
    let installed = store.verify(spec).unwrap();
    let before = repository_snapshot::repository_content_digest(root.path()).unwrap();
    let files = [file];
    // This executes the production sandbox runner; no hand-authored SCIP substitutes it.
    let index = run_required_indexer_with_store_for_test(
        root.path(),
        &files,
        &store,
        SemanticIndexerKind::Python,
    )
    .await
    .unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), SOURCE);
    assert_eq!(
        repository_snapshot::repository_content_digest(root.path()).unwrap(),
        before
    );
    assert_eq!(store.verify(spec).unwrap(), installed);
    let join = join_methods(root.path(), &files, &index).unwrap();
    join.require_complete().unwrap();
    assert_eq!(join.bindings.len(), expected.len());
    assert_eq!(join.resolved_count(), expected.len());
    assert_eq!(join.compiler_excluded_count(), 0);
    let identities = join
        .bindings
        .values()
        .map(|binding| {
            let SemanticResolution::Resolved { value } = &binding.symbol else {
                panic!("every fixture method requires a compiler identity")
            };
            assert!(binding.definition.is_some());
            value.clone()
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(identities.len(), expected.len());
    assert_eq!(
        render_compiler_method_contexts(root.path(), &files, &index, &join)
            .unwrap()
            .len(),
        expected.len()
    );
    let nested = join
        .bindings
        .values()
        .find(|binding| binding.method.start_line == 20)
        .unwrap();
    let SemanticResolution::Resolved { value } = &nested.symbol else {
        unreachable!()
    };
    let mut missing = index.clone();
    assert!(missing.symbols.remove(value).is_some());
    let incomplete = join_methods(root.path(), &files, &missing).unwrap();
    assert_eq!(incomplete.unresolved_count(), 1);
    assert!(
        incomplete
            .require_complete()
            .unwrap_err()
            .contains("nested")
    );
}
