use super::*;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn fixture(label: &str) -> (PathBuf, FileRecord, SemanticIndexCache) {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "sniff-semantic-cache-{label}-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir_all(root.join("src")).unwrap();
    let source_path = root.join("src/main.rs");
    fs::write(&source_path, "pub fn answer() -> i32 { 42 }\n").unwrap();
    let record = crate::parser::parse_file_checked(source_path.to_str().unwrap()).unwrap();
    let cache = SemanticIndexCache::at(root.join("cache"));
    (root, record, cache)
}

fn artifacts(root: &Path) -> Vec<PathBuf> {
    let mut artifacts = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(path) = pending.pop() {
        let Ok(entries) = fs::read_dir(path) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().and_then(|ext| ext.to_str()) == Some("json") {
                artifacts.push(path);
            }
        }
    }
    artifacts
}

#[test]
fn python_review_cache_preserves_nested_census_and_rejects_legacy_producer() {
    let root = tempfile::tempdir().unwrap();
    let source_path = root.path().join("example.py");
    fs::write(
        &source_path,
        "def outer():\n    async def inner():\n        return 1\n    return inner\n",
    )
    .unwrap();
    let path = source_path.to_str().unwrap();
    let legacy = crate::parser::parse_file_checked(path).unwrap();
    let current = crate::parser::parse_file_for_review_checked(path).unwrap();
    let cache = SemanticIndexCache::at(root.path().join("cache"));
    assert_eq!(legacy.methods.len(), 1);
    assert_eq!(current.methods.len(), 2);
    assert!(
        cache
            .load_or_build(&legacy)
            .unwrap_err()
            .contains("current review census")
    );
    assert!(artifacts(&cache.root).is_empty());
    let (built, first) = cache.load_or_build_file(&source_path).unwrap();
    let (hit, second) = cache.load_or_build_file(&source_path).unwrap();
    assert_eq!(first, CacheDisposition::Built);
    assert_eq!(second, CacheDisposition::Hit);
    assert_eq!(
        serde_json::to_value(&built).unwrap(),
        serde_json::to_value(&current).unwrap()
    );
    assert_eq!(
        serde_json::to_value(hit).unwrap(),
        serde_json::to_value(&current).unwrap()
    );
    assert_eq!(
        cache.load_or_build(&current).unwrap().1,
        CacheDisposition::Hit
    );
    assert!(
        cache
            .load_or_build(&legacy)
            .unwrap_err()
            .contains("identity mismatch")
    );
}

#[test]
fn legacy_v3_cache_stays_intact_but_is_not_a_current_inventory() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("example.py");
    let source = "def outer():\n    def inner(): return 1\n    return inner\n";
    fs::write(&path, source).unwrap();
    let cache = SemanticIndexCache::at(root.path().join("cache"));
    let source_hash = sha256_text(source);
    let old_key = sha256_text(&format!(
        "source-index-v3/{}\0py\0{source_hash}",
        env!("CARGO_PKG_VERSION")
    ));
    let old_path = cache.artifact_path(&old_key);
    fs::create_dir_all(old_path.parent().unwrap()).unwrap();
    let old_file = crate::parser::parse_file_checked(path.to_str().unwrap()).unwrap();
    let symbols = crate::parser::parse_file_symbols_checked(path.to_str().unwrap()).unwrap();
    let old = SemanticArtifact {
        format_version: 3,
        index_contract: format!("source-index-v3/{}", env!("CARGO_PKG_VERSION")),
        source_hash,
        payload_hash: semantic_payload_hash(&old_file, &symbols).unwrap(),
        language: "python".into(),
        file_record: old_file,
        symbols,
    };
    let bytes = serde_json::to_vec(&old).unwrap();
    fs::write(&old_path, &bytes).unwrap();
    let (current, disposition) = cache.load_or_build_file(&path).unwrap();
    assert_eq!(disposition, CacheDisposition::Built);
    assert_eq!(current.methods.len(), 2);
    assert_eq!(fs::read(&old_path).unwrap(), bytes);
    let new_key = artifact_key(&path, &old.source_hash).unwrap();
    assert_ne!(old_key, new_key);
    let new_path = cache.artifact_path(&new_key);
    assert_eq!(read_artifact(&new_path).unwrap().format_version, 4);
    fs::write(new_path, bytes).unwrap();
    assert!(
        cache
            .load_or_build_file(&path)
            .unwrap_err()
            .contains("identity mismatch")
    );
}

#[test]
fn supplied_inventory_cannot_rebind_a_method_from_another_source_file() {
    let (root, mut record, cache) = fixture("foreign-method");
    record.methods[0].file_path = "other.rs".into();
    assert!(
        cache
            .load_or_build(&record)
            .unwrap_err()
            .contains("different source file")
    );
    assert!(artifacts(&cache.root).is_empty());
    fs::remove_dir_all(root).ok();
}

#[test]
fn unchanged_source_reuses_content_addressed_semantic_artifact() {
    let (root, record, cache) = fixture("reuse");
    let (built, first) = cache.load_or_build(&record).unwrap();
    let (reused, second) = cache.load_or_build(&record).unwrap();

    assert_eq!(first, CacheDisposition::Built);
    assert_eq!(second, CacheDisposition::Hit);
    assert_eq!(built.definitions.len(), reused.definitions.len());
    assert_eq!(artifacts(&root.join("cache")).len(), 1);
    fs::remove_dir_all(root).ok();
}

#[test]
fn initial_file_inventory_is_persisted_with_the_semantic_artifact() {
    let (root, record, cache) = fixture("inventory");
    let path = Path::new(&record.file_path);
    let (built, first) = cache.load_or_build_file(path).unwrap();
    let (reused, second) = cache.load_or_build_file(path).unwrap();

    assert_eq!(first, CacheDisposition::Built);
    assert_eq!(second, CacheDisposition::Hit);
    assert_eq!(built.methods.len(), 1);
    assert_eq!(reused.methods.len(), 1);
    assert_eq!(artifacts(&root.join("cache")).len(), 1);
    fs::remove_dir_all(root).ok();
}

#[test]
fn changed_source_gets_a_distinct_semantic_artifact() {
    let (root, record, cache) = fixture("changed");
    cache.load_or_build(&record).unwrap();
    fs::write(
        &record.file_path,
        "pub fn answer() -> i32 { 42 }\npub fn next() -> i32 { 43 }\n",
    )
    .unwrap();
    let changed = crate::parser::parse_file_checked(&record.file_path).unwrap();
    let (_, disposition) = cache.load_or_build(&changed).unwrap();

    assert_eq!(disposition, CacheDisposition::Built);
    assert_eq!(artifacts(&root.join("cache")).len(), 2);
    fs::remove_dir_all(root).ok();
}

#[test]
fn corrupt_exact_artifact_fails_instead_of_falling_back() {
    let (root, record, cache) = fixture("corrupt");
    cache.load_or_build(&record).unwrap();
    let artifact = artifacts(&root.join("cache")).pop().unwrap();
    fs::write(&artifact, "not json").unwrap();

    let error = cache.load_or_build(&record).unwrap_err();
    assert!(error.contains("artifact is corrupt"), "{error}");
    fs::remove_dir_all(root).ok();
}

#[test]
fn altered_valid_json_payload_fails_checksum_validation() {
    let (root, record, cache) = fixture("checksum");
    cache.load_or_build(&record).unwrap();
    let artifact = artifacts(&root.join("cache")).pop().unwrap();
    let mut value: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&artifact).unwrap()).unwrap();
    value["symbols"]["definitions"][0]["name"] = "tampered".into();
    fs::write(&artifact, serde_json::to_vec(&value).unwrap()).unwrap();

    let error = cache.load_or_build(&record).unwrap_err();
    assert!(error.contains("identity mismatch"), "{error}");
    fs::remove_dir_all(root).ok();
}

#[test]
fn source_change_during_indexing_fails_closed() {
    let (root, mut record, cache) = fixture("snapshot");
    record.source.push_str("// stale snapshot\n");

    let error = cache.load_or_build(&record).unwrap_err();
    assert!(
        error.contains("source changed while semantic indexing"),
        "{error}"
    );
    assert!(artifacts(&root.join("cache")).is_empty());
    fs::remove_dir_all(root).ok();
}

#[test]
fn semantic_cache_child_process() {
    let Some(root) = std::env::var_os("SNIFF_TEST_SEMANTIC_CACHE_CHILD") else {
        return;
    };
    let root = PathBuf::from(root);
    let source_path = root.join("src/main.rs");
    let cache = SemanticIndexCache::at(root.join("cache"));
    cache.load_or_build_file(&source_path).unwrap();
    fs::write(root.join("ready"), "ready").unwrap();
    std::thread::sleep(Duration::from_secs(30));
}

#[test]
fn forced_termination_keeps_completed_semantic_artifact_reusable() {
    let (root, record, cache) = fixture("termination");
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "semantic_cache::tests::semantic_cache_child_process",
            "--nocapture",
        ])
        .env("SNIFF_TEST_SEMANTIC_CACHE_CHILD", &root)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !root.join("ready").exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        root.join("ready").exists(),
        "child did not finish the artifact"
    );
    child.kill().unwrap();
    child.wait().unwrap();

    let (_, disposition) = cache
        .load_or_build_file(Path::new(&record.file_path))
        .unwrap();
    assert_eq!(disposition, CacheDisposition::Hit);
    fs::remove_dir_all(root).ok();
}

#[test]
fn compiler_evidence_cache_hits_invalidates_on_edit_and_rejects_tampering() {
    let (root, record, cache) = fixture("compiler-evidence");
    let method = &record.methods[0];
    let key = crate::semantic_method_join::method_context_key(
        &record.file_path,
        &method.name,
        method.start_line,
    );
    let mut contexts = std::collections::BTreeMap::new();
    contexts.insert(key, "visibility: private".to_string());
    let evidence = crate::semantic_method_join::CompilerMethodEvidence {
        contexts,
        references: Vec::new(),
        returned_callables: std::collections::BTreeSet::new(),
    };

    assert!(
        cache
            .load_compiler_evidence(&root, std::slice::from_ref(&record))
            .unwrap()
            .is_none()
    );
    cache
        .store_compiler_evidence(&root, std::slice::from_ref(&record), &evidence)
        .unwrap();
    let loaded = cache
        .load_compiler_evidence(&root, std::slice::from_ref(&record))
        .unwrap()
        .expect("expected cached compiler evidence hit");
    assert_eq!(loaded, evidence);

    // Editing source changes the fingerprint -> clean cache miss.
    let mut edited = record.clone();
    edited.source.push_str("\n// modified\n");
    assert!(
        cache
            .load_compiler_evidence(&root, std::slice::from_ref(&edited))
            .unwrap()
            .is_none()
    );

    // Tampering with the stored artifact fails closed with identity mismatch.
    let compiler_files = artifacts(&root.join("cache").join("compiler-evidence"));
    assert_eq!(compiler_files.len(), 1);
    let mut json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&compiler_files[0]).unwrap()).unwrap();
    json["evidence"]["returned_callables"] = serde_json::json!(["tampered"]);
    fs::write(&compiler_files[0], serde_json::to_vec(&json).unwrap()).unwrap();
    let err = cache
        .load_compiler_evidence(&root, std::slice::from_ref(&record))
        .unwrap_err();
    assert!(err.contains("identity mismatch"), "{err}");

    fs::remove_dir_all(root).ok();
}

#[test]
fn oversized_cache_artifact_skips_persistence_instead_of_failing_scan() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("cache/aa/oversized.json");
    let big = "x".repeat(512);
    write_json_artifact_bounded(&path, &big, 64, "test").unwrap();
    assert!(
        !path.exists(),
        "oversized artifact should be skipped cleanly without failing"
    );
}
