use super::*;
use std::fs;

#[test]
fn unsafe_missing_and_oversized_pages_have_no_reader_fallback() {
    let root = tempfile::tempdir().unwrap();
    let mut reader = PageReader::new(root.path()).unwrap();
    for hash in ["../elsewhere", "A", &"F".repeat(64), &"f".repeat(64)] {
        assert!(reader.read(hash).is_err());
    }
    assert!(PageReader::new(Path::new("relative")).is_err());
    fs::create_dir(root.path().join("pages")).unwrap();
    let path = root.path().join(format!("pages/{}.json", "f".repeat(64)));
    let file = fs::File::create(&path).unwrap();
    file.set_len(MAX_PAGE_BYTES + 1).unwrap();
    assert!(reader.read(&"f".repeat(64)).is_err());
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(reader.read(&"f".repeat(64)).is_err());
}

#[test]
fn count_and_aggregate_budgets_fail_before_reading_or_truncation() {
    let root = tempfile::tempdir().unwrap();
    let mut reader = PageReader::new(root.path()).unwrap();
    reader.remaining = 0;
    assert!(reader.read(&"f".repeat(64)).unwrap_err().contains("budget"));
    reader.remaining = MAX_REPLAY_BYTES;
    reader.pages.resize(
        MAX_PAGE_READS,
        SourceExposureCollectionPage {
            artifact_path: String::new(),
            artifact_sha256: String::new(),
            artifact_bytes: 0,
            request_sha256: String::new(),
            response_sha256: String::new(),
            checkpoint_sha256: String::new(),
        },
    );
    assert!(reader.read(&"f".repeat(64)).unwrap_err().contains("budget"));
    assert_eq!(reader.pages.len(), MAX_PAGE_READS);
}
