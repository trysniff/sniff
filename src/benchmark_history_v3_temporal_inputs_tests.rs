use super::*;
use std::fs;

const FIXTURES: [&[u8]; 4] = [
    include_bytes!("../sniffbench/non-blind-v1-selection-policy.json"),
    include_bytes!("../sniffbench/historical-v2-prior-exclusions.json"),
    include_bytes!("../sniffbench/historical-v3-blind-prior-identities-response.json"),
    include_bytes!("../sniffbench/historical-v3-small-prior-identities-response.json"),
];

#[test]
fn requires_explicit_original_bytes_without_packaged_or_ambient_fallback() {
    let maximum = FIXTURES
        .iter()
        .map(|bytes| bytes.len() as u64)
        .max()
        .unwrap();
    let expected = FIXTURES.map(Vec::from);
    assert_eq!(
        read(Path::new(env!("CARGO_MANIFEST_DIR")), maximum).unwrap(),
        expected
    );
    assert!(read(Path::new("."), maximum).is_err());
    let directory = tempfile::tempdir().unwrap();
    assert!(read(directory.path(), maximum).is_err());
    fs::create_dir(directory.path().join("sniffbench")).unwrap();
    for ((path, _), bytes) in ORIGINALS.iter().zip(FIXTURES) {
        fs::write(directory.path().join(path), bytes).unwrap();
    }
    assert_eq!(read(directory.path(), maximum).unwrap(), expected);
    assert!(read(directory.path(), maximum - 1).is_err());
    assert!(read(directory.path(), 0).is_err());
    for ((relative, _), bytes) in ORIGINALS.iter().zip(FIXTURES) {
        let path = directory.path().join(relative);
        fs::remove_file(&path).unwrap();
        assert!(
            read(directory.path(), maximum).is_err(),
            "missing {relative}"
        );
        fs::create_dir(&path).unwrap();
        assert!(
            read(directory.path(), maximum).is_err(),
            "directory {relative}"
        );
        fs::remove_dir(&path).unwrap();
        fs::write(&path, b"{}").unwrap();
        assert!(
            read(directory.path(), maximum)
                .unwrap_err()
                .contains("bytes changed")
        );
        fs::write(&path, bytes).unwrap();
        assert_eq!(read(directory.path(), maximum).unwrap(), expected);
    }
    let path = directory.path().join(ORIGINALS[0].0);
    fs::remove_file(&path).unwrap();
    let target = directory.path().join("same-original-bytes");
    fs::write(&target, FIXTURES[0]).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, &path).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(&target, &path).unwrap();
    assert!(read(directory.path(), maximum).is_err());
}
