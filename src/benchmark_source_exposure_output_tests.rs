use super::*;
use std::fs;

#[test]
fn exact_bound_includes_newline_and_failure_creates_nothing() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("saved.json");
    let value = serde_json::json!({"value": 42});
    let mut expected = serde_json::to_vec(&value).unwrap();
    expected.push(b'\n');
    assert!(write_compact_json_new(&path, &value, expected.len() as u64 - 1).is_err());
    assert!(!path.exists());
    write_compact_json_new(&path, &value, expected.len() as u64).unwrap();
    assert_eq!(fs::read(&path).unwrap(), expected);
    assert!(write_compact_json_new(&path, &value, 100).is_err());
    assert_eq!(fs::read(&path).unwrap(), expected);
}

#[test]
fn serialization_failure_creates_nothing() {
    struct Invalid;
    impl Serialize for Invalid {
        fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("synthetic serialization failure"))
        }
    }
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("saved.json");
    assert!(write_compact_json_new(&path, &Invalid, 100).is_err());
    assert!(!path.exists());
}

#[test]
fn parent_retarget_attempt_cannot_redirect_creation() {
    let root = tempfile::tempdir().unwrap();
    let parent = root.path().join("parent");
    let original = root.path().join("original");
    fs::create_dir(&parent).unwrap();
    let result = write_with_hooks(
        &parent.join("saved.json"),
        &42,
        100,
        || {
            #[cfg(unix)]
            {
                fs::rename(&parent, &original).unwrap();
                fs::create_dir(&parent).unwrap();
            }
            #[cfg(windows)]
            {
                // Require native rename denial, rather than pretending the
                // Unix replacement race ran on a pinned Windows directory.
                assert_eq!(
                    fs::rename(&parent, &original).unwrap_err().raw_os_error(),
                    Some(32)
                );
            }
            Ok(())
        },
        || Ok(()),
    );
    #[cfg(unix)]
    {
        assert!(result.is_err());
        assert!(!parent.join("saved.json").exists());
    }
    #[cfg(windows)]
    {
        result.unwrap();
        assert_eq!(fs::read(parent.join("saved.json")).unwrap(), b"42\n");
    }
    assert!(!original.join("saved.json").exists());
}

#[test]
fn failure_does_not_delete_replacement_or_owned_partial_output() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("saved.json");
    let original = root.path().join("original.json");
    let result = write_with_hooks(
        &path,
        &42,
        100,
        || Ok(()),
        || {
            fs::rename(&path, &original).unwrap();
            fs::write(&path, b"third-party replacement").unwrap();
            Err("synthetic persistence failure".to_string())
        },
    );
    assert!(result.is_err());
    assert_eq!(fs::read(&path).unwrap(), b"third-party replacement");
    assert!(original.exists());
    let partial = root.path().join("partial.json");
    assert!(
        write_with_hooks(
            &partial,
            &42,
            100,
            || Ok(()),
            || Err("injected failure".into())
        )
        .is_err()
    );
    assert!(partial.exists());
}

#[test]
fn successful_write_requires_original_parent_and_output_binding() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("saved.json");
    let result = write_with_hooks(
        &path,
        &42,
        100,
        || Ok(()),
        || {
            fs::rename(&path, root.path().join("original.json")).unwrap();
            fs::write(&path, b"42\n").unwrap();
            Ok(())
        },
    );
    assert!(result.is_err());
    assert_eq!(fs::read(&path).unwrap(), b"42\n");
    assert_eq!(
        fs::read(root.path().join("original.json")).unwrap(),
        b"42\n"
    );
}

#[test]
fn portable_paths_reject_ambiguous_aliases_and_streams() {
    for path in [
        "",
        "../x",
        "/x",
        "./x",
        "a//x",
        "a/../x",
        "a\\x",
        "C:/x",
        "x:stream",
        "x.",
        "x ",
        "x\0",
        "a?.json",
        "a*.json",
        "a<.json",
        "a>.json",
        "a\".json",
        "a|.json",
        "NUL.txt",
        "dir/cOn.json",
        "COM1.log",
        "lpt9.txt",
        "AUX",
        "PRN .json",
    ] {
        assert!(require_portable_relative_path(path).is_err(), "{path:?}");
    }
    require_portable_relative_path("receipts/transfer-0.log").unwrap();
}

#[test]
fn replacement_stream_or_directory_is_rejected_without_blocking() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("saved.json");
    let original = root.path().join("original.json");
    let result = write_with_hooks(
        &path,
        &42,
        100,
        || Ok(()),
        || {
            fs::rename(&path, &original).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStrExt;
                let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
                // This is a fresh, owned temporary path. No writer opens the FIFO.
                assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
            }
            #[cfg(windows)]
            fs::create_dir(&path).unwrap();
            Ok(())
        },
    );
    assert!(result.is_err());
    assert_eq!(fs::read(&original).unwrap(), b"42\n");
    assert!(path.exists());
}

#[test]
fn parent_retarget_after_creation_cannot_redirect_output() {
    let root = tempfile::tempdir().unwrap();
    let parent = root.path().join("parent");
    let original = root.path().join("original");
    fs::create_dir(&parent).unwrap();
    let result = write_with_hooks(
        &parent.join("saved.json"),
        &42,
        100,
        || Ok(()),
        || {
            #[cfg(unix)]
            {
                fs::rename(&parent, &original).unwrap();
                fs::create_dir(&parent).unwrap();
                fs::write(parent.join("saved.json"), b"third-party replacement").unwrap();
            }
            #[cfg(windows)]
            assert_eq!(
                fs::rename(&parent, &original).unwrap_err().raw_os_error(),
                Some(32)
            );
            Ok(())
        },
    );
    #[cfg(unix)]
    {
        assert!(result.is_err());
        assert_eq!(
            fs::read(parent.join("saved.json")).unwrap(),
            b"third-party replacement"
        );
        assert_eq!(fs::read(original.join("saved.json")).unwrap(), b"42\n");
    }
    #[cfg(windows)]
    {
        result.unwrap();
        assert_eq!(fs::read(parent.join("saved.json")).unwrap(), b"42\n");
        assert!(!original.exists());
    }
}

#[test]
fn existing_and_dangling_output_symlinks_are_never_followed_or_removed() {
    let root = tempfile::tempdir().unwrap();
    for exists in [false, true] {
        let path = root.path().join(format!("link-{exists}.json"));
        let target = root.path().join(format!("target-{exists}.json"));
        if exists {
            fs::write(&target, b"unchanged").unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &path).unwrap();
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&target, &path).unwrap();
        assert!(write_compact_json_new(&path, &42, 100).is_err());
        assert!(
            fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        if exists {
            assert_eq!(fs::read(&target).unwrap(), b"unchanged");
        } else {
            assert!(!target.exists());
        }
    }
}
