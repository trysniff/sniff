use super::*;
use crate::benchmark::release::source_exposure_output::encode_bounded;
use std::path::PathBuf;

#[test]
fn confined_original_paths_hashes_and_explicit_runtime_are_required() {
    let fixture = SourceFixture::new(SourceExposureGitObjectFormat::Sha1);
    for path in [
        "../catalog.json",
        "/catalog.json",
        "raw\\catalog.json",
        "CON",
        "missing.json",
    ] {
        let artifact = SourceExposureObservationArtifact {
            artifact_path: path.into(),
            artifact_sha256: fixture.artifact.artifact_sha256.clone(),
        };
        let mut inputs = fixture.inputs();
        inputs.catalog_artifact = &artifact;
        assert!(
            derive_source_exposure_candidate_source(
                &fixture.collection.protocol,
                &fixture.verified,
                &inputs
            )
            .is_err()
        );
    }
    let mut inputs = fixture.inputs();
    inputs.trusted_git_executable = Path::new("git");
    assert!(
        derive_source_exposure_candidate_source(
            &fixture.collection.protocol,
            &fixture.verified,
            &inputs
        )
        .is_err()
    );
    let mut inputs = fixture.inputs();
    inputs.scratch_root = Path::new("relative");
    assert!(
        derive_source_exposure_candidate_source(
            &fixture.collection.protocol,
            &fixture.verified,
            &inputs
        )
        .is_err()
    );
    let mut inputs = fixture.inputs();
    inputs.artifact_root = Path::new("relative");
    assert!(
        derive_source_exposure_candidate_source(
            &fixture.collection.protocol,
            &fixture.verified,
            &inputs
        )
        .is_err()
    );
}

#[test]
fn exact_byte_count_tree_and_digest_newline_bounds_never_truncate() {
    let root = tempfile::tempdir().unwrap();
    let artifact = fixtures::save(root.path(), "bytes", b"abc");
    assert_eq!(
        io::read_committed(root.path(), &artifact, 3).unwrap(),
        b"abc"
    );
    assert!(io::read_committed(root.path(), &artifact, 2).is_err());
    let mut remaining = 3;
    io::consume(&mut remaining, 3).unwrap();
    assert_eq!(remaining, 0);
    assert!(io::consume(&mut remaining, 1).is_err());
    let empty = fixtures::save(root.path(), "empty", &[]);
    assert!(
        io::read_committed(root.path(), &empty, 1)
            .unwrap()
            .is_empty()
    );
    let bytes = encode_bounded(&"value", 100).unwrap();
    assert!(bounded_commit(&"value", bytes.len() as u64 + 64).is_ok());
    assert!(bounded_commit(&"value", bytes.len() as u64 + 63).is_err());
    assert!(trees::parse_entries(b"100644 blob a\tvalue.rs").is_err());
    assert!(trees::parse_entries(b"100644 blob a\t../value.rs\0").is_err());
    assert!(trees::parse_entries(b"100644 blob a\tvalue.rs\0\0").is_err());
    let rows = b"100644 blob a\tvalue.rs\0".repeat(io::MAX_TREE_ENTRIES + 1);
    assert!(trees::parse_entries(&rows).is_err());
}

#[test]
fn raw_object_and_catalog_bounds_are_checked_before_native_import() {
    let mut fixture = SourceFixture::new(SourceExposureGitObjectFormat::Sha1);
    let object = fixture
        .catalog
        .objects
        .iter_mut()
        .find(|o| o.kind == SourceExposureGitObjectKind::Blob)
        .unwrap();
    let bytes = vec![b'x'; io::MAX_OBJECT as usize + 1];
    object.artifact = fixtures::save(fixture.collection.root.path(), "oversize-object", &bytes);
    fixture.reseal();
    assert!(fixture.derive().is_err());
    fixture.catalog.objects = vec![fixture.catalog.objects[0].clone(); io::MAX_OBJECT_COUNT + 1];
    let git = runtime::GitStore::new(
        &fixture.git,
        fixture.scratch.path(),
        fixture.catalog.object_format,
    )
    .unwrap();
    assert!(objects::import(&git, fixture.collection.root.path(), &fixture.catalog).is_err());
    let bytes = vec![b'x'; io::MAX_CATALOG as usize + 1];
    fixture.artifact = fixtures::save(fixture.collection.root.path(), "catalog.json", &bytes);
    assert!(fixture.derive().is_err());
}

#[test]
fn invalid_source_has_no_empty_census_fallback_and_methodless_is_not_clean() {
    for bytes in [b"\xff".as_slice(), b"package value\nfunc {\n".as_slice()] {
        let fixture = SourceFixture::with_source(bytes);
        assert!(fixture.derive().is_err());
    }
    let fixture = SourceFixture::with_source(b"package value\n");
    let audit = fixture.derive().unwrap();
    assert!(
        audit
            .files
            .iter()
            .filter(|file| file.repository_path.ends_with(".go"))
            .all(|file| file.methods.is_empty())
    );
    assert!(!audit.candidate_admission_issued && !audit.publication_qualified);
}

#[test]
fn source_gitlinks_are_explicitly_unsupported_not_hidden_dependencies() {
    let fixture = SourceFixture::with_mode(SourceExposureGitObjectFormat::Sha1, "160000", false);
    assert!(fixture.derive().unwrap_err().contains("symlink/gitlink"));
}

#[test]
fn inherited_git_environment_cannot_redirect_native_replay() {
    let exe = std::env::current_exe().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("hostile.config");
    fs::write(
        &config,
        b"[diff]\n external = invalid-external-program\n[core]\n autocrlf = true\n",
    )
    .unwrap();
    let mut command = std::process::Command::new(exe);
    command.arg("benchmark::release::source_exposure_source::tests::boundaries::native_environment_child_probe")
        .args(["--exact", "--nocapture"])
        .env("SNIFF_SOURCE_ENV_CHILD", "1")
        .env("GIT_CONFIG_GLOBAL", &config)
        .env("GIT_DIR", directory.path().join("missing.git"))
        .env("GIT_EXEC_PATH", directory.path().join("missing-programs"))
        .env("GIT_INDEX_FILE", directory.path().join("poison-index"))
        .env("GIT_OBJECT_DIRECTORY", directory.path().join("poison-objects"));
    let output = crate::bounded_process::run_with_output_limit(
        &mut command,
        std::time::Duration::from_secs(600),
        65536,
    )
    .unwrap();
    assert!(!output.timed_out && !output.stdout_truncated && !output.stderr_truncated);
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!directory.path().join("poison-index").exists());
    assert!(!directory.path().join("poison-objects").exists());
}

#[test]
fn native_environment_child_probe() {
    let git = fixtures::trusted_git();
    if std::env::var_os("SNIFF_SOURCE_ENV_CHILD").is_some() {
        let fixture = SourceFixture::new(SourceExposureGitObjectFormat::Sha1);
        assert!(fixture.derive().is_ok());
    } else {
        let scratch = tempfile::tempdir().unwrap();
        assert!(
            runtime::GitStore::new(&git, scratch.path(), SourceExposureGitObjectFormat::Sha1)
                .is_ok()
        );
    }
    assert!(git.is_absolute());
    assert!(!PathBuf::from("git").is_absolute());
}
