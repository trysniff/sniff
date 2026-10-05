use super::*;
use crate::benchmark::release::source_exposure_collection_fixtures::Fixture;
use crate::benchmark::release::{
    HistoricalV3Protocol, SourceExposureGitObjectFormat, SourceExposureGitObjectKind,
    SourceExposureRawGitObject, SourceExposureRevisionKind, SourceExposureRevisionSnapshot,
    VerifiedSourceExposureCandidateFrames, VerifiedSourceExposureKnownIdCandidates,
};
use std::fs;
use std::path::PathBuf;

pub(crate) struct SourceFixture {
    pub(crate) collection: Fixture,
    pub(crate) verified: VerifiedSourceExposureCandidateCollection,
    pub(crate) scratch: tempfile::TempDir,
    pub(crate) git: PathBuf,
    pub(crate) catalog: SourceExposureGitObjectCatalog,
    pub(crate) artifact: SourceExposureObservationArtifact,
}

pub(crate) fn trusted_git() -> PathBuf {
    let path = PathBuf::from(
        std::env::var_os("SNIFF_SOURCE_TEST_GIT_PATH")
            .expect("native source fixtures require explicit SNIFF_SOURCE_TEST_GIT_PATH"),
    );
    assert!(
        path.is_absolute(),
        "fixture Git must be explicitly absolute"
    );
    path
}

impl SourceFixture {
    pub(crate) fn new(format: SourceExposureGitObjectFormat) -> Self {
        Self::with_mode(format, "100644", false)
    }

    pub(crate) fn with_mode(
        format: SourceExposureGitObjectFormat,
        mode: &str,
        empty: bool,
    ) -> Self {
        Self::build(format, mode, empty, None, None, None)
    }

    pub(crate) fn with_source(bytes: &[u8]) -> Self {
        Self::build(
            SourceExposureGitObjectFormat::Sha1,
            "100644",
            false,
            Some(bytes),
            None,
            None,
        )
    }

    pub(crate) fn with_pipeline(
        format: SourceExposureGitObjectFormat,
        pipeline: (
            HistoricalV3Protocol,
            VerifiedSourceExposureCandidateFrames,
            VerifiedSourceExposureKnownIdCandidates,
        ),
    ) -> Self {
        Self::build(format, "100644", false, None, Some(pipeline), None)
    }

    pub(crate) fn with_extra(path: &str, mode: &str, bytes: &[u8]) -> Self {
        Self::build(
            SourceExposureGitObjectFormat::Sha1,
            "100644",
            false,
            None,
            None,
            Some((path, mode, bytes)),
        )
    }

    pub(crate) fn with_mode_and_source(mode: &str, bytes: &[u8]) -> Self {
        Self::build(
            SourceExposureGitObjectFormat::Sha1,
            mode,
            false,
            Some(bytes),
            None,
            None,
        )
    }

    fn build(
        format: SourceExposureGitObjectFormat,
        mode: &str,
        empty: bool,
        override_go: Option<&[u8]>,
        pipeline: Option<(
            HistoricalV3Protocol,
            VerifiedSourceExposureCandidateFrames,
            VerifiedSourceExposureKnownIdCandidates,
        )>,
        extra: Option<(&str, &str, &[u8])>,
    ) -> Self {
        let scratch = tempfile::tempdir().unwrap();
        let git = trusted_git();
        let store = runtime::GitStore::new(&git, scratch.path(), format).unwrap();
        let mut sources: Vec<(&str, &[u8])> = vec![
            (
                "src/value.go",
                b"package value\nfunc Value() int { return 1 }\n",
            ),
            ("src/value.js", b"function value() { return 1; }\n"),
            ("src/value.kt", b"fun value(): Int { return 1 }\n"),
            ("src/value.py", b"def value():\n    return 1\n"),
            ("src/value.rs", b"fn value() -> i32 { 1 }\n"),
            ("src/value.ts", b"function value(): number { return 1; }\n"),
            ("note.dat", b"\0\x01"),
        ];
        if let Some((path, _, bytes)) = extra {
            sources.push((path, bytes));
        }
        for (path, mut source) in sources {
            if path.ends_with(".go")
                && let Some(bytes) = override_go
            {
                source = bytes;
            }
            let file_mode =
                if let Some((extra_path, extra_mode, _)) = extra.filter(|entry| entry.0 == path) {
                    assert_eq!(extra_path, path);
                    extra_mode
                } else if path.ends_with(".go") {
                    mode
                } else {
                    "100644"
                };
            let oid = if file_mode == "160000" {
                let tree = text(
                    store
                        .run(
                            &["hash-object", "-w", "-t", "tree", "--stdin", "--no-filters"],
                            &[],
                            65536,
                        )
                        .unwrap(),
                );
                commit(&store, &tree, None)
            } else {
                text(
                    store
                        .run(
                            &["hash-object", "-w", "-t", "blob", "--stdin", "--no-filters"],
                            source,
                            65536,
                        )
                        .unwrap(),
                )
            };
            store
                .run(
                    &[
                        "update-index",
                        "--add",
                        "--cacheinfo",
                        &format!("{file_mode},{oid},{path}"),
                    ],
                    &[],
                    65536,
                )
                .unwrap();
        }
        let base_tree = text(store.run(&["write-tree"], &[], 65536).unwrap());
        let base = commit(&store, &base_tree, None);
        if !empty {
            let oid = text(
                store
                    .run(
                        &["hash-object", "-w", "--stdin", "--no-filters"],
                        b"\0\x02",
                        65536,
                    )
                    .unwrap(),
            );
            store
                .run(
                    &[
                        "update-index",
                        "--cacheinfo",
                        &format!("100644,{oid},note.dat"),
                    ],
                    &[],
                    65536,
                )
                .unwrap();
        }
        let head_tree = text(store.run(&["write-tree"], &[], 65536).unwrap());
        let head = commit(&store, &head_tree, Some(&base));
        let collection = match pipeline {
            Some(pipeline) => Fixture::with_pipeline(&base, &head, &head, pipeline),
            None => Fixture::with_revisions(&base, &head, &head),
        };
        let verified = collection.verify(&collection.derive().unwrap()).unwrap();
        let task = &verified.audit().manifest.stream_task.candidates[0];
        let mut oids = text(
            store
                .run(
                    &["rev-list", "--objects", "--no-object-names", &base, &head],
                    &[],
                    io::MAX_TREE,
                )
                .unwrap(),
        )
        .lines()
        .map(String::from)
        .collect::<Vec<_>>();
        oids.sort();
        oids.dedup();
        fs::create_dir(collection.root.path().join("raw")).unwrap();
        let objects = oids
            .into_iter()
            .enumerate()
            .map(|(index, oid)| {
                let kind_name = text(store.run(&["cat-file", "-t", &oid], &[], 65536).unwrap());
                let kind = match kind_name.as_str() {
                    "commit" => SourceExposureGitObjectKind::Commit,
                    "tree" => SourceExposureGitObjectKind::Tree,
                    "blob" => SourceExposureGitObjectKind::Blob,
                    _ => panic!("unexpected fixture object kind"),
                };
                let bytes = store
                    .run(
                        &["cat-file", &kind_name, &oid],
                        &[],
                        io::MAX_OBJECT as usize,
                    )
                    .unwrap();
                let artifact = save(collection.root.path(), &format!("raw/{index:06}"), &bytes);
                SourceExposureRawGitObject {
                    kind,
                    oid,
                    artifact,
                }
            })
            .collect();
        let snapshots = [
            (SourceExposureRevisionKind::Base, &base, &base_tree),
            (SourceExposureRevisionKind::Head, &head, &head_tree),
            (SourceExposureRevisionKind::Merge, &head, &head_tree),
        ]
        .into_iter()
        .map(
            |(revision, commit_oid, tree_oid)| SourceExposureRevisionSnapshot {
                revision,
                commit_oid: commit_oid.clone(),
                tree_oid: tree_oid.clone(),
                entries: trees::entries(&store, commit_oid).unwrap(),
            },
        )
        .collect();
        fs::remove_file(store.path().join("index")).unwrap();
        let patch = store.diff(&base, &head).unwrap();
        let original_patch = save(collection.root.path(), "patch.diff", &patch);
        let catalog = SourceExposureGitObjectCatalog {
            schema_version: 1,
            contract: super::CATALOG_CONTRACT.into(),
            collection_audit_sha256: verified.audit().audit_sha256.clone(),
            stream_rank: task.stream_rank,
            rank_sha256: task.rank_sha256.clone(),
            identity: task.identity.clone(),
            object_format: format,
            merge_parents: vec![base],
            snapshots,
            objects,
            original_patch,
        };
        let artifact = save(
            collection.root.path(),
            "catalog.json",
            &serde_json::to_vec(&catalog).unwrap(),
        );
        Self {
            collection,
            verified,
            scratch,
            git,
            catalog,
            artifact,
        }
    }

    pub(crate) fn reseal(&mut self) {
        self.artifact = save(
            self.collection.root.path(),
            "catalog.json",
            &serde_json::to_vec(&self.catalog).unwrap(),
        );
    }

    pub(crate) fn inputs(&self) -> SourceExposureCandidateSourceInputs<'_> {
        SourceExposureCandidateSourceInputs {
            artifact_root: self.collection.root.path(),
            catalog_artifact: &self.artifact,
            trusted_git_executable: &self.git,
            scratch_root: self.scratch.path(),
        }
    }

    pub(crate) fn derive(&self) -> Result<SourceExposureCandidateSourceAudit, String> {
        derive_source_exposure_candidate_source(
            &self.collection.protocol,
            &self.verified,
            &self.inputs(),
        )
    }

    pub(crate) fn verify(
        &self,
        saved: &SourceExposureCandidateSourceAudit,
    ) -> Result<VerifiedSourceExposureCandidateSource, String> {
        verify_source_exposure_candidate_source(
            &self.collection.protocol,
            &self.verified,
            &self.inputs(),
            saved,
        )
    }
}

fn commit(store: &runtime::GitStore, tree: &str, parent: Option<&str>) -> String {
    let mut command = store.repository_command();
    command
        .arg("-c")
        .arg("user.name=Synthetic Fixture")
        .arg("-c")
        .arg("user.email=fixture@example.invalid")
        .env("GIT_AUTHOR_DATE", "2026-08-08T00:00:00Z")
        .env("GIT_COMMITTER_DATE", "2026-08-08T00:00:00Z")
        .arg("commit-tree")
        .arg(tree);
    if let Some(parent) = parent {
        command.arg("-p").arg(parent);
    }
    text(
        store
            .execute(
                &mut command,
                b"Provider-free synthetic source fixture\n",
                65536,
            )
            .unwrap(),
    )
}

fn text(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes)
        .unwrap()
        .trim_end_matches('\n')
        .into()
}

pub(crate) fn save(root: &Path, path: &str, bytes: &[u8]) -> SourceExposureObservationArtifact {
    fs::write(root.join(path), bytes).unwrap();
    SourceExposureObservationArtifact {
        artifact_path: path.into(),
        artifact_sha256: io::sha256(bytes),
    }
}
