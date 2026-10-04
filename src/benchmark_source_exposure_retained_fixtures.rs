use super::super::super::source_exposure::synthetic_verified_base;
use super::super::super::source_exposure_observations::tests::{
    Fixture as ObservationFixture, fixture,
};
use super::super::super::{
    SourceExposureRetainedFileDescriptor, derive_source_exposure_observation_ledger,
    verify_source_exposure_observation_ledger,
};
use super::*;
use std::fs;

pub(super) struct Case {
    pub base: VerifiedSourceExposureBaseLedger,
    pub observations: VerifiedSourceExposureObservationLedger,
    pub fixture: ObservationFixture,
    pub catalog: SourceExposureRetainedFileCatalog,
    pub hash: String,
}

impl Case {
    pub fn new() -> Self {
        let base = synthetic_verified_base(
            super::super::super::history_v3_source_binding::tests::prior_identity_seal(),
        );
        Self::with_base(base)
    }

    pub fn with_base(base: VerifiedSourceExposureBaseLedger) -> Self {
        let fixture = fixture();
        let ledger =
            derive_source_exposure_observation_ledger(&base, &fixture.inputs(), None).unwrap();
        let observations =
            verify_source_exposure_observation_ledger(&base, &fixture.inputs(), None, &ledger)
                .unwrap();
        let catalog = SourceExposureRetainedFileCatalog {
            schema_version: 1,
            contract: CATALOG_CONTRACT.into(),
            observation_ledger_sha256: ledger.ledger_sha256,
            files: vec![SourceExposureRetainedFileDescriptor {
                observation_index: 1,
                retained_blob_index: 0,
                repository_path: "src/retained.rs".into(),
            }],
        };
        let mut case = Self {
            base,
            observations,
            fixture,
            catalog,
            hash: String::new(),
        };
        case.rewrite_catalog();
        case
    }

    pub fn inputs(&self) -> SourceExposureRetainedSourceInputs<'_> {
        SourceExposureRetainedSourceInputs {
            artifact_root: self.fixture.root.path(),
            file_catalog_artifact_path: "files.json",
            file_catalog_sha256: &self.hash,
        }
    }

    pub fn rewrite_catalog(&mut self) {
        let bytes = serde_json::to_vec(&self.catalog).unwrap();
        fs::write(self.fixture.root.path().join("files.json"), &bytes).unwrap();
        self.hash = sha256(&bytes);
    }

    pub fn replay_observations(&mut self) {
        self.fixture.rewrite();
        let ledger =
            derive_source_exposure_observation_ledger(&self.base, &self.fixture.inputs(), None)
                .unwrap();
        self.observations = verify_source_exposure_observation_ledger(
            &self.base,
            &self.fixture.inputs(),
            None,
            &ledger,
        )
        .unwrap();
        self.catalog.observation_ledger_sha256 = ledger.ledger_sha256;
        self.rewrite_catalog();
    }

    pub fn set_sources(&mut self, sources: &[(&str, &[u8])]) {
        self.fixture.records[1].retained_source_blobs.clear();
        self.catalog.files.clear();
        for (index, (repository_path, bytes)) in sources.iter().enumerate() {
            let artifact_path = format!("retained-{index}.data");
            fs::write(self.fixture.root.path().join(&artifact_path), bytes).unwrap();
            self.fixture.records[1]
                .retained_source_blobs
                .push(SourceExposureObservationArtifact {
                    artifact_path,
                    artifact_sha256: sha256(bytes),
                });
            self.catalog
                .files
                .push(SourceExposureRetainedFileDescriptor {
                    observation_index: 1,
                    retained_blob_index: index,
                    repository_path: (*repository_path).into(),
                });
        }
        self.replay_observations();
    }

    pub fn derive(&self) -> SourceExposureRetainedSourceIndex {
        derive_source_exposure_retained_index(&self.base, &self.observations, &self.inputs())
            .unwrap()
    }

    pub fn verify(&self, index: &SourceExposureRetainedSourceIndex) -> Result<(), String> {
        verify_source_exposure_retained_index(&self.base, &self.observations, &self.inputs(), index)
            .map(drop)
    }
}

pub(super) const SIX_SOURCES: [(&str, &[u8]); 6] = [
    ("lib.py", b"def check():\n    return 1\n"),
    ("lib.js", b"function check() { return 1; }\n"),
    ("lib.ts", b"function check(): number { return 1; }\n"),
    ("lib.rs", b"fn check() -> u32 { 1 }\n"),
    ("lib.go", b"package lib\nfunc check() int { return 1 }\n"),
    ("lib.kt", b"fun check(): Int { return 1 }\n"),
];

pub(super) fn rehash(index: &mut SourceExposureRetainedSourceIndex) {
    index.index_sha256.clear();
    index.index_sha256 = bounded_commit(index, MAX_INDEX_BYTES).unwrap();
}
