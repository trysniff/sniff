use super::*;
use crate::benchmark::release::source_exposure_known_ids::tests::{
    coverage_fixture, pipeline_with_recorded,
};
use crate::benchmark::release::source_exposure_retained_sources::tests::fixtures::Case;
use crate::benchmark::release::source_exposure_source::fixtures::SourceFixture;

pub(super) struct Fixture {
    pub(super) retained: Case,
    pub(super) prior: VerifiedSourceExposureRetainedSourceIndex,
    pub(super) source: SourceFixture,
    pub(super) candidate: VerifiedSourceExposureCandidateSource,
}

impl Fixture {
    pub(super) fn new(format: SourceExposureGitObjectFormat, sources: &[(&str, &[u8])]) -> Self {
        Self::with_occurrences(format, sources, false)
    }

    pub(super) fn with_occurrences(
        format: SourceExposureGitObjectFormat,
        sources: &[(&str, &[u8])],
        repeat: bool,
    ) -> Self {
        let (base, coverage) = coverage_fixture();
        let mut retained = Case::with_base(base);
        if sources.is_empty() {
            retained.fixture.records[1].retained_source_state =
                SourceExposureRetainedSourceState::Unavailable;
        }
        retained.set_sources(sources);
        if repeat {
            retained.fixture.records[0].retained_source_blobs =
                retained.fixture.records[1].retained_source_blobs.clone();
            retained.fixture.records[0].retained_source_state =
                SourceExposureRetainedSourceState::Available;
            let mut earlier = retained.catalog.files.clone();
            for file in &mut earlier {
                file.observation_index = 0;
            }
            earlier.extend(retained.catalog.files.clone());
            retained.catalog.files = earlier;
            retained.replay_observations();
        }
        let saved = retained.derive();
        let prior = verify_source_exposure_retained_index(
            &retained.base,
            &retained.observations,
            &retained.inputs(),
            &saved,
        )
        .unwrap();
        let pipeline = pipeline_with_recorded(&retained.base, &retained.fixture);
        assert_eq!(
            pipeline.observations.ledger(),
            retained.observations.ledger()
        );
        let ledger = derive_source_exposure_known_ids(&retained.base, &coverage).unwrap();
        let known = verify_source_exposure_known_ids(&retained.base, &coverage, &ledger).unwrap();
        let audit = bind_source_exposure_known_id_candidates(
            &pipeline.protocol,
            &retained.base,
            &pipeline.observations,
            &coverage,
            &known,
            &pipeline.frames,
        )
        .unwrap();
        let known = verify_source_exposure_known_id_candidates(
            &pipeline.protocol,
            &retained.base,
            &pipeline.observations,
            &coverage,
            &known,
            &pipeline.frames,
            &audit,
        )
        .unwrap();
        let source =
            SourceFixture::with_pipeline(format, (pipeline.protocol, pipeline.frames, known));
        let candidate = source.verify(&source.derive().unwrap()).unwrap();
        Self {
            retained,
            prior,
            source,
            candidate,
        }
    }

    pub(super) fn derive(&self) -> SourceExposureRetainedOverlapAudit {
        derive_source_exposure_retained_overlap(
            &self.source.collection.protocol,
            &self.candidate,
            &self.prior,
        )
        .unwrap()
    }

    pub(super) fn verify(
        &self,
        saved: &SourceExposureRetainedOverlapAudit,
    ) -> Result<VerifiedSourceExposureRetainedOverlap, String> {
        verify_source_exposure_retained_overlap(
            &self.source.collection.protocol,
            &self.candidate,
            &self.prior,
            saved,
        )
    }
}

pub(super) const SOURCES: [(&str, &[u8]); 6] = [
    (
        "renamed/value.go",
        b"package value\nfunc Value() int { return 1 }\n",
    ),
    ("renamed/value.js", b"function value() { return 1; }\n"),
    ("renamed/value.kt", b"fun value(): Int { return 1 }\n"),
    ("renamed/value.py", b"def value():\n    return 1\n"),
    ("renamed/value.rs", b"fn value() -> i32 { 1 }\n"),
    (
        "renamed/value.ts",
        b"function value(): number { return 1; }\n",
    ),
];

pub(super) fn rehash(audit: &mut SourceExposureRetainedOverlapAudit) {
    audit.audit_sha256.clear();
    audit.audit_sha256 =
        super::super::bounded_commit(audit, super::super::MAX_AUDIT_BYTES).unwrap();
}
