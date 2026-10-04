use super::*;
use crate::benchmark::release::{
    FrozenSourceExposureInputs, HistoricalV3PriorTemporalCoverageInputs, HistoricalV3Protocol,
    VerifiedSourceExposureCandidateFrames, VerifiedSourceExposureObservationLedger,
    bind_source_exposure_candidate_frames, derive_frozen_source_exposure_ledger,
    derive_source_exposure_observation_ledger, prepare_source_exposure_protocol,
    seal_historical_v3_protocol, verify_frozen_source_exposure_ledger,
    verify_source_exposure_candidate_frames, verify_source_exposure_observation_ledger,
};

pub(crate) fn fixture() -> (
    VerifiedSourceExposureBaseLedger,
    VerifiedHistoricalV3PriorTemporalCoverage,
) {
    let (seal, coverage) =
        crate::benchmark::release::history_v3_temporal_coverage::tests::synthetic_coverage_fixture(
        );
    (
        crate::benchmark::release::source_exposure::synthetic_verified_base(seal),
        coverage,
    )
}

pub(crate) struct Pipeline {
    pub(crate) protocol: HistoricalV3Protocol,
    pub(crate) observations: VerifiedSourceExposureObservationLedger,
    pub(crate) frames: VerifiedSourceExposureCandidateFrames,
}

pub(super) fn pipeline(base: &VerifiedSourceExposureBaseLedger) -> Pipeline {
    let recorded = crate::benchmark::release::source_exposure_observations::tests::fixture();
    pipeline_with_recorded(base, &recorded)
}

pub(crate) fn pipeline_with_recorded(
    base: &VerifiedSourceExposureBaseLedger,
    recorded: &crate::benchmark::release::source_exposure_observations::tests::Fixture,
) -> Pipeline {
    let (root, manifest, _, mut inherited) =
        crate::benchmark::release::history_v3_census_v2_binding::tests::fixture();
    inherited.prior_benchmark_identity_seal_sha256 = base.ledger().prior_seal_sha256.clone();
    let inherited = seal_historical_v3_protocol(inherited).unwrap();
    let ledger = derive_source_exposure_observation_ledger(base, &recorded.inputs(), None).unwrap();
    let observations =
        verify_source_exposure_observation_ledger(base, &recorded.inputs(), None, &ledger).unwrap();
    let protocol = prepare_source_exposure_protocol(
        &inherited,
        base,
        &ledger.ledger_sha256,
        "synthetic-known-id-census-v10",
    )
    .unwrap();
    let artifact = crate::benchmark::release::HistoricalV3PublicIdCensusV2Artifact {
        manifest: &manifest,
        artifact_root: root.path(),
    };
    let audit =
        bind_source_exposure_candidate_frames(&protocol, base, &observations, &artifact).unwrap();
    let frames =
        verify_source_exposure_candidate_frames(&protocol, base, &observations, &artifact, &audit)
            .unwrap();
    Pipeline {
        protocol,
        observations,
        frames,
    }
}

pub(crate) fn exercise_real_coverage(
    inputs: &HistoricalV3PriorTemporalCoverageInputs<'_>,
    coverage: &VerifiedHistoricalV3PriorTemporalCoverage,
) {
    let pilots =
        std::env::var_os("SNIFF_PILOT_ASSIGNMENTS_PATH").expect("pinned pilot assignments");
    let frozen = FrozenSourceExposureInputs {
        artifact_root: inputs.artifact_root,
        frame: inputs.frame,
        exclusions: inputs.exclusions,
        selection: inputs.selection,
        pilot_assignments: Path::new(&pilots),
    };
    let ledger = derive_frozen_source_exposure_ledger(&frozen).unwrap();
    let base = verify_frozen_source_exposure_ledger(&frozen, &ledger).unwrap();
    let derived = derive_source_exposure_known_ids(&base, coverage).unwrap();
    assert_eq!(derived.obligations.len(), 1879);
    assert_eq!(derived.unresolved_original_entity_indices.len(), 1200);
    assert_eq!(derived.replayed_without_repository_id_indices.len(), 664);
    assert_eq!(
        derived
            .known_repository_ids
            .iter()
            .map(|row| row.coverage_obligation_indices.len())
            .sum::<usize>(),
        15
    );
    assert_eq!(derived.excluded_repositories.len(), 1279);
    assert_eq!(derived.excluded_pilot_method_ids.len(), 6);
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("known-ids.json");
    write_source_exposure_known_ids_new(&path, &derived).unwrap();
    let saved = read_source_exposure_known_ids(&path).unwrap();
    let known = verify_source_exposure_known_ids(&base, coverage, &saved).unwrap();
    // Real prior replay, explicitly synthetic current census/observation inputs.
    let pipeline = pipeline(&base);
    let audit = bind(&base, coverage, &known, &pipeline).unwrap();
    let path = root.path().join("known-id-candidates.json");
    crate::benchmark::release::write_source_exposure_known_id_candidates_new(&path, &audit)
        .unwrap();
    let saved = crate::benchmark::release::read_source_exposure_known_id_candidates(&path).unwrap();
    let verified = verify(&base, coverage, &known, &pipeline, &saved).unwrap();
    assert_eq!(verified.audit().frames.len(), 6);
    assert!(!verified.audit().candidate_admission_issued);
    assert!(!verified.audit().publication_qualified);
    for method in &base.ledger().excluded_pilot_method_ids {
        assert!(verified.audit().excluded_method_ids.contains(method));
    }
}

pub(super) fn bind(
    base: &VerifiedSourceExposureBaseLedger,
    coverage: &VerifiedHistoricalV3PriorTemporalCoverage,
    known: &VerifiedSourceExposureKnownIds,
    pipeline: &Pipeline,
) -> Result<crate::benchmark::release::SourceExposureKnownIdCandidateAudit, String> {
    crate::benchmark::release::bind_source_exposure_known_id_candidates(
        &pipeline.protocol,
        base,
        &pipeline.observations,
        coverage,
        known,
        &pipeline.frames,
    )
}

pub(super) fn verify(
    base: &VerifiedSourceExposureBaseLedger,
    coverage: &VerifiedHistoricalV3PriorTemporalCoverage,
    known: &VerifiedSourceExposureKnownIds,
    pipeline: &Pipeline,
    saved: &crate::benchmark::release::SourceExposureKnownIdCandidateAudit,
) -> Result<crate::benchmark::release::VerifiedSourceExposureKnownIdCandidates, String> {
    crate::benchmark::release::verify_source_exposure_known_id_candidates(
        &pipeline.protocol,
        base,
        &pipeline.observations,
        coverage,
        known,
        &pipeline.frames,
        saved,
    )
}
