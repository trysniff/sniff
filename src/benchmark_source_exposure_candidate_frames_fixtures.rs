use super::*;
use crate::benchmark::release::source_exposure_observations::tests as observation_fixtures;
use crate::benchmark::release::{
    HistoricalV3PriorArtifactBinding, PublicIdCensusExchange, PublicIdCensusRequest,
    PublicIdCensusV2Manifest, derive_source_exposure_observation_ledger,
    prepare_historical_v3_prior_identity_seal, prepare_public_id_census_v2_manifest,
    prepare_source_exposure_protocol, replay_public_id_census_v2, seal_historical_v3_protocol,
    verify_source_exposure_observation_ledger,
};
use std::collections::BTreeMap;
use std::fs;

pub(super) struct Fixture {
    pub(super) root: tempfile::TempDir,
    pub(super) manifest: PublicIdCensusV2Manifest,
    pub(super) base: VerifiedSourceExposureBaseLedger,
    pub(super) observations: VerifiedSourceExposureObservationLedger,
    pub(super) inherited: HistoricalV3Protocol,
    pub(super) protocol: HistoricalV3Protocol,
    pub(super) observed_inputs: observation_fixtures::Fixture,
}

impl Fixture {
    pub(super) fn artifact(&self) -> HistoricalV3PublicIdCensusV2Artifact<'_> {
        HistoricalV3PublicIdCensusV2Artifact {
            manifest: &self.manifest,
            artifact_root: self.root.path(),
        }
    }

    pub(super) fn bind(&self) -> SourceExposureCandidateFrameAudit {
        bind_source_exposure_candidate_frames(
            &self.protocol,
            &self.base,
            &self.observations,
            &self.artifact(),
        )
        .unwrap()
    }

    pub(super) fn verify(
        &self,
        audit: &SourceExposureCandidateFrameAudit,
    ) -> Result<VerifiedSourceExposureCandidateFrames, String> {
        verify_source_exposure_candidate_frames(
            &self.protocol,
            &self.base,
            &self.observations,
            &self.artifact(),
            audit,
        )
    }
}

pub(super) fn fixture(frozen: &[&str], recorded: &[&str], suffix: bool) -> Fixture {
    let (root, mut manifest, _prior, mut inherited) =
        crate::benchmark::release::history_v3_census_v2_binding::tests::fixture();
    if suffix {
        manifest = suffix_manifest(root.path(), manifest);
        for (binding, frame) in inherited.source_frames.iter_mut().zip(&manifest.frames) {
            binding.manifest_sha256 = manifest.manifest_sha256.clone();
            binding.frame_sha256 = frame.artifact_sha256.clone();
        }
    }
    let mut names = vec!["old/declared".to_string()];
    names.extend(frozen.iter().map(|name| name.to_string()));
    let prior = prepare_historical_v3_prior_identity_seal(vec![HistoricalV3PriorArtifactBinding {
        artifact_id: "synthetic-candidate-exclusions".to_string(),
        artifact_sha256: "a".repeat(64),
        repositories: names,
    }])
    .unwrap();
    inherited.prior_benchmark_identity_seal_sha256 = prior.seal_sha256.clone();
    let inherited = seal_historical_v3_protocol(inherited).unwrap();
    let base = crate::benchmark::release::source_exposure::synthetic_verified_base(prior);
    let mut observed_inputs = observation_fixtures::fixture();
    assert!(recorded.len() <= observed_inputs.records.len());
    for (record, name) in observed_inputs.records.iter_mut().zip(recorded) {
        record.repository_name = name.to_string();
    }
    observed_inputs.rewrite();
    let ledger =
        derive_source_exposure_observation_ledger(&base, &observed_inputs.inputs(), None).unwrap();
    let observations =
        verify_source_exposure_observation_ledger(&base, &observed_inputs.inputs(), None, &ledger)
            .unwrap();
    let protocol = prepare_source_exposure_protocol(
        &inherited,
        &base,
        &ledger.ledger_sha256,
        "synthetic-candidate-binding-v10",
    )
    .unwrap();
    Fixture {
        root,
        manifest,
        base,
        observations,
        inherited,
        protocol,
        observed_inputs,
    }
}

fn suffix_manifest(root: &Path, manifest: PublicIdCensusV2Manifest) -> PublicIdCensusV2Manifest {
    let mut exchanges = Vec::new();
    let paths = manifest
        .exchanges
        .iter()
        .map(|entry| entry.artifact_path.clone())
        .collect::<Vec<_>>();
    for path in &paths {
        let mut exchange: PublicIdCensusExchange =
            serde_json::from_slice(&fs::read(root.join(path)).unwrap()).unwrap();
        if matches!(exchange.request, PublicIdCensusRequest::Graphql { .. }) {
            let mut response: serde_json::Value =
                serde_json::from_str(&exchange.response_body).unwrap();
            for node in response["data"]["nodes"].as_array_mut().unwrap() {
                if node["nameWithOwner"].as_str() == Some("go/repo") {
                    node["nameWithOwner"] = "go/repo.git".into();
                }
            }
            exchange.response_body = response.to_string();
            exchange.response_sha256 = sha256(exchange.response_body.as_bytes());
            fs::write(root.join(path), serde_json::to_vec(&exchange).unwrap()).unwrap();
        }
        exchanges.push(exchange);
    }
    let replay =
        replay_public_id_census_v2(&manifest.policy, &manifest.preflight, &exchanges).unwrap();
    let mut frame_paths = BTreeMap::new();
    for frame in &manifest.frames {
        fs::write(
            root.join(&frame.artifact_path),
            &replay.frames[&frame.language],
        )
        .unwrap();
        frame_paths.insert(frame.language.clone(), frame.artifact_path.clone());
    }
    prepare_public_id_census_v2_manifest(
        manifest.policy,
        manifest.preflight,
        manifest.contract_preflight,
        root,
        &paths,
        &frame_paths,
    )
    .unwrap()
}

pub(crate) fn exercise_verified_base(
    base: &VerifiedSourceExposureBaseLedger,
    inherited: &HistoricalV3Protocol,
    artifact: &HistoricalV3PublicIdCensusV2Artifact<'_>,
) {
    let inputs = observation_fixtures::fixture();
    let ledger = derive_source_exposure_observation_ledger(base, &inputs.inputs(), None).unwrap();
    let observations =
        verify_source_exposure_observation_ledger(base, &inputs.inputs(), None, &ledger).unwrap();
    let protocol = prepare_source_exposure_protocol(
        inherited,
        base,
        &ledger.ledger_sha256,
        "offline-real-base-synthetic-candidate-frames-v10",
    )
    .unwrap();
    let audit =
        bind_source_exposure_candidate_frames(&protocol, base, &observations, artifact).unwrap();
    let path = inputs.root.path().join("candidate-frames.json");
    write_source_exposure_candidate_frames_new(&path, &audit).unwrap();
    let saved = read_source_exposure_candidate_frames(&path).unwrap();
    let verified =
        verify_source_exposure_candidate_frames(&protocol, base, &observations, artifact, &saved)
            .unwrap();
    for method in &base.ledger().excluded_pilot_method_ids {
        assert!(verified.audit().excluded_method_ids.contains(method));
    }
    assert_eq!(saved.frames.len(), 6);
    assert_eq!(
        saved.historical_identity_proof,
        SourceExposureHistoricalProof::NotIssued
    );
    assert!(!saved.candidate_admission_issued);
    assert!(!saved.publication_qualified);
}
