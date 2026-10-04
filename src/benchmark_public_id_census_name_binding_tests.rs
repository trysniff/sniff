use super::super::super::*;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

fn rewrite_captures(
    root: &Path,
    commitments: &[PublicIdCensusExchangeCommitment],
) -> (Vec<PublicIdCensusExchange>, Vec<String>, String) {
    let mut bare_name = None;
    let mut exchanges = Vec::new();
    let mut paths = Vec::new();
    for commitment in commitments {
        let path = root.join(&commitment.artifact_path);
        let mut exchange: PublicIdCensusExchange =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        if matches!(exchange.request, PublicIdCensusRequest::Graphql { .. }) {
            let mut response: Value = serde_json::from_str(&exchange.response_body).unwrap();
            for node in response["data"]["nodes"].as_array_mut().unwrap() {
                if node["primaryLanguage"]["name"].as_str() == Some("Go")
                    && node["createdAt"].as_str().is_some_and(|time| {
                        ("2026-08-08T00:00:00Z".."2026-08-15T00:00:00Z").contains(&time)
                    })
                {
                    let name = node["nameWithOwner"].as_str().unwrap().to_ascii_lowercase();
                    if let Some(previous) = &bare_name {
                        assert_eq!(&name, previous);
                    }
                    node["nameWithOwner"] = format!("{name}.git").into();
                    bare_name = Some(name);
                }
            }
            exchange.response_body = response.to_string();
            exchange.response_sha256 =
                format!("{:x}", Sha256::digest(exchange.response_body.as_bytes()));
            fs::write(&path, serde_json::to_vec(&exchange).unwrap()).unwrap();
        }
        paths.push(commitment.artifact_path.clone());
        exchanges.push(exchange);
    }
    (exchanges, paths, bare_name.unwrap())
}

fn write_frames(root: &Path, frames: &BTreeMap<String, Vec<u8>>) -> BTreeMap<String, String> {
    frames
        .iter()
        .map(|(language, bytes)| {
            let path = format!("frames/{}.csv", language.to_ascii_lowercase());
            fs::write(root.join(&path), bytes).unwrap();
            (language.clone(), path)
        })
        .collect()
}

fn bind_protocol(
    mut protocol: HistoricalV3Protocol,
    manifest_sha: &str,
    policy_sha: &str,
    frames: &[PublicIdCensusFrameCommitment],
    bare_name: &str,
) -> (HistoricalV3Protocol, HistoricalV3PriorBenchmarkIdentitySeal) {
    let prior = prepare_historical_v3_prior_identity_seal(vec![HistoricalV3PriorArtifactBinding {
        artifact_id: "synthetic-bare-name-exclusion".into(),
        artifact_sha256: "b".repeat(64),
        repositories: vec![bare_name.to_string()],
    }])
    .unwrap();
    protocol.prior_benchmark_identity_seal_sha256 = prior.seal_sha256.clone();
    for (binding, frame) in protocol.source_frames.iter_mut().zip(frames) {
        binding.frame_id = frame.frame_id.clone();
        binding.manifest_sha256 = manifest_sha.to_string();
        binding.policy_sha256 = policy_sha.to_string();
        binding.frame_sha256 = frame.artifact_sha256.clone();
        binding.repository_count = frame.repository_count;
    }
    (seal_historical_v3_protocol(protocol).unwrap(), prior)
}

fn assert_exact_go_binding(frames: &[HistoricalV3BoundSourceFrame], bare_name: &str) {
    assert_eq!(frames.len(), 6);
    let go = frames
        .iter()
        .find(|frame| frame.language == HistoricalV3Language::Go)
        .unwrap();
    assert_eq!(go.repository_count, 1);
    assert_eq!(go.eligible_repository_count, 1);
    assert_eq!(go.excluded_prior_repository_count, 0);
    let expected = serde_json::to_vec(&vec![format!("{bare_name}.git")]).unwrap();
    assert_eq!(
        go.eligible_repositories_sha256,
        format!("{:x}", Sha256::digest(expected))
    );
}

#[test]
fn v1_raw_replay_binding_does_not_confuse_api_suffix_with_bare_name_exclusion() {
    let (root, manifest, _prior, protocol) = history_v3_census_binding::tests::fixture();
    let (exchanges, paths, bare_name) = rewrite_captures(root.path(), &manifest.exchanges);
    let replay =
        replay_public_id_census(&manifest.policy, &manifest.preflight, &exchanges).unwrap();
    let frame_paths = write_frames(root.path(), &replay.frames);
    let manifest = prepare_public_id_census_manifest(
        manifest.policy,
        manifest.preflight,
        root.path(),
        &paths,
        &frame_paths,
    )
    .unwrap();
    assert_eq!(manifest.name_disagreement_count, 1);
    let (protocol, prior) = bind_protocol(
        protocol,
        &manifest.manifest_sha256,
        &manifest.policy_sha256,
        &manifest.frames,
        &bare_name,
    );
    let artifact = HistoricalV3PublicIdCensusArtifact {
        manifest: &manifest,
        artifact_root: root.path(),
    };
    let audit = bind_historical_v3_public_id_census_frames(&protocol, &prior, &artifact).unwrap();
    assert_exact_go_binding(&audit.frames, &bare_name);
    validate_historical_v3_public_id_census_audit(&protocol, &prior, &artifact, &audit).unwrap();
}

fn v2_fixture() -> (
    tempfile::TempDir,
    PublicIdCensusV2Manifest,
    HistoricalV3Protocol,
    HistoricalV3PriorBenchmarkIdentitySeal,
    String,
) {
    let (root, manifest, _prior, protocol) = history_v3_census_v2_binding::tests::fixture();
    let (exchanges, paths, bare_name) = rewrite_captures(root.path(), &manifest.exchanges);
    let replay =
        replay_public_id_census_v2(&manifest.policy, &manifest.preflight, &exchanges).unwrap();
    let frame_paths = write_frames(root.path(), &replay.frames);
    // Changing a synthetic API name does not change its retained null attribution.
    let manifest = prepare_public_id_census_v2_manifest(
        manifest.policy,
        manifest.preflight,
        manifest.contract_preflight,
        root.path(),
        &paths,
        &frame_paths,
    )
    .unwrap();
    assert_eq!(manifest.name_disagreement_count, 1);
    assert_eq!(manifest.crawled_null_count, 1);
    let (protocol, prior) = bind_protocol(
        protocol,
        &manifest.manifest_sha256,
        &manifest.policy_sha256,
        &manifest.frames,
        &bare_name,
    );
    (root, manifest, protocol, prior, bare_name)
}

#[test]
fn v2_raw_replay_binding_preserves_suffix_names_and_unchanged_null_ledger() {
    let (root, manifest, protocol, prior, bare_name) = v2_fixture();
    let artifact = HistoricalV3PublicIdCensusV2Artifact {
        manifest: &manifest,
        artifact_root: root.path(),
    };
    let audit =
        bind_historical_v3_public_id_census_v2_frames(&protocol, &prior, &artifact).unwrap();
    assert_exact_go_binding(&audit.frames, &bare_name);
    assert_eq!(
        audit
            .resolvable_population
            .as_ref()
            .unwrap()
            .crawled_null_count,
        1
    );
    assert_eq!(
        audit.prior_identity_proof_status,
        Some(HistoricalV3PriorIdentityProofStatus::NameOnlyUnproven)
    );
    validate_historical_v3_public_id_census_v2_audit(&protocol, &prior, &artifact, &audit).unwrap();
}

#[test]
fn v10_base_binding_preserves_census_names_without_historical_or_admission_claims() {
    let (root, manifest, inherited, prior, bare_name) = v2_fixture();
    let base = source_exposure::synthetic_verified_base(prior);
    let protocol = prepare_source_exposure_protocol(
        &inherited,
        &base,
        &"d".repeat(64),
        "synthetic-suffix-v10",
    )
    .unwrap();
    let artifact = HistoricalV3PublicIdCensusV2Artifact {
        manifest: &manifest,
        artifact_root: root.path(),
    };
    let audit = bind_source_exposure_base_frames(&protocol, &base, &artifact).unwrap();
    assert_exact_go_binding(&audit.frames, &bare_name);
    assert_eq!(
        audit.historical_identity_proof,
        SourceExposureHistoricalProof::NotIssued
    );
    assert!(!audit.publication_qualified);
    validate_source_exposure_base_binding_audit(&protocol, &base, &artifact, &audit).unwrap();
}
