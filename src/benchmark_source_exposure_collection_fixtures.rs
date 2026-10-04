use crate::benchmark::release::history_v3_candidate_collection::{
    historical_v3_candidate_query_sha256_for_tests, seal_collection_manifest,
    seal_synthetic_candidate_page, synthetic_candidate_partitions,
};
use crate::benchmark::release::*;
use std::fs;

pub(crate) struct Fixture {
    pub(crate) root: tempfile::TempDir,
    pub(crate) protocol: HistoricalV3Protocol,
    pub(crate) frames: VerifiedSourceExposureCandidateFrames,
    pub(crate) known: VerifiedSourceExposureKnownIdCandidates,
    pub(crate) collection: HistoricalV3CandidateCollection,
}

impl Fixture {
    pub(crate) fn new() -> Self {
        Self::with_revisions(&"a".repeat(40), &"b".repeat(40), &"c".repeat(40))
    }

    pub(crate) fn with_revisions(base: &str, head: &str, merge: &str) -> Self {
        let (protocol, frames, known) = crate::benchmark::release::source_exposure_known_ids::tests::synthetic_verified_candidate_pipeline();
        Self::with_pipeline(base, head, merge, (protocol, frames, known))
    }

    pub(crate) fn with_pipeline(
        base: &str,
        head: &str,
        merge: &str,
        (protocol, frames, known): (
            HistoricalV3Protocol,
            VerifiedSourceExposureCandidateFrames,
            VerifiedSourceExposureKnownIdCandidates,
        ),
    ) -> Self {
        let repositories = frames
            .audit()
            .frames
            .iter()
            .flat_map(|frame| {
                frame
                    .candidates
                    .iter()
                    .map(|row| HistoricalV3CandidateRepository {
                        language: frame.language,
                        repository_id: row.repository_id,
                        name_with_owner: row.name_with_owner.clone(),
                    })
            })
            .collect::<Vec<_>>();
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("pages")).unwrap();
        let query = historical_v3_candidate_query_sha256_for_tests();
        let mut candidates = Vec::new();
        let mut partitions = Vec::new();
        let mut hashes = Vec::new();
        for partition in synthetic_candidate_partitions(&protocol, &repositories) {
            let request = HistoricalV3CandidatePageRequest {
                schema_version: 2,
                request_contract: "sniffbench-historical-v3-candidate-request-v2".into(),
                protocol_sha256: protocol.protocol_sha256.clone(),
                source_binding_audit_sha256: known.audit().audit_sha256.clone(),
                query_document_sha256: query.clone(),
                partition: partition.clone(),
                page_number: 1,
                after_cursor: None,
                request_sha256: String::new(),
            };
            let response = serde_json::to_vec(&serde_json::json!({
                "data": {
                    "repository": { "databaseId": partition.repository_id, "nameWithOwner": partition.name_with_owner },
                    "search": { "issueCount": 1, "pageInfo": { "hasNextPage": false, "endCursor": null },
                        "nodes": [{ "number": 7,
                            "createdAt": partition.merged_at_or_after_utc, "updatedAt": partition.merged_at_or_after_utc,
                            "closedAt": partition.merged_at_or_after_utc, "mergedAt": partition.merged_at_or_after_utc,
                            "baseRefOid": base, "headRefOid": head, "mergeCommit": { "oid": merge },
                            "repository": { "databaseId": partition.repository_id, "nameWithOwner": partition.name_with_owner }
                        }]
                    }
                }, "errors": []
            })).unwrap();
            let checkpoint = seal_synthetic_candidate_page(request, &response).unwrap();
            fs::write(
                root.path()
                    .join(format!("pages/{}.json", checkpoint.request.request_sha256)),
                serde_json::to_vec(&checkpoint).unwrap(),
            )
            .unwrap();
            partitions.push(HistoricalV3CandidatePartitionRecord::Complete {
                partition: partition.clone(),
                issue_count: 1,
                candidate_count: 1,
                page_request_sha256s: vec![checkpoint.request.request_sha256.clone()],
            });
            hashes.push(checkpoint.checkpoint_sha256);
            candidates.push(HistoricalV3CandidateIdentity {
                language: partition.language,
                repository_id: partition.repository_id,
                pull_request_number: 7,
                base_commit: base.into(),
                head_commit: head.into(),
                merge_commit: merge.into(),
            });
        }
        let manifest = seal_collection_manifest(HistoricalV3CandidateCollectionManifest {
            schema_version: 2,
            manifest_contract: "sniffbench-historical-v3-candidate-manifest-v2".into(),
            protocol_sha256: protocol.protocol_sha256.clone(),
            source_binding_audit_sha256: known.audit().audit_sha256.clone(),
            query_document_sha256: query,
            repositories,
            partitions,
            page_checkpoint_sha256s: hashes,
            candidate_count: candidates.len(),
            stream_task: prepare_historical_v3_stream_task(&protocol, candidates.clone()).unwrap(),
            manifest_sha256: String::new(),
        })
        .unwrap();
        Self {
            root,
            protocol,
            frames,
            known,
            collection: HistoricalV3CandidateCollection {
                manifest,
                candidates,
            },
        }
    }

    pub(crate) fn derive(&self) -> Result<SourceExposureCandidateCollectionAudit, String> {
        derive_source_exposure_candidate_collection(
            &self.protocol,
            &self.frames,
            &self.known,
            self.root.path(),
            &self.collection,
        )
    }

    pub(crate) fn verify(
        &self,
        saved: &SourceExposureCandidateCollectionAudit,
    ) -> Result<VerifiedSourceExposureCandidateCollection, String> {
        verify_source_exposure_candidate_collection(
            &self.protocol,
            &self.frames,
            &self.known,
            self.root.path(),
            &self.collection,
            saved,
        )
    }

    pub(crate) fn reseal(&mut self) {
        self.collection.manifest.stream_task =
            prepare_historical_v3_stream_task(&self.protocol, self.collection.candidates.clone())
                .unwrap();
        self.collection.manifest =
            seal_collection_manifest(self.collection.manifest.clone()).unwrap();
    }

    pub(crate) fn first_path(&self) -> std::path::PathBuf {
        let HistoricalV3CandidatePartitionRecord::Complete {
            page_request_sha256s,
            ..
        } = &self.collection.manifest.partitions[0]
        else {
            panic!("complete fixture")
        };
        self.root
            .path()
            .join(format!("pages/{}.json", page_request_sha256s[0]))
    }
}
