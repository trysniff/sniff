use super::*;
use crate::benchmark::release::history_v3_candidate_collection::{
    seal_synthetic_candidate_page, synthetic_candidate_split,
};
use crate::benchmark::release::{HistoricalV3CandidateIdentity, HistoricalV3CandidatePartition};

fn page(
    fixture: &Fixture,
    mut request: crate::benchmark::release::HistoricalV3CandidatePageRequest,
    numbers: std::ops::RangeInclusive<u64>,
    count: usize,
    next: Option<String>,
) -> HistoricalV3CandidatePageCheckpoint {
    request.request_sha256.clear();
    let nodes = numbers.map(|number| serde_json::json!({
        "number": number, "createdAt": request.partition.merged_at_or_after_utc,
        "updatedAt": request.partition.merged_at_or_after_utc,
        "closedAt": request.partition.merged_at_or_after_utc,
        "mergedAt": request.partition.merged_at_or_after_utc,
        "baseRefOid": "a".repeat(40), "headRefOid": "b".repeat(40), "mergeCommit": { "oid": "c".repeat(40) },
        "repository": { "databaseId": request.partition.repository_id, "nameWithOwner": request.partition.name_with_owner }
    })).collect::<Vec<_>>();
    let response = serde_json::to_vec(&serde_json::json!({
        "data": { "repository": { "databaseId": request.partition.repository_id, "nameWithOwner": request.partition.name_with_owner },
            "search": { "issueCount": count, "pageInfo": { "hasNextPage": next.is_some(), "endCursor": next }, "nodes": nodes }
        }, "errors": []
    })).unwrap();
    let checkpoint = seal_synthetic_candidate_page(request, &response).unwrap();
    fs::write(
        fixture
            .root
            .path()
            .join(format!("pages/{}.json", checkpoint.request.request_sha256)),
        serde_json::to_vec(&checkpoint).unwrap(),
    )
    .unwrap();
    checkpoint
}

fn partition(
    fixture: &Fixture,
    template: &HistoricalV3CandidatePageCheckpoint,
    partition: HistoricalV3CandidatePartition,
    first: u64,
    count: usize,
    hashes: &mut Vec<String>,
) -> HistoricalV3CandidatePartitionRecord {
    let mut requests = Vec::new();
    let mut after = None;
    for offset in (0..count).step_by(100) {
        let end = (offset + 100).min(count);
        let mut request = template.request.clone();
        request.partition = partition.clone();
        request.page_number = offset / 100 + 1;
        request.after_cursor = after;
        let next = (end < count).then(|| format!("{}-page-{end}", partition.path));
        let checkpoint = page(
            fixture,
            request,
            first + offset as u64..=first + end as u64 - 1,
            count,
            next.clone(),
        );
        requests.push(checkpoint.request.request_sha256);
        hashes.push(checkpoint.checkpoint_sha256);
        after = next;
    }
    HistoricalV3CandidatePartitionRecord::Complete {
        partition,
        issue_count: count,
        candidate_count: count,
        page_request_sha256s: requests,
    }
}

fn split_fixture() -> Fixture {
    let mut fixture = Fixture::new();
    let template: HistoricalV3CandidatePageCheckpoint =
        serde_json::from_slice(&fs::read(fixture.first_path()).unwrap()).unwrap();
    let root = template.request.partition.clone();
    let (left, right) = synthetic_candidate_split(&root);
    let probe = page(
        &fixture,
        template.request.clone(),
        1..=100,
        1001,
        Some("unused-probe-cursor".into()),
    );
    let mut hashes = vec![probe.checkpoint_sha256];
    let mut records = vec![HistoricalV3CandidatePartitionRecord::Split {
        partition: root.clone(),
        issue_count: 1001,
        probe_request_sha256: probe.request.request_sha256,
        left: Box::new(left.clone()),
        right: Box::new(right.clone()),
    }];
    records.push(partition(&fixture, &template, left, 1, 501, &mut hashes));
    records.push(partition(&fixture, &template, right, 502, 500, &mut hashes));
    records.extend(
        fixture
            .collection
            .manifest
            .partitions
            .iter()
            .skip(1)
            .cloned(),
    );
    hashes.extend(
        fixture
            .collection
            .manifest
            .page_checkpoint_sha256s
            .iter()
            .skip(1)
            .cloned(),
    );
    let mut candidates = (1..=1001)
        .map(|number| HistoricalV3CandidateIdentity {
            language: root.language,
            repository_id: root.repository_id,
            pull_request_number: number,
            base_commit: "a".repeat(40),
            head_commit: "b".repeat(40),
            merge_commit: "c".repeat(40),
        })
        .collect::<Vec<_>>();
    candidates.extend(fixture.collection.candidates.iter().skip(1).cloned());
    fixture.collection.candidates = candidates;
    fixture.collection.manifest.candidate_count = 1006;
    fixture.collection.manifest.partitions = records;
    fixture.collection.manifest.page_checkpoint_sha256s = hashes;
    fixture.reseal();
    fixture
}

#[test]
fn split_and_paginated_v10_pages_replay_original_metadata() {
    let fixture = split_fixture();
    let audit = fixture.derive().unwrap();
    assert_eq!(audit.candidates.len(), 1006);
    assert_eq!(audit.pages.len(), 17);
    assert_eq!(audit.frame_audit.frames.len(), 6);
    assert_eq!(fixture.verify(&audit).unwrap().audit(), &audit);
}

#[test]
fn paginated_v10_cursor_and_duplicate_pr_chains_fail() {
    let mut fixture = split_fixture();
    let original = fixture.collection.clone();
    let HistoricalV3CandidatePartitionRecord::Complete {
        page_request_sha256s,
        ..
    } = &mut fixture.collection.manifest.partitions[1]
    else {
        panic!("left child")
    };
    page_request_sha256s.swap(0, 1);
    fixture.reseal();
    assert!(fixture.derive().is_err());
    fixture.collection = original;
    let first = fixture.collection.candidates[0].clone();
    fixture.collection.candidates[100] = first;
    assert!(
        crate::benchmark::release::prepare_historical_v3_stream_task(
            &fixture.protocol,
            fixture.collection.candidates.clone()
        )
        .is_err()
    );
    assert!(fixture.derive().is_err());
}
