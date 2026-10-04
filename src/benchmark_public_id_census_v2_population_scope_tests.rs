use super::*;

fn remove_id(exchange: &mut PublicIdCensusExchange, id: u64) {
    let mut page: serde_json::Value = serde_json::from_str(&exchange.response_body).unwrap();
    let entries = page.as_array_mut().unwrap();
    let before = entries.len();
    entries.retain(|entry| entry["id"].as_u64() != Some(id));
    assert_eq!(entries.len() + 1, before);
    exchange.response_body = page.to_string();
    exchange.response_sha256 = format!("{:x}", Sha256::digest(exchange.response_body.as_bytes()));
}

#[test]
fn rehashed_probe_only_resolved_ids_are_not_claimed_as_crawl_members() {
    let (policy, preflight, original, _) = fixture_transcript();
    for id in [3, 5] {
        let mut exchanges = original.clone();
        let crawl = exchanges.last_mut().unwrap();
        assert_eq!(crawl.request, PublicIdCensusRequest::Rest { since: 1 });
        remove_id(crawl, id);
        let replay = replay_public_id_census_v2(&policy, &preflight, &exchanges).unwrap();
        assert_eq!(replay.listed_repository_count, 4);
        assert_eq!(replay.resolved_in_window_count, 1);
        assert_eq!(replay.crawled_null_count, 1);
        let language = if id == 3 { "Go" } else { "Rust" };
        assert_eq!(replay.frames[language], b"repo,metadata\n");
        // The original GraphQL receipt is retained, not erased or declared clean.
        assert_eq!(exchanges[1], original[1]);
    }
}

#[test]
fn nullable_probe_only_ids_remain_unknown_and_audited_outside_population() {
    let (policy, preflight, mut exchanges, original) = fixture_transcript();
    let crawl = exchanges.last_mut().unwrap();
    assert_eq!(crawl.request, PublicIdCensusRequest::Rest { since: 1 });
    remove_id(crawl, 4);
    let replay = replay_public_id_census_v2(&policy, &preflight, &exchanges).unwrap();
    assert_eq!(replay.frames, original.frames);
    assert_eq!(replay.listed_repository_count, 4);
    assert_eq!(replay.probe_only_null_count, 1);
    assert_eq!(replay.crawled_null_count, 0);
    assert_eq!(replay.null_ledger[0].repository_id, 4);
    assert!(!replay.null_ledger[0].crawled);
}

#[test]
fn live_population_observation_has_no_recollection_or_historical_snapshot_claim() {
    let policy = committed_public_id_census_v2_policy().unwrap();
    let rows = rows();
    let mut lower_requests = 0;
    let mut exchanges = Vec::new();
    let replay =
        replay_public_id_census_v2_with_source(&policy, &preflight(), |request, url, body| {
            let mut exchange = synthetic_exchange(request, url, body, &rows);
            if exchange.request == (PublicIdCensusRequest::Rest { since: 1 }) {
                lower_requests += 1;
                if lower_requests == 2 {
                    remove_id(&mut exchange, 3);
                }
            }
            exchanges.push(exchange.clone());
            Ok(exchange)
        })
        .unwrap();
    assert_eq!(lower_requests, 2);
    assert_eq!(replay.frames["Go"], b"repo,metadata\n");
    assert_eq!(replay.resolved_in_window_count, 1);
    assert_eq!(
        replay_public_id_census_v2(&policy, &preflight(), &exchanges).unwrap(),
        replay
    );
    assert_eq!(
        exchanges
            .iter()
            .filter(|entry| matches!(entry.request, PublicIdCensusRequest::Graphql { .. }))
            .count(),
        1
    );
}
