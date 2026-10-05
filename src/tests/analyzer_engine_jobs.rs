use super::super::Analyzer;
use super::super::dossier::MethodDossier;
use super::super::journal::{JournalCompletion, JournalStore, sha256_text};
use super::{
    ReviewJob, ReviewOutcome, group_pending_reviews, recoverable_method_review_error,
    run_bounded_review_tasks, run_bounded_review_tasks_keyed, run_bounded_review_tasks_keyed_until,
    run_review_jobs, semantic_index_hash, unresolved_method_verdict, validate_method_coverage,
};
use crate::config::ResolvedConfig;
use crate::llm::LLMClient;
use crate::report_types::{LLMVerdict, MethodReviewRecord};
use crate::types::{FindingTier, MethodRecord};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

fn method_job(source: &str) -> ReviewJob {
    ReviewJob::Method {
        index: 0,
        method: MethodRecord {
            name: "demo".to_string(),
            file_path: "src/demo.py".to_string(),
            source: source.to_string(),
            loc: 1,
            param_count: 0,
            start_line: 1,
            end_line: 1,
            is_exported: false,
            language: "python".to_string(),
            nesting_depth: 0,
            references: Vec::new(),
            real_ref_count: 0,
        },
        static_signals: Vec::new(),
        dossier: MethodDossier {
            full_file: String::new().into(),
            context: String::new(),
            project_root: Box::new(PathBuf::new()),
            boundary_requirements: Vec::new(),
            callees: Vec::new(),
            repository_private_unused_candidate: false,
            stale_discard_signature_proof: None,
        },
    }
}

fn durable_record(job: &ReviewJob, key: &str, verdict: &LLMVerdict) -> MethodReviewRecord {
    let ReviewJob::Method { method, .. } = job else {
        panic!("test durable records require a method job");
    };
    MethodReviewRecord::from_method(key, sha256_text(&method.source), method, verdict.clone())
}

fn temp_journal_path() -> std::path::PathBuf {
    static NEXT_CHECKPOINT: AtomicUsize = AtomicUsize::new(0);
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock should be available")
        .as_nanos();
    let sequence = NEXT_CHECKPOINT.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "sniff-journal-{}-{nonce}-{sequence}.jsonl",
        std::process::id()
    ))
}

fn record_outcome(
    store: &mut JournalStore,
    key: String,
    outcome: &ReviewOutcome,
) -> Result<(), String> {
    let source_hash = outcome
        .method_record
        .as_ref()
        .map(|record| record.source_hash.clone())
        .unwrap_or_else(|| sha256_text(&key));
    store.record(
        key.clone(),
        source_hash,
        JournalCompletion {
            verdict: outcome.verdict.clone(),
            method_record: outcome.method_record.clone(),
            in_tok: outcome.in_tok,
            out_tok: outcome.out_tok,
            cached_in_tok: outcome.cached_in_tok,
            retry_on_resume: outcome.retry_on_resume,
        },
    )
}

#[tokio::test]
async fn python_nested_methods_have_independent_durable_records_and_resume_without_api_calls() {
    let file = crate::parser::parse_source_for_review_checked("src/nested.py",
        b"def outer():\n    def same(): return 1\n    return same\ndef other():\n    async def same(): return 2\n    return same\n").unwrap();
    let jobs = file
        .methods
        .iter()
        .enumerate()
        .map(|(index, method)| {
            let mut job = method_job(&method.source);
            let ReviewJob::Method {
                index: job_index,
                method: job_method,
                dossier,
                ..
            } = &mut job
            else {
                unreachable!()
            };
            *job_index = index;
            *job_method = method.clone();
            dossier.full_file = file.source.clone().into();
            job
        })
        .collect::<Vec<_>>();
    assert_eq!(jobs.len(), 4);
    let keys = jobs
        .iter()
        .map(ReviewJob::journal_unit_id)
        .collect::<HashSet<_>>();
    assert_eq!(keys.len(), 4);
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("reviews.jsonl");
    let context = "review_contract=test\nmodel=test";
    let hash = semantic_index_hash(&jobs);
    let mut store = JournalStore::load(&path, &hash, context).unwrap();
    let mut outcomes = Vec::new();
    for (index, job) in jobs.iter().enumerate() {
        let ReviewJob::Method { method, .. } = job else {
            unreachable!()
        };
        let key = job.journal_unit_id();
        let verdict = LLMVerdict {
            verdict_type: "method".into(),
            file_path: method.file_path.clone(),
            method_name: Some(method.name.clone()),
            check_type: "method".into(),
            smelly: false,
            tier: FindingTier::Clean,
            cohesive: None,
            name_accurate: None,
            evidence: String::new(),
            reason: "Synthetic saved verdict; not a real model judgment".into(),
            loc: method.loc,
            start_line: method.start_line,
            end_line: method.end_line,
        };
        let outcome = ReviewOutcome {
            index,
            method_record: Some(durable_record(job, &key, &verdict)),
            verdict: Some(verdict),
            in_tok: 0,
            out_tok: 0,
            cached_in_tok: 0,
            retry_on_resume: false,
            persisted: false,
        };
        record_outcome(&mut store, key, &outcome).unwrap();
        outcomes.push(outcome);
    }
    let expected = jobs
        .iter()
        .map(|job| {
            let ReviewJob::Method { method, .. } = job else {
                unreachable!()
            };
            (job.journal_unit_id(), (method.clone(), job.source_hash()))
        })
        .collect::<HashMap<_, _>>();
    let legacy_outcomes = outcomes
        .iter()
        .filter(|outcome| outcome.index == 0 || outcome.index == 2)
        .map(|outcome| ReviewOutcome {
            index: outcome.index,
            verdict: outcome.verdict.clone(),
            method_record: outcome.method_record.clone(),
            in_tok: 0,
            out_tok: 0,
            cached_in_tok: 0,
            retry_on_resume: false,
            persisted: true,
        })
        .collect::<Vec<_>>();
    assert!(
        validate_method_coverage(&expected, &legacy_outcomes).is_err(),
        "an outer-only legacy ledger is incomplete"
    );
    validate_method_coverage(&expected, &outcomes).unwrap();
    drop(store);
    let mut config = ResolvedConfig::default();
    config.llm.endpoint = "http://127.0.0.1:9".into();
    let client = Arc::new(LLMClient::new(config, None));
    let analyzer = Arc::new(Analyzer {
        llm_client: client,
        in_tok: AtomicUsize::new(0),
        out_tok: AtomicUsize::new(0),
    });
    let result = super::run_review_jobs_with_records(
        analyzer,
        jobs,
        None,
        context,
        Some(&path),
        None,
        Some(0.0),
    )
    .await
    .unwrap();
    assert_eq!(result.verdicts.len(), 4);
    assert!(result.verdicts.iter().all(|verdict| {
        verdict.tier == FindingTier::Clean
            && verdict.reason == "Synthetic saved verdict; not a real model judgment"
    }));
    assert_eq!(result.method_records.len(), 4);
    assert_eq!(
        result
            .method_records
            .iter()
            .map(|record| record.unit_id.clone())
            .collect::<HashSet<_>>()
            .len(),
        4
    );
    assert_eq!(
        JournalStore::load(&path, &hash, context)
            .unwrap()
            .completed
            .len(),
        4
    );
}

#[test]
fn journal_round_trip_preserves_completed_verdicts() {
    let path = temp_journal_path();
    let job = method_job("def demo():\n    return 1\n");
    let key = job.journal_unit_id();
    let verdict = LLMVerdict {
        verdict_type: "method_review".to_string(),
        file_path: "src/demo.py".to_string(),
        method_name: Some("demo".to_string()),
        check_type: "method".to_string(),
        smelly: false,
        tier: FindingTier::Clean,
        cohesive: Some(true),
        name_accurate: Some(true),
        evidence: String::new(),
        reason: "clean".to_string(),
        loc: 2,
        start_line: 1,
        end_line: 2,
    };
    let outcome = ReviewOutcome {
        index: 0,
        verdict: Some(verdict),
        method_record: None,
        in_tok: 12,
        out_tok: 3,
        cached_in_tok: 2,
        retry_on_resume: false,
        persisted: false,
    };

    let mut store = JournalStore::load(&path, 77, "context").unwrap();
    record_outcome(&mut store, key.clone(), &outcome).unwrap();
    let loaded = JournalStore::load(&path, 77, "context").unwrap();
    let entry = loaded.completed.get(&key).expect("journal entry");
    assert_eq!(entry.in_tok, 12);
    assert_eq!(entry.out_tok, 3);
    assert_eq!(entry.cached_in_tok, 2);
    assert_eq!(entry.verdict.as_ref().unwrap().tier, FindingTier::Clean);
    assert!(!entry.is_reusable());
    loaded.remove().unwrap();
}

#[tokio::test]
async fn resumed_journal_restores_cached_input_usage_without_an_api_call() {
    let path = temp_journal_path();
    let job = method_job("def demo():\n    return 1\n");
    let context = "review_contract=test\nmodel=test";
    let semantic_hash = semantic_index_hash(std::slice::from_ref(&job));
    let key = job.journal_unit_id();
    let verdict = LLMVerdict {
        verdict_type: "method".to_string(),
        file_path: "src/demo.py".to_string(),
        method_name: Some("demo".to_string()),
        check_type: "method".to_string(),
        smelly: false,
        tier: FindingTier::Clean,
        cohesive: None,
        name_accurate: None,
        evidence: String::new(),
        reason: "The method directly serves its contract.".to_string(),
        loc: 1,
        start_line: 1,
        end_line: 1,
    };
    let outcome = ReviewOutcome {
        index: 0,
        method_record: Some(durable_record(&job, &key, &verdict)),
        verdict: Some(verdict),
        in_tok: 100,
        out_tok: 10,
        cached_in_tok: 75,
        retry_on_resume: false,
        persisted: false,
    };
    let mut store = JournalStore::load(&path, &semantic_hash, context).unwrap();
    record_outcome(&mut store, key, &outcome).unwrap();

    let client = Arc::new(LLMClient::new(ResolvedConfig::default(), None));
    let analyzer = Arc::new(Analyzer {
        llm_client: Arc::clone(&client),
        in_tok: AtomicUsize::new(0),
        out_tok: AtomicUsize::new(0),
    });
    let verdicts = run_review_jobs(analyzer, vec![job], None, context, Some(&path), None, None)
        .await
        .unwrap();

    assert_eq!(verdicts.len(), 1);
    assert_eq!(client.cached_input_tokens(), 75);
    JournalStore::load(&path, &semantic_hash, context)
        .unwrap()
        .remove()
        .unwrap();
}

#[tokio::test]
async fn cross_scan_content_cache_records_zero_cost_coverage_without_an_api_call() {
    let path = temp_journal_path();
    let job = method_job("def demo():\n    return 1\n");
    let context = "review_contract=test\nmodel=test";
    let semantic_hash = semantic_index_hash(std::slice::from_ref(&job));
    let key = job.journal_unit_id();
    let verdict = LLMVerdict {
        verdict_type: "method".to_string(),
        file_path: "src/demo.py".to_string(),
        method_name: Some("demo".to_string()),
        check_type: "method".to_string(),
        smelly: false,
        tier: FindingTier::Clean,
        cohesive: None,
        name_accurate: None,
        evidence: String::new(),
        reason: "The method directly serves its contract.".to_string(),
        loc: 1,
        start_line: 1,
        end_line: 1,
    };
    let outcome = ReviewOutcome {
        index: 0,
        method_record: Some(durable_record(&job, &key, &verdict)),
        verdict: Some(verdict),
        in_tok: 100,
        out_tok: 10,
        cached_in_tok: 75,
        retry_on_resume: false,
        persisted: false,
    };
    let mut store = JournalStore::load_for_scan(
        &path,
        "run-a",
        crate::review_journal::JournalStage::Method,
        &semantic_hash,
        context,
        1,
    )
    .unwrap();
    record_outcome(&mut store, key, &outcome).unwrap();

    let client = Arc::new(LLMClient::new(ResolvedConfig::default(), None));
    let analyzer = Arc::new(Analyzer {
        llm_client: Arc::clone(&client),
        in_tok: AtomicUsize::new(0),
        out_tok: AtomicUsize::new(0),
    });
    let verdicts = run_review_jobs(
        analyzer,
        vec![job],
        None,
        context,
        Some(&path),
        Some("run-b"),
        None,
    )
    .await
    .unwrap();

    assert_eq!(verdicts.len(), 1);
    assert_eq!(client.cached_input_tokens(), 0);
    let summary = crate::review_journal::summarize(&path).unwrap();
    assert_eq!(summary.scan_id.as_deref(), Some("run-b"));
    assert_eq!(summary.completed_units, 1);
    assert_eq!(summary.reused_units, 1);
    assert_eq!(summary.input_tokens, 0);
    assert_eq!(summary.output_tokens, 0);
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn zero_budget_pauses_before_the_first_method_call_and_leaves_a_resumable_manifest() {
    let path = temp_journal_path();
    let job = method_job("def demo():\n    return 1\n");
    let context = "review_contract=test\nmodel=test";
    let client = Arc::new(LLMClient::new(ResolvedConfig::default(), None));
    let analyzer = Arc::new(Analyzer {
        llm_client: Arc::clone(&client),
        in_tok: AtomicUsize::new(0),
        out_tok: AtomicUsize::new(0),
    });

    let error = run_review_jobs(
        analyzer,
        vec![job],
        None,
        context,
        Some(&path),
        Some("budget-run"),
        Some(0.0),
    )
    .await
    .expect_err("zero budget should pause before review admission");

    assert!(crate::review_journal::is_budget_pause(&error));
    assert!(path.exists());
    assert_eq!(client.failed_input_tokens(), 0);
    let summary = crate::review_journal::summarize(&path).unwrap();
    assert_eq!(summary.scan_id.as_deref(), Some("budget-run"));
    assert_eq!(summary.expected_units, 1);
    assert_eq!(summary.completed_units, 0);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn changed_scan_fingerprint_does_not_reuse_old_reviews() {
    let path = temp_journal_path();
    let job = method_job("def demo():\n    return 1\n");
    let key = job.journal_unit_id();
    let outcome = ReviewOutcome {
        index: 0,
        verdict: None,
        method_record: None,
        in_tok: 1,
        out_tok: 1,
        cached_in_tok: 0,
        retry_on_resume: false,
        persisted: false,
    };

    let mut store = JournalStore::load(&path, 77, "context").unwrap();
    record_outcome(&mut store, key, &outcome).unwrap();
    let changed = JournalStore::load(&path, 78, "changed-context").unwrap();
    assert!(changed.completed.is_empty());
    changed.remove().unwrap();
}

#[test]
fn semantic_index_identity_is_independent_of_job_order() {
    let first = vec![
        method_job("def first():\n    return 1\n"),
        method_job("def second():\n    return 2\n"),
    ];
    let second = vec![
        method_job("def second():\n    return 2\n"),
        method_job("def first():\n    return 1\n"),
    ];

    assert_eq!(semantic_index_hash(&first), semantic_index_hash(&second));
}

#[test]
fn method_coverage_rejects_a_verdict_without_a_durable_record() {
    let job = method_job("def demo():\n    return 1\n");
    let key = job.journal_unit_id();
    let ReviewJob::Method { method, .. } = &job else {
        panic!("test job should be a method");
    };
    let expected = HashMap::from([(key, (method.clone(), sha256_text(&method.source)))]);
    let outcome = ReviewOutcome {
        index: 0,
        verdict: Some(unresolved_method_verdict(method, "missing evidence")),
        method_record: None,
        in_tok: 0,
        out_tok: 0,
        cached_in_tok: 0,
        retry_on_resume: true,
        persisted: false,
    };

    let error = validate_method_coverage(&expected, &[outcome]).unwrap_err();
    assert!(error.contains("without a durable method record"));
}

#[test]
fn method_coverage_rejects_a_record_for_the_wrong_source() {
    let job = method_job("def demo():\n    return 1\n");
    let key = job.journal_unit_id();
    let ReviewJob::Method { method, .. } = &job else {
        panic!("test job should be a method");
    };
    let expected = HashMap::from([(key.clone(), (method.clone(), sha256_text(&method.source)))]);
    let verdict = unresolved_method_verdict(method, "missing evidence");
    let mut record = durable_record(&job, &key, &verdict);
    record.source_hash = sha256_text("different source");
    let outcome = ReviewOutcome {
        index: 0,
        verdict: Some(verdict),
        method_record: Some(record),
        in_tok: 0,
        out_tok: 0,
        cached_in_tok: 0,
        retry_on_resume: true,
        persisted: false,
    };

    let error = validate_method_coverage(&expected, &[outcome]).unwrap_err();
    assert!(error.contains("does not match its source identity"));
}

#[test]
fn pending_small_file_chunks_share_available_batch_capacity() {
    let mut other_file = method_job("def other():\n    return 2\n");
    if let ReviewJob::Method { method, .. } = &mut other_file {
        method.file_path = "src/other.py".to_string();
    }
    let pending = vec![
        ("a".to_string(), method_job("def first():\n    return 1\n")),
        ("b".to_string(), method_job("def second():\n    return 2\n")),
        ("c".to_string(), other_file),
    ];

    let groups = group_pending_reviews(pending, 4, usize::MAX);
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].len(), 3);
}

#[test]
fn pending_method_batches_shrink_to_fit_the_prompt_limit() {
    let pending = vec![
        ("a".to_string(), method_job("def first():\n    return 1\n")),
        ("b".to_string(), method_job("def second():\n    return 2\n")),
    ];

    let groups = group_pending_reviews(pending, 8, 45_000);

    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].len(), 1);
    assert_eq!(groups[1].len(), 1);
}

#[test]
fn method_batch_size_defaults_and_clamps_to_the_supported_range() {
    assert_eq!(super::parse_method_batch_size(None), 8);
    assert_eq!(super::parse_method_batch_size(Some("invalid")), 8);
    assert_eq!(super::parse_method_batch_size(Some("0")), 1);
    assert_eq!(super::parse_method_batch_size(Some("6")), 6);
    assert_eq!(super::parse_method_batch_size(Some("99")), 8);
}

#[test]
fn journal_unit_id_ignores_rendered_dossier_order() {
    let mut first = method_job("def demo():\n    return 1\n");
    let mut second = method_job("def demo():\n    return 1\n");
    if let ReviewJob::Method { dossier, .. } = &mut first {
        dossier.context = "callers:\n- first\n- second".to_string();
    }
    if let ReviewJob::Method { dossier, .. } = &mut second {
        dossier.context = "callers:\n- second\n- first".to_string();
    }

    let unit_id = first.journal_unit_id();
    assert_eq!(unit_id, second.journal_unit_id());
    assert_eq!(unit_id.len(), 64);
}

#[test]
fn journal_unit_id_canonicalizes_unordered_method_context() {
    let mut first = method_job("def demo():\n    return 1\n");
    let mut second = method_job("def demo():\n    return 1\n");
    if let ReviewJob::Method {
        method,
        static_signals,
        dossier,
        ..
    } = &mut first
    {
        method.references = vec![
            crate::types::Reference {
                file_path: "src/z.py".to_string(),
                line: 9,
                snippet: "z".to_string(),
            },
            crate::types::Reference {
                file_path: "src/a.py".to_string(),
                line: 2,
                snippet: "a".to_string(),
            },
        ];
        *static_signals = vec!["z signal".to_string(), "a signal".to_string()];
        dossier.boundary_requirements = vec!["z boundary".to_string(), "a boundary".to_string()];
    }
    if let ReviewJob::Method {
        method,
        static_signals,
        dossier,
        ..
    } = &mut second
    {
        method.references = vec![
            crate::types::Reference {
                file_path: "src/a.py".to_string(),
                line: 2,
                snippet: "a".to_string(),
            },
            crate::types::Reference {
                file_path: "src/z.py".to_string(),
                line: 9,
                snippet: "z".to_string(),
            },
        ];
        *static_signals = vec!["a signal".to_string(), "z signal".to_string()];
        dossier.boundary_requirements = vec!["a boundary".to_string(), "z boundary".to_string()];
    }

    assert_eq!(first.journal_unit_id(), second.journal_unit_id());
}

#[test]
fn invalid_semantic_review_becomes_explicit_unresolved() {
    let method = MethodRecord {
        name: "demo".to_string(),
        file_path: "src/demo.py".to_string(),
        source: "def demo():\n    return 1\n".to_string(),
        loc: 2,
        param_count: 0,
        start_line: 1,
        end_line: 2,
        is_exported: false,
        language: "python".to_string(),
        nesting_depth: 0,
        references: Vec::new(),
        real_ref_count: 0,
    };
    let error = "method semantic review remained invalid after repair: wrong field types";

    assert!(recoverable_method_review_error(error));
    let verdict = unresolved_method_verdict(&method, error);
    assert_eq!(verdict.tier, FindingTier::Unresolved);
    assert!(!verdict.smelly);
    assert!(verdict.reason.contains("Missing evidence"));
}

#[test]
fn exhausted_schema_validation_becomes_unresolved() {
    assert!(recoverable_method_review_error(
        "LLM maximum attempt count (128) reached after 128 attempts; last error: wrong field types: simplification"
    ));
    assert!(recoverable_method_review_error(
        "LLM retry budget exhausted after 1800s; last error: missing fields: evidence"
    ));
    assert!(recoverable_method_review_error(
        "LLM response format remained invalid after 3 repair attempts; last error: missing fields: quote, quote"
    ));
}

#[test]
fn exhausted_transport_failure_remains_fatal() {
    assert!(!recoverable_method_review_error(
        "LLM maximum attempt count (128) reached after 128 attempts; last error: error sending request"
    ));
}

#[tokio::test]
async fn bounded_review_tasks_overlap_without_exceeding_the_limit() {
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let pending = (0usize..8).collect::<VecDeque<_>>();

    let completed = run_bounded_review_tasks(
        pending,
        4,
        |index| {
            let active = Arc::clone(&active);
            let peak = Arc::clone(&peak);
            async move {
                let now_active = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now_active, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(20)).await;
                active.fetch_sub(1, Ordering::SeqCst);
                Ok(index)
            }
        },
        |_| Ok(()),
    )
    .await
    .unwrap();

    assert_eq!(completed.len(), 8);
    assert_eq!(peak.load(Ordering::SeqCst), 4);
    assert_eq!(active.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn scheduler_pause_drains_active_tasks_without_starting_more_work() {
    let started = Arc::new(AtomicUsize::new(0));
    let admitted_cost = Arc::new(AtomicUsize::new(0));
    let pending = (0usize..3).collect::<VecDeque<_>>();

    let run = run_bounded_review_tasks_keyed_until(
        pending,
        2,
        {
            let started = Arc::clone(&started);
            move |index| {
                started.fetch_add(1, Ordering::SeqCst);
                async move {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    Ok(index)
                }
            }
        },
        {
            let admitted_cost = Arc::clone(&admitted_cost);
            move |_| {
                admitted_cost.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        },
        |_| Vec::new(),
        {
            let admitted_cost = Arc::clone(&admitted_cost);
            move || admitted_cost.load(Ordering::SeqCst) == 0
        },
    )
    .await
    .unwrap();

    assert!(run.stopped_early);
    assert_eq!(run.completed.len(), 2);
    assert_eq!(started.load(Ordering::SeqCst), 2);
    assert_eq!(admitted_cost.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn keyed_review_tasks_serialize_shared_files_but_overlap_distinct_files() {
    let active_files = Arc::new(Mutex::new(HashSet::new()));
    let active_count = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let pending = VecDeque::from([
        ("src/a.rs".to_string(), 0usize),
        ("src/a.rs".to_string(), 1usize),
        ("src/b.rs".to_string(), 2usize),
        ("src/b.rs".to_string(), 3usize),
    ]);

    let completed = run_bounded_review_tasks_keyed(
        pending,
        4,
        |(file, index)| {
            let active_files = Arc::clone(&active_files);
            let active_count = Arc::clone(&active_count);
            let peak = Arc::clone(&peak);
            async move {
                if !active_files.lock().unwrap().insert(file.clone()) {
                    return Err(format!("two review units raced for {file}"));
                }
                let now_active = active_count.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now_active, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(20)).await;
                active_count.fetch_sub(1, Ordering::SeqCst);
                active_files.lock().unwrap().remove(&file);
                Ok(index)
            }
        },
        |_| Ok(()),
        |(file, _)| vec![file.clone()],
    )
    .await
    .unwrap();

    assert_eq!(completed.len(), 4);
    assert_eq!(peak.load(Ordering::SeqCst), 2);
    assert!(active_files.lock().unwrap().is_empty());
}

#[tokio::test]
async fn bounded_review_tasks_journal_completed_work_before_a_failure() {
    let path = temp_journal_path();
    let mut journal = JournalStore::load(&path, 77, "context").unwrap();
    let pending = VecDeque::from([0usize, 1, 2]);

    let error = run_bounded_review_tasks(
        pending,
        2,
        |index| async move {
            match index {
                0 => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    Ok(index)
                }
                1 => {
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    Err("provider failed".to_string())
                }
                _ => {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    Ok(index)
                }
            }
        },
        |index| {
            let outcome = ReviewOutcome {
                index: *index,
                verdict: None,
                method_record: None,
                in_tok: 1,
                out_tok: 1,
                cached_in_tok: 0,
                retry_on_resume: false,
                persisted: false,
            };
            record_outcome(&mut journal, format!("method-{index}"), &outcome)
        },
    )
    .await
    .unwrap_err();

    assert_eq!(error, "provider failed");
    let loaded = JournalStore::load(&path, 77, "context").unwrap();
    assert!(loaded.completed.contains_key("method-0"));
    assert!(!loaded.completed.contains_key("method-1"));
    assert!(loaded.completed.contains_key("method-2"));
    loaded.remove().unwrap();
}
