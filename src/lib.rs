//! # Sniff (`sniff-cli`)
//!
//! Sniff is a compiler-backed slop finder for fast-moving codebases — combining
//! pinned compiler semantic indexes, whole-repository structural & boundary
//! graphs, and exhaustive LLM method reviews.
//!
//! **This crate is distributed primarily as the `sniff` CLI binary.** Its
//! internal library modules are exposed only for integration tests and are not
//! a stable public Rust API.
//!
//! ## Installation
//!
//! ```console
//! cargo install sniff-cli --locked
//! ```
//!
//! ## Quick Usage
//!
//! ```console
//! sniff doctor              # Validate config and discovered files offline
//! sniff --estimate          # Preview method count, runtime, and cost offline
//! sniff                     # Run a full-repository review (writes sniff-report.md)
//! sniff --diff main         # Review changed files with full-repository indexing
//! sniff --only src/api.ts   # Review specific files/dirs with full-repository indexing
//! sniff status              # Inspect durable scan journal offline
//! sniff resume              # Resume an interrupted or budget-paused scan
//! ```
//!
//! See the crate README on [crates.io](https://crates.io/crates/sniff-cli) for
//! provider configuration, optional `[proof]` verification setup, and exit codes.

#[doc(hidden)]
pub mod analyzer;
#[doc(hidden)]
pub mod callgraph;
#[doc(hidden)]
pub mod cli;
#[doc(hidden)]
pub mod completed_run;
#[doc(hidden)]
pub mod config;
#[doc(hidden)]
pub mod config_loader;
pub(crate) mod counterfactual;
#[doc(hidden)]
pub mod env_value;
#[doc(hidden)]
pub mod file_verdicts;
#[doc(hidden)]
pub mod language_adapter;
#[doc(hidden)]
pub mod languages;
#[doc(hidden)]
pub mod llm;
#[doc(hidden)]
pub mod parser;
#[doc(hidden)]
pub mod pricing;
#[doc(hidden)]
pub mod product_contract;
#[doc(hidden)]
pub mod report_types;
#[doc(hidden)]
pub mod reporter;
pub(crate) mod repository_proof;
#[path = "analyzer_journal.rs"]
pub(crate) mod review_journal;
#[doc(hidden)]
pub mod roles;
pub(crate) mod sandbox;
pub(crate) mod scan_lock;
#[doc(hidden)]
pub mod scorer;
pub(crate) mod semantic_cache;
#[doc(hidden)]
pub mod semantic_index;
pub(crate) mod semantic_index_merge;
#[doc(hidden)]
pub mod semantic_index_scip;
pub(crate) mod semantic_indexer_doctor;
pub(crate) mod semantic_indexer_installation;
pub(crate) mod semantic_indexer_installer;
pub(crate) mod semantic_indexer_manifest;
pub(crate) mod semantic_indexer_runner;
#[doc(hidden)]
pub mod semantic_method_join;
#[doc(hidden)]
pub mod signal_layers;
#[doc(hidden)]
pub mod slop_cases;
pub(crate) mod slop_reason;
#[doc(hidden)]
pub mod source_privacy;
#[doc(hidden)]
pub mod symbol_graph;
#[doc(hidden)]
pub mod synthesis;
#[doc(hidden)]
pub mod types;
#[doc(hidden)]
pub mod walker;
