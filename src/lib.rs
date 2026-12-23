//! # Sniff (`sniff-cli`)
//!
//! Sniff is a fast, pure-Rust contract and structural slop analyzer for Python, TypeScript/JavaScript,
//! and Rust codebases.
//!
//! **This crate is distributed primarily as the `sniff` CLI binary.** Its internal library modules
//! are exposed for integration testing and are not a stable public Rust API.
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
//! sniff doctor              # Validate config, discovered files, and provider readiness
//! sniff                     # Run full contract + structural slop scan (writes sniff-report.md)
//! sniff --offline           # Run $0 deterministic static analysis without an API key
//! sniff --diff main         # Scope findings to files changed relative to main
//! sniff --only src/api.ts   # Scope findings to specific files/dirs with full-repo context
//! sniff --check contracts   # Check broken contracts only (or `--check slop`)
//! sniff --format json       # Emit structured JSON to stdout and sniff-report.json
//! ```

#[doc(hidden)]
pub mod cli;
#[doc(hidden)]
pub mod config;
#[doc(hidden)]
pub mod config_loader;
pub(crate) mod engine;
pub(crate) mod env_value;
