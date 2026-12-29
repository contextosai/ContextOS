//! ContextOS for coding agents: the endpoint side of the boundary.
//!
//! A coding agent on a developer's machine proposes shell commands, file edits and
//! MCP calls rather than typed capabilities. This crate derives what such a call
//! means ([`observation`], [`analyze`]), finds the secrets it would move
//! ([`secrets`]) and decides it against the organization's policy.

pub mod activity;
pub mod agent_coverage;
pub mod agent_policy;
pub mod agents;
#[cfg(test)]
mod agents_tests;
pub mod analyze;
#[cfg(test)]
mod analyzer_gaps_tests;
pub mod approval;
pub mod approver;
pub mod authority;
pub mod bundle;
pub mod confine;
mod copies;
#[cfg(test)]
mod copies_tests;
pub mod coverage;
pub mod decide;
pub mod dispatch;
#[cfg(test)]
mod dispatch_tests;
pub mod drift;
#[cfg(test)]
mod egress_tests;
pub mod engine;
pub mod evaluator;
#[cfg(test)]
mod evasion_tests;
pub mod executor;
pub mod fleet;
pub mod grant;
#[cfg(test)]
mod grant_tests;
pub mod guarantees;
pub mod health;
pub mod hook;
#[cfg(test)]
mod integrity_review_tests;
#[cfg(test)]
mod integrity_tests;
pub mod inventory;
pub mod inventory_extensions;
mod issue;
pub mod ledger;
#[cfg(test)]
mod ledger_edge_tests;
pub mod limits;
pub mod mcp;
pub mod obligation;
pub mod observation;
pub mod observe;
pub mod operator;
pub mod paths;
pub mod pause;
pub mod policy;
pub mod posture;
#[cfg(test)]
mod recovery_tests;
pub mod resources;
#[cfg(test)]
mod route_tests;
pub mod scope;
pub mod secrets;
pub mod service;
pub mod shell;
pub mod store;
pub mod system;
pub mod system_files;
pub mod unread;
pub mod verification;
pub mod workaround;

/// The analyzer version recorded in every observation's provenance.
pub const ANALYZER_VERSION: &str = concat!("contextos-endpoint/", env!("CARGO_PKG_VERSION"));
