//! Model judgment for the decisions rules cannot settle.
//!
//! ContextOS decides what is certain with rules: identity, budgets, approvals, hard
//! denials. Some questions have no rule: does this text try to redirect the agent, does
//! this action fit the task, what would this script do? The runtimes have a port for each
//! (`[providers.action_monitor]`, `[providers.result_screening]`, the endpoint's
//! `[evaluator]`); this service answers all three with a model.
//!
//! - A fast model judges first. What it finds risky or is unsure of goes to a strong one.
//! - A judge can only make a decision stricter: that is all the ports allow.
//! - Known secret formats are redacted before anything is sent to the model.
//! - No usable answer (an outage, a refusal, a cut-off reply) is an error, never a pass,
//!   and the runtime then applies its own `on_unavailable`.
//! - In `shadow` mode, the default, the judge records what it would have said and
//!   answers neutrally, so it can be measured before it counts.
//! - What people decided about the actions it judged can be learned from ([`learn`]): it
//!   measures the judge, and gives it precedents. Both are opt-in.
//! - Before a tool is admitted, it suggests the risk values of its manifest to the person
//!   who reviews it ([`rate`]).
//! - It drafts a policy from text people wrote, for a person to review ([`policy`]).

pub mod cases;
pub mod config;
pub mod eval;
pub mod judge;
pub mod learn;
pub mod measure;
pub mod model;
pub mod policy;
pub mod policy_prompts;
pub mod precedents;
pub mod prompts;
pub mod rate;
pub mod service;
pub mod table;
