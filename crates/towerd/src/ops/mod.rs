//! Operational console APIs, one module per job, each adding its own routes to
//! [`crate::api::router`] through [`routes`].

use axum::Router;
use contextos_store::{AppendLog, DocumentStore};

use crate::api::Shared;

pub mod access_review;
pub mod activity;
mod activity_query;
mod approval_requests;
mod approval_slack;
pub mod approvals;
mod authority_requests;
pub mod break_glass;
mod case_scope;
pub mod cases;
pub mod compliance;
pub mod dashboard;
pub mod device_rows;
mod endpoint_enrollments;
pub mod endpoint_events;
mod endpoint_findings;
mod endpoint_findings_rules;
mod endpoint_inventory;
mod endpoint_inventory_extensions;
mod endpoint_policies;
mod endpoint_resources;
mod endpoint_rollouts;
mod endpoint_suggestions;
pub mod endpoints;
mod endpoints_list;
mod endpoints_view;
pub mod inbox;
mod incidents;
pub mod inventory;
pub mod lifecycle;
mod policy_studio;
pub(crate) mod readiness;
pub mod revocations;
pub(crate) mod source_refs;
mod sources;
pub mod spend;
pub mod sso;
mod users;

/// The routes of every operational console module.
pub fn routes<S, L>() -> Router<Shared<S, L>>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    Router::new()
        .merge(access_review::routes())
        .merge(approval_requests::routes())
        .merge(approval_slack::routes())
        .merge(authority_requests::routes())
        .merge(activity::routes())
        .merge(endpoint_events::routes())
        .merge(endpoint_findings::routes())
        .merge(endpoint_suggestions::routes())
        .merge(approvals::routes())
        .merge(break_glass::routes())
        .merge(cases::routes())
        .merge(compliance::routes())
        .merge(dashboard::routes())
        .merge(endpoints::routes())
        .merge(endpoint_enrollments::routes())
        .merge(endpoint_policies::routes())
        .merge(policy_studio::routes())
        .merge(endpoint_inventory::routes())
        .merge(endpoint_resources::routes())
        .merge(endpoint_rollouts::routes())
        .merge(inbox::routes())
        .merge(incidents::routes())
        .merge(inventory::routes())
        .merge(lifecycle::routes())
        .merge(readiness::routes())
        .merge(revocations::routes())
        .merge(sources::routes())
        .merge(spend::routes())
        .merge(sso::routes())
        .merge(users::routes())
}
