//! Long-term archive of the audit chain (`[audit_archive]`): each tenant's chain
//! sealed into signed segments in a directory or an S3 bucket, and, with
//! `trim_after_archive`, archived entries trimmed from the store. The archiver itself
//! is shared with Tower's journal archive ([`contextos_adapters::archive`]).

use std::sync::Arc;

pub use contextos_adapters::archive::{
    ArchiveConfig as AuditArchiveConfig, Archiver, Cursor, MIN_KEEP_DAYS, Pending, cursor, run, status,
};
use contextos_audit::AuditWriter;
use contextos_store::{AppendLog, DocumentStore};

use crate::metrics::Metrics;

/// Where objects are named when `prefix` is unset.
pub const DEFAULT_PREFIX: &str = "contextos/audit/";

/// The runtime's archiver: it counts segments in `contextos_audit_archive_segments_total`
/// and trims nothing an audit sink or webhook (`deliveries`, their delivery cursor ids)
/// has not delivered yet.
pub fn archiver<S, L>(
    store: Arc<S>,
    audit: Arc<AuditWriter<L>>,
    metrics: Arc<Metrics>,
    destination: crate::audit_archive_store::Destination,
    config: AuditArchiveConfig,
    tenants: Vec<String>,
    deliveries: Vec<String>,
) -> Archiver<S, L>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    Archiver::new(store, audit, destination, config, DEFAULT_PREFIX, tenants)
        .with_outcomes(Arc::new(move |outcome| metrics.audit_archive(outcome)))
        .with_deliveries(deliveries)
}
