//! `[journal_archive]`: Tower's journal sealed into signed segments in a directory or
//! an S3 bucket, exactly as a runtime archives its audit chain (the same archiver,
//! [`contextos_adapters::archive`]), and, with `trim_after_archive`, archived entries
//! trimmed from the store once they are read back and older than `keep_days`.
//!
//! Every replica runs it: a segment's range is claimed by compare-and-swap before it
//! is written and a replica finishing another's segment writes the same bytes, and the
//! store's anchor only moves forward, so replicas never write or trim twice. Segments
//! are named `<prefix>tower/<first>-<last>.jsonl` (default prefix
//! `contextos/tower-journal/`) and verify offline with
//! `ctx audit-verify-archive --keys` against `GET /api/journal/keys`.

use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use contextos_adapters::archive::{Archiver, cursor};
use contextos_store::{AppendLog, DocumentStore};

use crate::Tower;
use crate::records::NAMESPACE;

/// Where objects are named when `prefix` is unset.
pub const DEFAULT_PREFIX: &str = "contextos/tower-journal/";

/// The journal's archiver when `[journal_archive]` is set; credentials are read
/// through `env`.
pub fn archiver<S, L>(
    tower: &Tower<S, L>,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Option<Archiver<S, L>>, String>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let Some(config) = tower.config.journal_archive.clone() else {
        return Ok(None);
    };
    let destination = config.destination(env, tower.config.server.development)?;
    Ok(Some(Archiver::new(
        tower.records.store().clone(),
        tower.records.journal_writer(),
        destination,
        config,
        DEFAULT_PREFIX,
        vec![NAMESPACE.to_owned()],
    )))
}

/// Starts archiving the journal when `[journal_archive]` is set.
pub fn spawn<S, L>(tower: &Arc<Tower<S, L>>, env: &dyn Fn(&str) -> Option<String>) -> Result<(), String>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    if let Some(archiver) = archiver(tower, env)? {
        tokio::spawn(contextos_adapters::archive::run(
            archiver,
            Arc::new(AtomicBool::new(true)),
        ));
    }
    Ok(())
}

/// The journal archive's gauges for `/metrics`: entries waiting to be archived, and how
/// far the store is trimmed. Empty without `[journal_archive]` or when the store does
/// not answer.
pub async fn metrics<S: DocumentStore, L: AppendLog>(tower: &Tower<S, L>) -> String {
    if tower.config.journal_archive.is_none() {
        return String::new();
    }
    let log = tower.records.journal().log();
    let (Ok(head), Ok(archived), Ok(anchor)) = (
        log.head(NAMESPACE).await,
        cursor(tower.records.store().as_ref(), NAMESPACE).await,
        log.anchor(NAMESPACE).await,
    ) else {
        return String::new();
    };
    let head = head.map_or(0, |r| r.sequence);
    let archived = archived.map_or(0, |c| c.next_sequence.saturating_sub(1));
    let mut out = String::new();
    out.push_str("# HELP towerd_journal_archive_waiting Journal entries not yet archived.\n");
    out.push_str("# TYPE towerd_journal_archive_waiting gauge\n");
    let _ = writeln!(out, "towerd_journal_archive_waiting {}", head.saturating_sub(archived));
    out.push_str("# HELP towerd_journal_trimmed_through Last journal entry trimmed from the store after archiving.\n");
    out.push_str("# TYPE towerd_journal_trimmed_through gauge\n");
    let _ = writeln!(
        out,
        "towerd_journal_trimmed_through {}",
        anchor.map_or(0, |a| a.row.sequence)
    );
    out
}
