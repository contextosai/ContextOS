//! Arguments of `ctx scan-findings`.

use std::path::PathBuf;

use clap::Subcommand;

#[derive(Subcommand)]
pub enum ScanFindingsCommand {
    /// Read scanners' SARIF 2.1.0 reports into the findings ledger: each result becomes
    /// a finding with a stable id, a severity and where it was first and last seen.
    Import {
        /// SARIF files, one scan each (repeatable).
        #[arg(long = "sarif", required = true)]
        sarif: Vec<PathBuf>,
        /// The ledger file (created if missing), kept with the repository.
        #[arg(long)]
        ledger: PathBuf,
        /// The commit the scan read.
        #[arg(long)]
        commit: String,
        /// Sign each scan with the 32-byte seed (hex) in this environment variable:
        /// the scanner's CI run holds it, and the gate's `scan_keys` trust it.
        #[arg(long)]
        signing_key_env: Option<String>,
        /// The key id the signature carries.
        #[arg(long, default_value = "ci")]
        kid: String,
    },
    /// Record what was decided about a finding: fixed (with the change, its tests and
    /// an independent review), an accepted risk (with an approver and an expiry), or a
    /// false positive (with a reviewer).
    Resolve {
        id: String,
        #[arg(long)]
        ledger: PathBuf,
        /// Sign the decision with this approver key (`ctx endpoint approver init`):
        /// its id must be the person the decision names as deciding it.
        #[command(flatten)]
        signer: crate::endpoint_args::Signer,
        #[command(subcommand)]
        disposition: Disposition,
    },
    /// Findings by state and severity, and what the gate would say.
    Status {
        #[arg(long)]
        ledger: PathBuf,
    },
    /// Release gate: fails on open findings at or above the blocking severity, fixes
    /// without tests or independent review, a fixed finding the scan still reports,
    /// expired or self-approved risk acceptances, and a scan of another commit. Writes
    /// the release evidence either way.
    Gate {
        #[arg(long)]
        ledger: PathBuf,
        /// The commit being released (default: `git rev-parse HEAD`); it must be the
        /// checked-out commit, and every scanner's latest scan must be of it.
        #[arg(long)]
        commit: Option<String>,
        /// `{block_severity?, require_tests?, require_review?, max_accept_days?,
        /// require_fix_link?}`; defaults when absent.
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Where to write the release evidence (JSON).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Sign the evidence with the 32-byte seed (hex) in this environment variable.
        #[arg(long)]
        signing_key_env: Option<String>,
        #[arg(long, default_value = "ci")]
        kid: String,
    },
    /// Check a signed release evidence file against the public key that signed it.
    VerifyEvidence {
        #[arg(long)]
        evidence: PathBuf,
        #[arg(long)]
        public_key: String,
    },
}

#[derive(Subcommand, Clone)]
pub enum Disposition {
    /// Fixed by a change.
    Fixed {
        /// The commit that fixes it.
        #[arg(long)]
        commit: String,
        /// The change request (a pull request URL or reference).
        #[arg(long)]
        change: Option<String>,
        /// Evidence that the tests pass with the fix (a CI run URL or reference).
        #[arg(long)]
        tests: Option<String>,
        /// Who made the fix: a person, or a coding agent and the session it ran in.
        #[arg(long)]
        author: String,
        /// Who reviewed the change; must not be the author.
        #[arg(long)]
        reviewed_by: Option<String>,
        /// A ContextOS endpoint session the fix was made in: its journal is verified
        /// and its head recorded, so the evidence shows the agent's actions were decided.
        #[arg(long)]
        agent_session: Option<String>,
    },
    /// Accepted as a risk until a date.
    Accepted {
        #[arg(long)]
        reason: String,
        #[arg(long)]
        requested_by: String,
        /// Who accepted it; must not be who asked.
        #[arg(long)]
        approved_by: String,
        /// Until when (`YYYY-MM-DD`).
        #[arg(long)]
        until: String,
    },
    /// Not a vulnerability.
    FalsePositive {
        #[arg(long)]
        reason: String,
        #[arg(long)]
        reviewed_by: String,
    },
    /// Withdraw the recorded disposition.
    Reopen {
        #[arg(long)]
        reason: String,
    },
}
