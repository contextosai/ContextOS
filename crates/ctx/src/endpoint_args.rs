//! Arguments of `ctx endpoint`: ContextOS for coding agents on this machine.

use std::path::PathBuf;

use clap::{Subcommand, ValueEnum};

#[derive(Clone, Copy, ValueEnum)]
pub enum Agent {
    ClaudeCode,
    Codex,
    Cursor,
}

impl Agent {
    /// The integration's name, as hooks and reports spell it.
    pub fn name(self) -> &'static str {
        match self {
            Self::ClaudeCode => contextos_endpoint::hook::AGENT,
            Self::Codex => contextos_endpoint::agents::CODEX,
            Self::Cursor => contextos_endpoint::agents::CURSOR,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Scope {
    /// This user, every project (`~/.claude/settings.json`, `~/.codex/hooks.json`,
    /// `~/.cursor/hooks.json`).
    User,
    /// The repository's settings (`.claude/settings.json`, `.codex/hooks.json`,
    /// `.cursor/hooks.json`).
    Project,
    /// Managed settings, which a user cannot override: printed for an administrator
    /// or MDM to install, never written.
    Managed,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum Reconciled {
    /// The held action took effect.
    Applied,
    /// The held action did not take effect.
    NotApplied,
}

/// What `ctx endpoint service` asks the service.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum ServiceAction {
    Health,
    Sweep,
    Reload,
    Stop,
}

#[derive(Subcommand)]
pub enum EndpointCommand {
    /// Answer one agent hook event read from standard input (run by the agent).
    Hook {
        agent: Agent,
        /// Seconds to wait for the endpoint service; `install` sets it below the
        /// agent's own hook timeout.
        #[arg(long)]
        wait: Option<u64>,
    },
    /// Run the endpoint service in the foreground: hooks become its clients.
    Serve {
        /// The socket; default `$CONTEXTOS_ENDPOINT_SOCKET`, else `endpointd.sock`
        /// in the state directory.
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Ask the running endpoint service for its health, or to sweep, reload or stop.
    Service { action: ServiceAction },
    /// Enroll this device with Tower, with an enrollment token an operator issued.
    Enroll {
        /// Tower's base URL (HTTPS, or HTTP to localhost).
        #[arg(long)]
        tower: String,
        /// The environment variable holding the enrollment token.
        #[arg(long, default_value = "CONTEXTOS_ENROLLMENT_TOKEN")]
        token_env: String,
    },
    /// Report coverage, policy and health to Tower, and install the policy it assigned.
    Report,
    /// Analyse and decide one proposed tool call without recording it.
    Check {
        /// A shell command (shorthand for `--tool Bash --input '{"command": …}'`).
        #[arg(long, conflicts_with_all = ["tool", "input"])]
        command: Option<String>,
        #[arg(long)]
        tool: Option<String>,
        /// The tool input as JSON.
        #[arg(long)]
        input: Option<String>,
        #[arg(long)]
        cwd: Option<PathBuf>,
        /// Decide with this session's labels and holds.
        #[arg(long)]
        session: Option<String>,
    },
    /// Run a decided command from its ticket (the executor route rewrites calls to this).
    Exec {
        #[arg(long)]
        ticket: String,
    },
    /// Coverage of the agents on this machine, the policy in force, holds and authorizations.
    Status {
        #[arg(long)]
        cwd: Option<PathBuf>,
    },
    /// Send the installed hook a synthetic call the policy must deny (`protected`
    /// needs a passing probe from the last 7 days, bound to what is in force now);
    /// with `--live`, also ask the agent itself to run a canary command that must
    /// be denied and not run.
    Verify {
        #[arg(long)]
        cwd: Option<PathBuf>,
        /// Also verify with the agent itself: it is run once with a prompt.
        #[arg(long)]
        live: bool,
        /// The agent's non-interactive command line; the prompt is its last argument.
        #[arg(long, default_value = "claude -p")]
        agent_command: String,
        /// Seconds the agent may take.
        #[arg(long, default_value_t = 300)]
        timeout: u64,
    },
    /// Install the agent integration's hooks.
    Install {
        agent: Agent,
        #[arg(long, value_enum, default_value = "user")]
        scope: Scope,
        #[arg(long)]
        cwd: Option<PathBuf>,
        /// Seconds the agent waits for each hook answer.
        #[arg(long, default_value_t = 30)]
        timeout: u64,
    },
    /// Install, upgrade, roll back, check or remove a managed (system-wide) endpoint:
    /// the service, the pin, the service definition and the managed hooks.
    System {
        #[command(subcommand)]
        action: SystemAction,
    },
    /// Remove the agent integration's hooks.
    Uninstall {
        agent: Agent,
        #[arg(long, value_enum, default_value = "user")]
        scope: Scope,
        #[arg(long)]
        cwd: Option<PathBuf>,
    },
    /// Grant a task explicit authority: the environments and operations it may change.
    Authorize {
        /// What the task is, in your words.
        #[arg(long)]
        task: String,
        /// An environment the task may change (repeatable).
        #[arg(long = "env")]
        environments: Vec<String>,
        /// A consequential operation it may perform: cloud_mutate, cloud_destroy,
        /// git_push, publish, network_upload (repeatable).
        #[arg(long = "op")]
        operations: Vec<String>,
        /// The repository it applies to (default: the current one).
        #[arg(long)]
        repo: Option<PathBuf>,
        /// How long it lasts (`30m`, `2h`, `1d`).
        #[arg(long = "for", default_value = "2h")]
        duration: String,
        #[command(flatten)]
        signer: Signer,
    },
    /// Revoke a task authorization (`auth_…`), an approval or execution grant
    /// (`apr-…`), or the waiting approval of an action digest (`sha256:…`).
    Revoke { id: String },
    /// Approve one exact action by its digest, once.
    Approve {
        digest: String,
        #[arg(long = "for", default_value = "10m")]
        duration: String,
        #[arg(long, default_value = "")]
        note: String,
        /// Let any session use it; by default it is bound to the session that asked.
        #[arg(long)]
        any_session: bool,
        /// The session whose review it answers, when several sessions were asked.
        #[arg(long)]
        session: Option<String>,
        #[command(flatten)]
        signer: Signer,
    },
    /// Approver keys: what approvals and task authorizations must be signed with.
    Approver {
        #[command(subcommand)]
        command: ApproverCommand,
    },
    /// List actions held because their outcome is unknown, and operations in flight.
    Holds,
    /// Hold every claimed operation past its deadline, from any session.
    Recover,
    /// Stop enforcing for a while, if the organization's policy allows it
    /// (`[pause]`): decisions are still journaled, and Tower sees the pause. Needs an
    /// approver's signature wherever an approval does.
    Pause {
        #[arg(long)]
        minutes: u32,
        #[arg(long)]
        reason: String,
        #[command(flatten)]
        signer: Signer,
    },
    /// End a pause.
    Resume,
    /// Resolve a hold after checking what happened.
    Reconcile {
        hold: String,
        #[arg(long, value_enum)]
        outcome: Reconciled,
        /// What you checked (a deployment's revision, a remote's commit).
        #[arg(long)]
        evidence: String,
        #[command(flatten)]
        signer: Signer,
    },
    /// Pin or inspect MCP server configurations.
    Mcp {
        #[command(subcommand)]
        command: McpCommand,
    },
    /// Sign, trust, install or show endpoint policies.
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
    /// Verify a session journal's hash chain.
    Journal { session: String },
}

/// How an approval or authorization is signed, when the trust file lists approvers.
#[derive(clap::Args, Debug, Clone, Default)]
pub struct Signer {
    /// The approver key to sign with (default: the only one in ~/.contextos/approvers).
    #[arg(long)]
    pub approver: Option<String>,
    /// Read the passphrase from this environment variable instead of the terminal.
    /// For automation outside an agent session only: an agent sees its environment.
    #[arg(long)]
    pub passphrase_env: Option<String>,
}

#[derive(Subcommand)]
pub enum ApproverCommand {
    /// Create an approver key, encrypted under a passphrase you type.
    Init {
        #[arg(long)]
        kid: String,
        #[command(flatten)]
        signer: Signer,
    },
    /// Require approvals and authorizations signed by this key (adds it to trust.json).
    Trust {
        #[arg(long)]
        kid: String,
        #[arg(long)]
        public_key: String,
    },
}

#[derive(Subcommand)]
pub enum McpCommand {
    /// Pin the current configuration of servers (all when none named).
    Pin {
        #[arg(long = "server")]
        servers: Vec<String>,
        #[arg(long)]
        cwd: Option<PathBuf>,
    },
    /// Each configured server against its pin.
    Status {
        #[arg(long)]
        cwd: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub enum PolicyCommand {
    /// Wrap a policy in a signed bundle (the seed is read from an environment variable).
    Sign {
        policy: PathBuf,
        #[arg(long)]
        issuer: String,
        #[arg(long)]
        kid: String,
        #[arg(long, default_value = "CONTEXTOS_POLICY_SEED")]
        seed_env: String,
        /// How long endpoints may use it without a newer bundle (`72h`).
        #[arg(long = "valid-for", default_value = "72h")]
        valid_for: String,
        /// The fleet kill switch: deny every action but reads.
        #[arg(long)]
        suspend: bool,
    },
    /// The public key for a signing seed, to pass to `trust` on each endpoint.
    Key {
        #[arg(long)]
        kid: String,
        #[arg(long, default_value = "CONTEXTOS_POLICY_SEED")]
        seed_env: String,
    },
    /// Trust a key for policy bundles.
    Trust {
        #[arg(long)]
        kid: String,
        #[arg(long)]
        public_key: String,
    },
    /// Install a signed bundle after verifying it under the trusted keys.
    Install { bundle: PathBuf },
    /// The policy in force, its source and digest.
    Show,
}

/// Where and how a managed installation runs.
#[derive(clap::Args, Clone)]
pub struct Target {
    /// Stage the installation under this directory instead of the running system:
    /// no users, groups or service manager are touched (for packaging and tests).
    #[arg(long, default_value = "/")]
    pub root: PathBuf,
    /// Do not start, restart or stop the service (or check it after).
    #[arg(long)]
    pub no_start: bool,
}

#[derive(Subcommand)]
pub enum SystemAction {
    /// Install a signed package as a managed endpoint (as root).
    Install {
        /// The `ctx` executable to install.
        #[arg(long)]
        package: PathBuf,
        /// Its signature (`ctx endpoint system sign-package`).
        #[arg(long)]
        signature: PathBuf,
        /// A key packages must be signed with, `KID=BASE64` (repeatable); upgrades
        /// accept only these.
        #[arg(long = "package-key", required = true)]
        package_keys: Vec<String>,
        /// The service's user (created on Linux when missing).
        #[arg(long, default_value = "contextos-endpoint")]
        service_user: String,
        /// A user whose agents the service governs (repeatable).
        #[arg(long = "agent-user")]
        agent_users: Vec<String>,
        /// The policy to start with; default: a `managed` policy for the agent users.
        #[arg(long)]
        policy: Option<PathBuf>,
        /// The agent's hook timeout in seconds.
        #[arg(long, default_value_t = 30)]
        timeout: u64,
        /// Enroll with this Tower after installing.
        #[arg(long)]
        tower: Option<String>,
        /// The environment variable holding the enrollment token.
        #[arg(long, default_value = "CONTEXTOS_ENROLLMENT_TOKEN")]
        token_env: String,
        /// Staged installs only: the service's uid (default: this user's).
        #[arg(long)]
        service_uid: Option<u32>,
        #[command(flatten)]
        target: Target,
    },
    /// Install a newer signed package; the service is restarted and checked, and the
    /// previous version restored if it does not come up healthy.
    Upgrade {
        #[arg(long)]
        package: PathBuf,
        #[arg(long)]
        signature: PathBuf,
        #[command(flatten)]
        target: Target,
    },
    /// Switch back to the previous version.
    Rollback {
        #[command(flatten)]
        target: Target,
    },
    /// Check the installation: pin, executable, service definition, managed hooks,
    /// and the service's health.
    Check {
        #[command(flatten)]
        target: Target,
    },
    /// Remove the service, the pin, the managed hooks and the installed versions. The
    /// state (policy, ledger, journal) is kept unless `--purge`.
    Uninstall {
        #[arg(long)]
        purge: bool,
        #[command(flatten)]
        target: Target,
    },
    /// Sign a package for installation.
    SignPackage {
        #[arg(long)]
        package: PathBuf,
        #[arg(long)]
        version: String,
        #[arg(long)]
        kid: String,
        /// The environment variable holding the signing seed (64 hex characters).
        #[arg(long, default_value = "CONTEXTOS_PACKAGE_SEED")]
        seed_env: String,
    },
}
