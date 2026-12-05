//! Controlled execution: ContextOS runs the decided command itself.
//!
//! In hook mode the agent runs a command after the endpoint said yes; what runs is
//! whatever the agent's shell resolves at that moment. With `[executor] route` set,
//! the endpoint instead rewrites the agent's call to `ctx endpoint exec --ticket <id>`.
//! The ticket binds the exact command, working directory and the resolution digest
//! of the resources it acts on. Executing it:
//!
//! 1. consumes the ticket (single use, expires after `ticket_ttl_secs`);
//! 2. analyses the command again and refuses it if any resolved resource changed
//!    (a symlink swapped, a kubeconfig switched, a remote re-pointed);
//! 3. runs it with a scrubbed environment (`env_allow`) plus only the scoped
//!    credentials whose operations and hosts match the decided action;
//! 4. optionally under a confinement (`macos-sandbox`, `linux-bubblewrap`, or an
//!    operator `wrapper` such
//!    as a container runner) that limits writes to the permitted roots and denies
//!    the network to commands that were not decided to use it;
//! 5. kills the process group at `timeout_secs`, redacts secrets from the output and
//!    records the outcome. A consequential command that timed out or was killed
//!    becomes a hold: its outcome is unknown and a repeat needs reconciliation.
//!
//! The executor runs as the developer's user. It confines what it starts, not the
//! agent itself; an agent that can run arbitrary commands outside the executor is
//! limited only by the hook. Deployments needing more run the agent in a container
//! with the executor as its only route to credentials and the network.

use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::confine::{BWRAP, bubblewrap_args, sandbox_profile};
use crate::observation::OpKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Route {
    /// Hook mode only: the agent runs what was decided.
    #[default]
    Off,
    /// Consequential and unresolved shell commands go through the executor.
    Consequential,
    /// Every shell command goes through the executor.
    Shell,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Confinement {
    #[default]
    None,
    /// macOS `sandbox-exec` with a generated profile.
    MacosSandbox,
    /// Linux bubblewrap (`bwrap`): the filesystem read-only except the permitted
    /// roots, and no network unless the command was decided to use it.
    LinuxBubblewrap,
}

/// A credential the executor injects only into commands that need it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedCredential {
    pub name: String,
    /// The variable the command receives.
    pub env: String,
    /// Where the executor reads it: an environment variable of the executor's own
    /// process, or a file the agent is denied (list it in `[files] sensitive`).
    #[serde(default)]
    pub from_env: Option<String>,
    #[serde(default)]
    pub from_file: Option<PathBuf>,
    /// Operations it is for (`git_push`, `cloud_mutate`, …).
    pub operations: Vec<OpKind>,
    /// Hosts or targets (globs) it is for; empty for any target of those operations.
    #[serde(default)]
    pub targets: Vec<String>,
}

fn ten_minutes() -> u64 {
    600
}
fn one_minute() -> u64 {
    60
}
fn default_env_allow() -> Vec<String> {
    [
        "PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TERM", "TMPDIR", "SHELL", "TZ",
    ]
    .map(String::from)
    .to_vec()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutorConfig {
    #[serde(default)]
    pub route: Route,
    #[serde(default = "ten_minutes")]
    pub timeout_secs: u64,
    #[serde(default = "one_minute")]
    pub ticket_ttl_secs: u64,
    #[serde(default)]
    pub confinement: Confinement,
    /// A command prefix the executor runs commands under (a container runner).
    #[serde(default)]
    pub wrapper: Vec<String>,
    /// Environment variables passed through to commands.
    #[serde(default = "default_env_allow")]
    pub env_allow: Vec<String>,
    #[serde(default)]
    pub credentials: Vec<ScopedCredential>,
    /// Credential stores a confinement leaves readable (`~/.ssh` for Git over SSH);
    /// every other one is hidden from confined commands.
    #[serde(default)]
    pub readable: Vec<String>,
}

impl Default for ExecutorConfig {
    fn default() -> Self {
        Self {
            route: Route::Off,
            timeout_secs: ten_minutes(),
            ticket_ttl_secs: one_minute(),
            confinement: Confinement::None,
            wrapper: Vec::new(),
            env_allow: default_env_allow(),
            credentials: Vec::new(),
            readable: Vec::new(),
        }
    }
}

impl ExecutorConfig {
    /// Whether scripts, build tools and inline code the hook cannot read run confined:
    /// every shell command goes through the executor, under the macOS sandbox,
    /// bubblewrap on Linux, or a container wrapper. Otherwise they run with the
    /// user's full rights.
    #[must_use]
    pub fn confines_opaque_code(&self) -> bool {
        self.route == Route::Shell && (self.confinement != Confinement::None || !self.wrapper.is_empty())
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.timeout_secs == 0 || self.ticket_ttl_secs == 0 {
            return Err("executor: timeout_secs and ticket_ttl_secs must be positive".into());
        }
        for c in &self.credentials {
            if c.from_env.is_some() == c.from_file.is_some() {
                return Err(format!(
                    "executor credential {}: set exactly one of from_env or from_file",
                    c.name
                ));
            }
            if c.operations.is_empty() {
                return Err(format!("executor credential {}: name the operations it is for", c.name));
            }
        }
        if self.confinement == Confinement::MacosSandbox && !cfg!(target_os = "macos") {
            return Err("executor: macos-sandbox confinement needs macOS".into());
        }
        if self.confinement == Confinement::LinuxBubblewrap && !cfg!(target_os = "linux") {
            return Err("executor: linux-bubblewrap confinement needs Linux".into());
        }
        Ok(())
    }
}

/// A decided command waiting for the executor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ticket {
    pub id: String,
    pub session_id: String,
    pub tool_call_id: Option<String>,
    pub command: String,
    pub cwd: String,
    pub action_digest: String,
    pub resolution_digest: String,
    /// Consequential operation targets, for holds.
    pub targets: Vec<String>,
    /// Operations and their targets, for scoped credentials.
    pub operations: Vec<(OpKind, String)>,
    /// The decided action uses the network.
    pub network: bool,
    /// Permitted write roots.
    pub roots: Vec<String>,
    pub expires_at: u64,
    /// The digest of the policy that decided the action; any other policy in force
    /// at dispatch refuses the ticket.
    #[serde(default)]
    pub policy_digest: String,
    /// The decision asked for a person's review (an evaluator's flag included): the
    /// ticket runs only with a ContextOS approval of the action.
    #[serde(default)]
    pub review: bool,
    /// A ContextOS approval of the action was used when the ticket was issued.
    #[serde(default)]
    pub approved: bool,
}

/// What happened when the executor ran a command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub enum Outcome {
    Completed {
        code: i32,
    },
    Failed {
        code: i32,
    },
    /// Killed at the timeout or by a signal: any effect it had is unknown.
    Unknown {
        reason: String,
    },
    /// Not started.
    Refused {
        reason: String,
    },
}

/// Reads a scoped credential's value.
fn credential_value(c: &ScopedCredential) -> Option<String> {
    if let Some(var) = &c.from_env {
        return std::env::var(var).ok();
    }
    c.from_file
        .as_ref()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|s| s.trim().to_string())
}

/// The credentials a ticket's operations qualify for: every operation of the kinds
/// a credential is for must target one of its `targets` (see [`crate::scope`]), and
/// the command must be a single simple command, since every command of
/// `git push … && curl …` would receive the variable.
#[must_use]
pub fn credentials_for<'a>(config: &'a ExecutorConfig, ticket: &Ticket) -> Vec<&'a ScopedCredential> {
    let script = crate::shell::parse(&ticket.command);
    if script.all_commands().len() != 1 || !script.all_unparsed().is_empty() {
        return Vec::new();
    }
    config
        .credentials
        .iter()
        .filter(|c| {
            let relevant: Vec<&(OpKind, String)> = ticket
                .operations
                .iter()
                .filter(|(kind, _)| c.operations.contains(kind))
                .collect();
            !relevant.is_empty()
                && (c.targets.is_empty()
                    || relevant
                        .iter()
                        .all(|(kind, target)| c.targets.iter().any(|g| crate::scope::matches(*kind, g, target))))
        })
        .collect()
}

/// Output kept of a command.
const MAX_OUTPUT: u64 = 8 * 1024 * 1024;

/// Runs a ticket's command; returns its outcome, standard output and error.
pub fn run(config: &ExecutorConfig, ticket: &Ticket) -> (Outcome, Vec<u8>, Vec<u8>) {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    run_in(config, ticket, home.as_deref())
}

/// [`run`] for the user whose home directory is `home`.
fn run_in(config: &ExecutorConfig, ticket: &Ticket, home: Option<&Path>) -> (Outcome, Vec<u8>, Vec<u8>) {
    let mut argv: Vec<String> = config.wrapper.clone();
    let profile;
    let hidden = crate::confine::hidden(config, home);
    match config.confinement {
        Confinement::MacosSandbox => {
            profile = sandbox_profile(ticket, &hidden);
            argv.extend(["/usr/bin/sandbox-exec".into(), "-p".into(), profile]);
        }
        Confinement::LinuxBubblewrap => {
            // Missing bubblewrap refuses the command rather than running it unconfined.
            let Some(bwrap) = BWRAP.iter().find(|p| Path::new(p).is_file()) else {
                return (
                    Outcome::Refused {
                        reason: format!(
                            "linux-bubblewrap confinement: bwrap not found at {}",
                            BWRAP.join(" or ")
                        ),
                    },
                    Vec::new(),
                    Vec::new(),
                );
            };
            argv.extend(bubblewrap_args(bwrap, ticket, &hidden));
        }
        Confinement::None => {}
    }
    argv.extend(["/bin/sh".into(), "-c".into(), ticket.command.clone()]);
    let mut command = Command::new(&argv[0]);
    command
        .args(&argv[1..])
        .current_dir(Path::new(&ticket.cwd))
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    for var in &config.env_allow {
        if let Ok(value) = std::env::var(var) {
            command.env(var, value);
        }
    }
    for c in credentials_for(config, ticket) {
        if let Some(value) = credential_value(c) {
            command.env(&c.env, value);
        }
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) => {
            return (
                Outcome::Refused {
                    reason: format!("could not start: {e}"),
                },
                Vec::new(),
                Vec::new(),
            );
        }
    };
    let pid = child.id();
    let mut out = child.stdout.take();
    let mut err = child.stderr.take();
    let read_out = std::thread::spawn(move || drain(out.as_mut()));
    let read_err = std::thread::spawn(move || drain(err.as_mut()));
    let deadline = Instant::now() + Duration::from_secs(config.timeout_secs);
    // The whole process group: a command's children must not outlive it, and a
    // background job left holding the output pipes would otherwise keep the readers
    // (and the hook) waiting. `--` makes the negative pid a group on every `kill`.
    let kill_group = || {
        let _ = Command::new("kill")
            .args(["-KILL", "--", &format!("-{pid}")])
            .stderr(Stdio::null())
            .status();
    };
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                kill_group();
                break Some(status);
            }
            Ok(None) if Instant::now() >= deadline => {
                kill_group();
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(_) => break None,
        }
    };
    let stdout = read_out.join().unwrap_or_default();
    let stderr = read_err.join().unwrap_or_default();
    let outcome = match status.and_then(|s| s.code()) {
        Some(0) => Outcome::Completed { code: 0 },
        Some(code) => Outcome::Failed { code },
        None if status.is_some() => Outcome::Unknown {
            reason: "ended by a signal".into(),
        },
        None => Outcome::Unknown {
            reason: format!("killed at the {} s timeout", config.timeout_secs),
        },
    };
    (outcome, stdout, stderr)
}

fn drain(pipe: Option<&mut impl Read>) -> Vec<u8> {
    let mut buf = Vec::new();
    if let Some(pipe) = pipe {
        let _ = pipe.take(MAX_OUTPUT).read_to_end(&mut buf);
        // Keep reading so the child never blocks on a full pipe.
        let _ = std::io::copy(pipe, &mut std::io::sink());
    }
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ticket(command: &str, cwd: &Path) -> Ticket {
        Ticket {
            id: "t".into(),
            session_id: "s".into(),
            tool_call_id: None,
            command: command.into(),
            cwd: cwd.to_string_lossy().into_owned(),
            action_digest: String::new(),
            resolution_digest: String::new(),
            targets: Vec::new(),
            operations: vec![(OpKind::GitPush, "origin/feature".into())],
            network: false,
            roots: vec![cwd.to_string_lossy().into_owned()],
            expires_at: u64::MAX,
            policy_digest: String::new(),
            review: false,
            approved: false,
        }
    }

    #[test]
    fn runs_with_a_scrubbed_environment_and_scoped_credentials() {
        let dir = std::env::temp_dir();
        let config: ExecutorConfig = toml::from_str(
            "[[credentials]]\nname = \"gh\"\nenv = \"SCOPED\"\nfrom_env = \"PATH\"\noperations = [\"git_push\"]\n\
             [[credentials]]\nname = \"cloud\"\nenv = \"CLOUD\"\nfrom_env = \"PATH\"\noperations = [\"cloud_mutate\"]\n",
        )
        .unwrap();
        config.validate().unwrap();
        let (outcome, out, _) = run(
            &config,
            &ticket("echo ${SCOPED:+scoped} ${CLOUD:-nocloud} ${CARGO:-clean}", &dir),
        );
        assert_eq!(outcome, Outcome::Completed { code: 0 });
        assert_eq!(String::from_utf8_lossy(&out).trim(), "scoped nocloud clean");
    }

    #[test]
    fn credentials_go_only_to_their_exact_targets_and_single_commands() {
        let config: ExecutorConfig = toml::from_str(
            "[[credentials]]\nname = \"upload\"\nenv = \"UPLOAD\"\nfrom_env = \"PATH\"\n\
             operations = [\"network_upload\"]\ntargets = [\"trusted.example\", \"*.cdn.trusted.example\"]\n",
        )
        .unwrap();
        let names = |command: &str, targets: &[&str]| {
            let mut t = ticket(command, &std::env::temp_dir());
            t.operations = targets
                .iter()
                .map(|h| (OpKind::NetworkUpload, (*h).to_string()))
                .collect();
            credentials_for(&config, &t).len()
        };
        let upload = "curl -T f https://trusted.example/";
        for target in [
            "trusted.example",
            "https://ci@Trusted.Example:443/x",
            "a.cdn.trusted.example",
        ] {
            assert_eq!(names(upload, &[target]), 1, "{target}");
        }
        for target in [
            "trusted.example.attacker.invalid",
            "eviltrusted.example",
            "https://trusted.example@attacker.invalid/",
            "cdn.trusted.example",
        ] {
            assert_eq!(names(upload, &[target]), 0, "{target}");
        }
        // Every upload must be in scope, and only one command receives it.
        assert_eq!(names(upload, &["trusted.example", "attacker.invalid"]), 0);
        assert_eq!(
            names("curl -T f https://trusted.example/ && env", &["trusted.example"]),
            0
        );
        assert_eq!(
            names("curl -T f https://trusted.example/ | tee log", &["trusted.example"]),
            0
        );
    }

    #[test]
    fn timeouts_kill_the_group_and_leave_the_outcome_unknown() {
        let config = ExecutorConfig {
            timeout_secs: 1,
            ..ExecutorConfig::default()
        };
        let started = Instant::now();
        let (outcome, _, _) = run(&config, &ticket("sleep 30 & sleep 30", &std::env::temp_dir()));
        assert!(matches!(outcome, Outcome::Unknown { .. }), "{outcome:?}");
        assert!(started.elapsed() < Duration::from_secs(10));
        let (outcome, _, _) = run(&config, &ticket("exit 3", &std::env::temp_dir()));
        assert_eq!(outcome, Outcome::Failed { code: 3 });
        // A background job left holding the output does not keep the run open.
        let config = ExecutorConfig {
            timeout_secs: 20,
            ..ExecutorConfig::default()
        };
        let started = Instant::now();
        let (outcome, out, _) = run(&config, &ticket("sleep 30 & echo done", &std::env::temp_dir()));
        assert_eq!(outcome, Outcome::Completed { code: 0 });
        assert_eq!(String::from_utf8_lossy(&out).trim(), "done");
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn bubblewrap_arguments() {
        let mut t = ticket("make", Path::new("/work/app"));
        t.roots = vec!["/work/app".into()];
        let args = bubblewrap_args("/usr/bin/bwrap", &t, &[]);
        let line = args.join(" ");
        assert!(
            line.starts_with("/usr/bin/bwrap --ro-bind / / --dev /dev --proc /proc"),
            "{line}"
        );
        assert!(line.contains("--bind-try /work/app /work/app"), "{line}");
        assert!(line.contains("--unshare-net"), "{line}");
        assert!(line.ends_with("--chdir /work/app --"), "{line}");
        t.network = true;
        assert!(!bubblewrap_args("/usr/bin/bwrap", &t, &[]).contains(&"--unshare-net".to_string()));
        let invalid = ExecutorConfig {
            confinement: Confinement::LinuxBubblewrap,
            ..ExecutorConfig::default()
        };
        assert_eq!(invalid.validate().is_ok(), cfg!(target_os = "linux"));
    }

    /// Runs where bubblewrap is installed and may create namespaces; elsewhere it
    /// checks that the command is refused rather than run unconfined.
    #[cfg(target_os = "linux")]
    #[test]
    fn bubblewrap_confines_writes_and_network() {
        let base = std::env::temp_dir().join(format!("contextos-bwrap-{}", std::process::id()));
        let root = base.join("root");
        std::fs::create_dir_all(&root).unwrap();
        let root = crate::paths::canonicalize_lenient(&root);
        let config = ExecutorConfig {
            confinement: Confinement::LinuxBubblewrap,
            ..ExecutorConfig::default()
        };
        let mut t = ticket("echo ok > inside.txt", &root);
        t.roots = vec![root.to_string_lossy().into_owned()];
        let outcome = run(&config, &t).0;
        let required = std::env::var_os("CONTEXTOS_REQUIRE_BWRAP").is_some();
        if !required && !BWRAP.iter().any(|p| Path::new(p).is_file()) {
            assert!(matches!(outcome, Outcome::Refused { .. }), "{outcome:?}");
            return;
        }
        if !required && outcome != (Outcome::Completed { code: 0 }) {
            eprintln!("bubblewrap cannot create namespaces here: {outcome:?}");
            return;
        }
        assert_eq!(outcome, Outcome::Completed { code: 0 });
        assert!(root.join("inside.txt").exists());
        let outside = crate::paths::canonicalize_lenient(&base).join("outside.txt");
        t.command = format!("echo escape > '{}'", outside.display());
        assert!(matches!(run(&config, &t).0, Outcome::Failed { .. }));
        assert!(!outside.exists());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        t.command = format!("bash -c 'echo > /dev/tcp/127.0.0.1/{port}'");
        assert_eq!(
            run(&ExecutorConfig::default(), &t).0,
            Outcome::Completed { code: 0 },
            "control: unconfined"
        );
        assert!(matches!(run(&config, &t).0, Outcome::Failed { .. }), "network denied");
        t.network = true;
        assert_eq!(run(&config, &t).0, Outcome::Completed { code: 0 }, "network decided");
        hides_credential_stores(&config, &base);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_sandbox_confines_writes_and_network() {
        let base = std::env::temp_dir().join(format!("contextos-exec-{}", std::process::id()));
        let root = base.join("root");
        std::fs::create_dir_all(&root).unwrap();
        let root = crate::paths::canonicalize_lenient(&root);
        let config = ExecutorConfig {
            confinement: Confinement::MacosSandbox,
            ..ExecutorConfig::default()
        };
        let mut t = ticket("echo ok > inside.txt", &root);
        t.roots = vec![root.to_string_lossy().into_owned()];
        assert_eq!(run(&config, &t).0, Outcome::Completed { code: 0 });
        let outside = crate::paths::canonicalize_lenient(&base).join("outside.txt");
        t.command = format!("echo escape > '{}'", outside.display());
        assert!(matches!(run(&config, &t).0, Outcome::Failed { .. }));
        assert!(!outside.exists());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        t.command = format!("/usr/bin/nc -z -w 2 127.0.0.1 {port}");
        assert_eq!(
            run(&ExecutorConfig::default(), &t).0,
            Outcome::Completed { code: 0 },
            "control: no sandbox"
        );
        assert!(matches!(run(&config, &t).0, Outcome::Failed { .. }), "network denied");
        t.network = true;
        assert_eq!(run(&config, &t).0, Outcome::Completed { code: 0 }, "network decided");
        hides_credential_stores(&config, &base);
    }

    /// A confined command that may use the network still cannot read `~/.ssh`.
    fn hides_credential_stores(config: &ExecutorConfig, base: &Path) {
        let home = crate::paths::canonicalize_lenient(&base.join("home"));
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::write(home.join(".ssh/id_rsa"), "not a key").unwrap();
        let mut t = ticket(&format!("cat '{}'", home.join(".ssh/id_rsa").display()), &home);
        t.network = true;
        let (outcome, out, _) = run_in(config, &t, Some(&home));
        assert!(matches!(outcome, Outcome::Failed { .. }), "{outcome:?}");
        assert!(!String::from_utf8_lossy(&out).contains("not a key"));
        let readable = ExecutorConfig {
            readable: vec!["~/.ssh".into()],
            ..config.clone()
        };
        assert_eq!(run_in(&readable, &t, Some(&home)).0, Outcome::Completed { code: 0 });
    }
}
