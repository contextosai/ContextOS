//! `[executor.limits]`: how much of the machine a command the executor runs may use.
//!
//! ```toml
//! [executor.limits]
//! max_processes = 64       # the command and everything it starts
//! max_memory_mb = 4096     # their resident memory, together
//! max_cpu_seconds = 600    # CPU time of each process (the kernel's RLIMIT_CPU)
//! cpu_priority = 10        # nice value 0–19: a smaller share of a busy CPU
//!
//! [[executor.limits.tools]]  # a program's own limits, replacing the ones above
//! program = "cargo"
//! max_memory_mb = 16384
//! ```
//!
//! CPU time is enforced by the kernel and the priority by the scheduler. Process
//! count and memory are measured: every quarter second the executor reads the
//! command's process tree (descendants by parent, so a process that starts its own
//! session is still counted) and kills the tree once it exceeds a limit. A command
//! killed for a limit ends like one killed at the timeout: its outcome is unknown,
//! and a consequential one becomes a hold. The measurement can miss a burst shorter
//! than its interval; the timeout still bounds the run.

use std::collections::{HashMap, HashSet};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Limit {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_processes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_memory_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cpu_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_priority: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolLimit {
    /// The program's name, as the command's first word names it (`cargo`, `npm`).
    pub program: String,
    #[serde(flatten)]
    pub limit: Limit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    #[serde(flatten)]
    pub default: Limit,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<ToolLimit>,
}

impl Limits {
    #[must_use]
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }

    pub fn validate(&self) -> Result<(), String> {
        let check = |l: &Limit, what: &str| -> Result<(), String> {
            if l.max_processes == Some(0) || l.max_memory_mb == Some(0) || l.max_cpu_seconds == Some(0) {
                return Err(format!("executor.limits{what}: limits must be positive"));
            }
            if l.cpu_priority.is_some_and(|p| p > 19) {
                return Err(format!("executor.limits{what}: cpu_priority is a nice value, 0 to 19"));
            }
            Ok(())
        };
        check(&self.default, "")?;
        let mut seen = HashSet::new();
        for t in &self.tools {
            if t.program.is_empty() || t.program.contains('/') || t.program.contains(char::is_whitespace) {
                return Err(format!("executor.limits.tools: {:?} is not a program name", t.program));
            }
            if !seen.insert(t.program.as_str()) {
                return Err(format!("executor.limits.tools: {} is listed twice", t.program));
            }
            check(&t.limit, &format!(".tools {}", t.program))?;
        }
        Ok(())
    }

    /// The limits for `command`: its program's own, else the default.
    #[must_use]
    pub fn for_command(&self, command: &str) -> Limit {
        let program = command
            .split_whitespace()
            .find(|w| !w.contains('=') || w.starts_with('='))
            .map(|w| w.rsplit('/').next().unwrap_or(w));
        program
            .and_then(|p| self.tools.iter().find(|t| t.program == p))
            .map_or(self.default, |t| t.limit)
    }
}

impl Limit {
    /// The program and arguments that lower the command's CPU priority.
    #[must_use]
    pub fn nice_prefix(&self) -> Vec<String> {
        self.cpu_priority
            .filter(|p| *p > 0)
            .map(|p| vec!["/usr/bin/nice".into(), "-n".into(), p.to_string()])
            .unwrap_or_default()
    }

    /// The command, with the kernel's CPU-time limit set first.
    #[must_use]
    pub fn script(&self, command: &str) -> String {
        match self.max_cpu_seconds {
            Some(secs) => format!("ulimit -t {secs} || exit 126\n{command}"),
            None => command.to_owned(),
        }
    }

    /// Whether anything must be measured while the command runs.
    #[must_use]
    pub fn measured(&self) -> bool {
        self.max_processes.is_some() || self.max_memory_mb.is_some()
    }

    /// The limit `tree` exceeds, in words.
    #[must_use]
    pub fn exceeded(&self, tree: &Tree) -> Option<String> {
        if let Some(max) = self.max_processes
            && tree.pids.len() > max as usize
        {
            return Some(format!("{} processes, over the limit of {max}", tree.pids.len()));
        }
        if let Some(max) = self.max_memory_mb
            && tree.rss_kb > max * 1024
        {
            return Some(format!(
                "{} MB of memory, over the limit of {max} MB",
                tree.rss_kb / 1024
            ));
        }
        None
    }
}

/// A process and everything it started, as `ps` saw them.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Tree {
    pub pids: Vec<u32>,
    pub rss_kb: u64,
}

/// The process tree under `root`, from `ps` output lines of `pid ppid rss`.
#[must_use]
pub fn tree_from(root: u32, ps: &str) -> Tree {
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    let mut rss: HashMap<u32, u64> = HashMap::new();
    for line in ps.lines() {
        let mut f = line.split_whitespace().map(str::parse::<u64>);
        if let (Some(Ok(pid)), Some(Ok(ppid)), Some(Ok(kb))) = (f.next(), f.next(), f.next()) {
            let (Ok(pid), Ok(ppid)) = (u32::try_from(pid), u32::try_from(ppid)) else {
                continue;
            };
            children.entry(ppid).or_default().push(pid);
            rss.insert(pid, kb);
        }
    }
    let mut tree = Tree::default();
    if !rss.contains_key(&root) {
        return tree;
    }
    let mut stack = vec![root];
    let mut seen = HashSet::new();
    while let Some(pid) = stack.pop() {
        if !seen.insert(pid) {
            continue;
        }
        tree.pids.push(pid);
        tree.rss_kb += rss.get(&pid).copied().unwrap_or(0);
        stack.extend(children.get(&pid).into_iter().flatten());
    }
    tree
}

/// The process tree under `root` now.
#[must_use]
pub fn tree(root: u32) -> Tree {
    let out = Command::new("ps")
        .args(["-A", "-o", "pid=,ppid=,rss="])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();
    out.map(|o| tree_from(root, &String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default()
}

/// Kills every process in the tree, children first seen last.
pub fn kill(tree: &Tree) {
    if tree.pids.is_empty() {
        return;
    }
    let mut args = vec!["-KILL".to_owned(), "--".to_owned()];
    args.extend(tree.pids.iter().map(u32::to_string));
    let _ = Command::new("kill").args(&args).stderr(Stdio::null()).status();
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::executor::tests::{ticket, unconfined};
    use crate::executor::{ExecutorConfig, Outcome, run};

    #[test]
    fn a_program_has_its_own_limits_else_the_default() {
        let limits: Limits = toml::from_str(
            "max_memory_mb = 512\ncpu_priority = 5\n[[tools]]\nprogram = \"cargo\"\nmax_memory_mb = 8192\n",
        )
        .unwrap();
        limits.validate().unwrap();
        assert_eq!(
            limits.for_command("RUSTFLAGS=-g /usr/bin/cargo build").max_memory_mb,
            Some(8192)
        );
        assert_eq!(limits.for_command("ls -la").max_memory_mb, Some(512));
        assert_eq!(limits.for_command("ls").nice_prefix(), ["/usr/bin/nice", "-n", "5"]);
        let bad = |t: &str| toml::from_str::<Limits>(t).unwrap().validate().is_err();
        assert!(bad("max_processes = 0"));
        assert!(bad("cpu_priority = 20"));
        assert!(bad("[[tools]]\nprogram = \"a b\""));
        assert!(Limits::default().is_default());
    }

    #[test]
    fn the_tree_follows_parents_and_sums_memory() {
        let ps = "  10 1 100\n 11 10 200\n 12 11 300\n 13 1 999\n 14 12 50\n";
        let tree = tree_from(10, ps);
        assert_eq!(tree.pids.len(), 4);
        assert_eq!(tree.rss_kb, 650);
        let limit = Limit {
            max_processes: Some(3),
            ..Limit::default()
        };
        assert_eq!(
            limit.exceeded(&tree).as_deref(),
            Some("4 processes, over the limit of 3")
        );
        assert_eq!(tree_from(99, ps), Tree::default());
    }

    #[test]
    fn a_command_over_its_limits_is_killed_and_its_outcome_unknown() {
        let mut config = ExecutorConfig {
            timeout_secs: 20,
            ..unconfined()
        };
        config.limits.default.max_processes = Some(3);
        let started = Instant::now();
        let (outcome, _, _) = run(
            &config,
            &ticket("for i in 1 2 3 4 5 6; do sleep 30 & done; wait", &std::env::temp_dir()),
        );
        let Outcome::Unknown { reason } = outcome else {
            panic!("{outcome:?}")
        };
        assert!(reason.contains("over the limit of 3"), "{reason}");
        assert!(started.elapsed() < Duration::from_secs(10));
        // CPU time is the kernel's: a busy loop ends at its limit.
        let mut config = ExecutorConfig {
            timeout_secs: 20,
            ..unconfined()
        };
        config.limits.default.max_cpu_seconds = Some(1);
        config.limits.default.cpu_priority = Some(5);
        let (outcome, _, _) = run(&config, &ticket("while :; do :; done", &std::env::temp_dir()));
        assert!(
            matches!(outcome, Outcome::Unknown { .. } | Outcome::Failed { .. }),
            "{outcome:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(15));
        let (outcome, out, _) = run(&config, &ticket("echo fine", &std::env::temp_dir()));
        assert_eq!(
            (outcome, String::from_utf8_lossy(&out).trim().to_owned()),
            (Outcome::Completed { code: 0 }, "fine".into())
        );
    }
}
