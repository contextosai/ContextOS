//! What ContextOS itself costs a developer's machine, reported to Tower.
//!
//! Two parts of ContextOS run on a device: the hook the agent starts for each tool
//! call, and the endpoint service (`ctx endpoint serve`) when one is installed. Each
//! hook appends one line to `usage/hooks.log` in the state directory: its wall time
//! and, on Linux, its CPU time and peak memory from `/proc/self`. (macOS offers no
//! such file to a program without unsafe calls, so there a hook's wall time stands in
//! for its CPU time, an upper bound, and its memory is not known.) A hook that cannot
//! write the state directory, as under a managed profile where the service does the
//! work, records nothing. Each report reads and clears the log, and samples the
//! service process with `ps` for its resident memory and CPU time.
//!
//! The report carries, for the time since the previous one: hook calls and their
//! 95th-percentile wall time, CPU used by hooks and the service together as
//! millicores (1000 is one core, averaged over the window) and the most memory either
//! held. Tower keeps a daily average per device and for the fleet.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

const LOG: &str = "usage/hooks.log";
const LAST: &str = "usage/last.json";
/// The most hook lines one report reads.
const MAX_LINES: usize = 200_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Resources {
    /// Seconds since the previous report (or since the first hook logged).
    pub window_secs: u64,
    pub hook_calls: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook_p95_ms: Option<u64>,
    /// CPU used by hooks and the service, averaged over the window: 1000 is one core.
    pub cpu_millicores: u64,
    /// Whether hook CPU time is their wall time (an upper bound) rather than measured.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cpu_estimated: bool,
    /// The most resident memory a hook or the service held, in KiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rss_kb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_rss_kb: Option<u64>,
}

/// Records one hook's cost; best effort.
pub fn record_hook(dir: &Path, now: u64, wall_ms: u64) {
    let (cpu, rss) = own_usage();
    let field = |v: Option<u64>| v.map_or_else(|| "-".to_owned(), |v| v.to_string());
    let line = format!("{now} {wall_ms} {} {}\n", field(cpu), field(rss));
    let path = dir.join(LOG);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = f.write_all(line.as_bytes());
    }
}

/// This process's CPU milliseconds and peak resident KiB, where the system says.
fn own_usage() -> (Option<u64>, Option<u64>) {
    let cpu = std::fs::read_to_string("/proc/self/stat").ok().and_then(|s| {
        // Fields after the command name, which is in parentheses: utime is the 12th
        // and stime the 13th of them, in clock ticks (100 a second on Linux).
        let rest = s.rsplit_once(')')?.1;
        let f: Vec<&str> = rest.split_whitespace().collect();
        let ticks = f.get(11)?.parse::<u64>().ok()? + f.get(12)?.parse::<u64>().ok()?;
        Some(ticks * 10)
    });
    let rss = std::fs::read_to_string("/proc/self/status").ok().and_then(|s| {
        s.lines()
            .find_map(|l| l.strip_prefix("VmHWM:"))
            .and_then(|v| v.split_whitespace().next()?.parse().ok())
    });
    (cpu, rss)
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Last {
    at: u64,
    service_cpu_secs: u64,
}

/// The cost since the previous report: reads and clears the hook log.
#[must_use]
pub fn collect(dir: &Path, now: u64) -> Option<Resources> {
    let log = dir.join(LOG);
    let reading = dir.join(format!("{LOG}.reading"));
    let lines = match std::fs::rename(&log, &reading) {
        Ok(()) => {
            let text = std::fs::read_to_string(&reading).unwrap_or_default();
            let _ = std::fs::remove_file(&reading);
            text
        }
        Err(_) => String::new(),
    };
    let last: Option<Last> = std::fs::read(dir.join(LAST))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
    let service = service_usage();
    let resources = summarize(&lines, last.as_ref(), service, now);
    if let Some(parent) = dir.join(LAST).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let next = Last {
        at: now,
        service_cpu_secs: service.map_or(0, |s| s.1),
    };
    let _ = std::fs::write(dir.join(LAST), serde_json::to_vec(&next).unwrap_or_default());
    resources
}

/// The cost in `lines` (from the hook log) and the service's `(rss_kb, cpu_secs)`.
fn summarize(lines: &str, last: Option<&Last>, service: Option<(u64, u64)>, now: u64) -> Option<Resources> {
    let mut walls = Vec::new();
    let (mut cpu_ms, mut estimated, mut rss, mut first) = (0, false, None::<u64>, None::<u64>);
    for line in lines.lines().take(MAX_LINES) {
        let f: Vec<&str> = line.split_whitespace().collect();
        let (Some(at), Some(wall)) = (
            f.first().and_then(|v| v.parse::<u64>().ok()),
            f.get(1).and_then(|v| v.parse::<u64>().ok()),
        ) else {
            continue;
        };
        first = Some(first.map_or(at, |x| x.min(at)));
        walls.push(wall);
        if let Some(cpu) = f.get(2).and_then(|v| v.parse::<u64>().ok()) {
            cpu_ms += cpu;
        } else {
            cpu_ms += wall;
            estimated = true;
        }
        if let Some(kb) = f.get(3).and_then(|v| v.parse::<u64>().ok()) {
            rss = Some(rss.map_or(kb, |r| r.max(kb)));
        }
    }
    if walls.is_empty() && service.is_none() {
        return None;
    }
    let since = last.map(|l| l.at).or(first).unwrap_or(now);
    let window = now.saturating_sub(since).max(1);
    // The service's CPU since the last report; a restart resets its counter.
    let service_cpu = match (service, last) {
        (Some((_, cpu)), Some(l)) if cpu >= l.service_cpu_secs && l.at > 0 => cpu - l.service_cpu_secs,
        _ => 0,
    };
    walls.sort_unstable();
    let p95 = (!walls.is_empty()).then(|| walls[(walls.len() * 95).div_ceil(100).saturating_sub(1)]);
    let service_rss = service.map(|s| s.0);
    Some(Resources {
        window_secs: window,
        hook_calls: walls.len() as u64,
        hook_p95_ms: p95,
        cpu_millicores: (cpu_ms + service_cpu * 1000) * 1000 / (window * 1000),
        cpu_estimated: estimated,
        rss_kb: match (rss, service_rss) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        },
        service_rss_kb: service_rss,
    })
}

/// The endpoint service's resident KiB and CPU seconds, from `ps`.
fn service_usage() -> Option<(u64, u64)> {
    let out = Command::new("ps")
        .args(["-A", "-o", "rss=,time=,args="])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    parse_service(&String::from_utf8_lossy(&out.stdout))
}

fn parse_service(ps: &str) -> Option<(u64, u64)> {
    let mut found = None;
    for line in ps.lines() {
        let mut f = line.split_whitespace();
        let (Some(rss), Some(time)) = (f.next(), f.next()) else {
            continue;
        };
        let args: Vec<&str> = f.collect();
        let serves = args.windows(2).any(|w| w == ["endpoint", "serve"])
            && args.first().is_some_and(|p| p.rsplit('/').next() == Some("ctx"));
        if let (true, Ok(rss), Some(cpu)) = (serves, rss.parse::<u64>(), cpu_secs(time)) {
            let (r, c) = found.unwrap_or((0, 0));
            found = Some((r + rss, c + cpu));
        }
    }
    found
}

/// `ps` CPU time: `[[dd-]hh:]mm:ss[.cc]`.
fn cpu_secs(time: &str) -> Option<u64> {
    let (days, rest) = time
        .split_once('-')
        .map_or((Some(0), time), |(d, r)| (d.parse().ok(), r));
    let mut secs = 0u64;
    for part in rest.split(':') {
        let whole = part.split('.').next()?.parse::<u64>().ok()?;
        secs = secs * 60 + whole;
    }
    Some(days? * 86_400 + secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hooks_and_the_service_add_up_over_the_window() {
        let lines = "1000 40 30 20000\n1010 60 - -\n1020 900 850 50000\nnoise\n";
        let last = Last {
            at: 940,
            service_cpu_secs: 10,
        };
        let r = summarize(lines, Some(&last), Some((80_000, 13)), 1060).unwrap();
        assert_eq!((r.window_secs, r.hook_calls, r.hook_p95_ms), (120, 3, Some(900)));
        // 30 + 60 (estimated) + 850 ms of hooks and 3 s of the service over 120 s.
        assert_eq!(r.cpu_millicores, (940 + 3000) / 120);
        assert!(r.cpu_estimated);
        assert_eq!((r.rss_kb, r.service_rss_kb), (Some(80_000), Some(80_000)));
        assert_eq!(summarize("", None, None, 5), None);
    }

    #[test]
    fn the_service_is_found_by_its_command_and_its_time_read() {
        let ps = " 51200 01:02.50 /usr/local/libexec/contextos/current/ctx endpoint serve\n \
                  900 00:01 vim endpoint serve\n 2000 1-00:00:05 /bin/zsh\n";
        assert_eq!(parse_service(ps), Some((51_200, 62)));
        assert_eq!(cpu_secs("1-02:03:04"), Some(93_784));
        assert_eq!(cpu_secs("0:05.01"), Some(5));
    }

    #[test]
    fn a_recorded_hook_is_collected_once() {
        let dir = std::env::temp_dir().join(format!("ctx-resources-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        record_hook(&dir, 100, 12);
        record_hook(&dir, 101, 30);
        let r = collect(&dir, 160).unwrap();
        assert_eq!((r.hook_calls, r.hook_p95_ms), (2, Some(30)));
        let again = collect(&dir, 220);
        assert!(again.is_none_or(|r| r.hook_calls == 0));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
