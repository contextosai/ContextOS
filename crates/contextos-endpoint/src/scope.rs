//! Where a scoped credential may go: typed, anchored matching of an operation's
//! target against the credential's `targets`.
//!
//! A network target (an upload, a fetch, a remote shell) is compared as a host: lower-cased, without scheme, user information, port, path or a trailing dot.
//! `example.com` matches only that host; `*.example.com` matches hosts under it, never
//! `example.com.attacker.net`. Other targets (a Git remote and branch such as
//! `origin/main`, a cloud identity, a registry) are compared as written, the whole target against
//! the whole pattern, where `*` matches any run of characters. Nothing matches by
//! containing a pattern.

use crate::observation::OpKind;
use crate::paths::glob_match;

/// Whether `target` of an operation of `kind` is within `pattern`.
#[must_use]
pub fn matches(kind: OpKind, pattern: &str, target: &str) -> bool {
    if is_host(kind) {
        let (Some(pattern), Some(host)) = (host_pattern(pattern), host(target)) else {
            return false;
        };
        match pattern.strip_prefix("*.") {
            Some(suffix) => {
                host.len() > suffix.len() + 1
                    && host.ends_with(&suffix)
                    && host[..host.len() - suffix.len()].ends_with('.')
            }
            None => !pattern.contains('*') && pattern == host,
        }
    } else {
        !target.is_empty() && glob_match(pattern, target)
    }
}

fn is_host(kind: OpKind) -> bool {
    matches!(kind, OpKind::NetworkUpload | OpKind::NetworkFetch | OpKind::RemoteShell)
}

/// The host a target names: `https://user@Api.Example.com:443/x` is
/// `api.example.com`; `git@github.com:acme/app.git` is `github.com`.
#[must_use]
pub fn host(target: &str) -> Option<String> {
    let rest = target.split_once("://").map_or(target, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next().unwrap_or_default()
    } else {
        authority.split(':').next().unwrap_or_default()
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let valid = !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'));
    valid.then_some(host)
}

/// A host pattern: a host, or `*.` and a host. Any other use of `*` matches nothing.
fn host_pattern(pattern: &str) -> Option<String> {
    let (wild, rest) = pattern.strip_prefix("*.").map_or((false, pattern), |rest| (true, rest));
    if rest.contains('*') {
        return None;
    }
    let host = host(rest)?;
    Some(if wild { format!("*.{host}") } else { host })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_match_exactly_or_under_a_wildcard() {
        let up = OpKind::NetworkUpload;
        for (pattern, target, expected) in [
            ("trusted.example", "trusted.example", true),
            ("trusted.example", "https://trusted.example/upload", true),
            ("trusted.example", "https://ci@Trusted.Example:8443/x", true),
            ("trusted.example", "trusted.example.", true),
            ("Trusted.Example", "trusted.example", true),
            ("trusted.example", "trusted.example.attacker.invalid", false),
            ("trusted.example", "eviltrusted.example", false),
            ("trusted.example", "https://trusted.example@attacker.invalid/", false),
            ("trusted.example", "attacker.invalid/trusted.example", false),
            ("*.trusted.example", "api.trusted.example", true),
            ("*.trusted.example", "a.b.trusted.example", true),
            ("*.trusted.example", "trusted.example", false),
            ("*.trusted.example", "api.trusted.example.attacker.invalid", false),
            ("*.trusted.example", "apitrusted.example", false),
            ("trusted.*", "trusted.attacker", false),
            ("*", "anything.example", false),
        ] {
            assert_eq!(matches(up, pattern, target), expected, "{pattern} vs {target}");
        }
    }

    #[test]
    fn other_targets_match_the_whole_pattern() {
        let push = OpKind::GitPush;
        assert!(matches(push, "origin/*", "origin/feature"));
        assert!(matches(push, "origin/main", "origin/main"));
        assert!(!matches(push, "origin/main", "origin/main-evil"));
        assert!(!matches(push, "origin/*", "fork/origin/x"));
        assert!(!matches(push, "main", "origin/main"));
    }
}
