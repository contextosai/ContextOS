//! Checks on the key references and URL of a source added from the console.
//!
//! A console source names its keys by reference (an environment variable or a secret
//! file). An admin must not be able to point those references at Tower's own secrets
//! or at system credentials and then read them back through the runtime's answers, so:
//!
//! - Environment variables Tower itself reads its secrets from (journal signing seed,
//!   store URL, intelligence API key, SSO client secret) and well-known cloud or CI
//!   credential variables are refused.
//! - Secret files are resolved (symlinks followed, as Kubernetes secret volumes mount
//!   each key as `key -> ..data/key`) and the resolved path, as well as the path as
//!   written, must not lie under a system directory (`/etc`, `/proc`, `/sys`, `/dev`,
//!   `/root`, `/boot`, with their macOS `/private` spellings) or the pod's own
//!   Kubernetes service-account mount. Secret volumes at any other mount path, and
//!   Docker secrets under `/run/secrets`, are accepted.
//! - Outside development mode the URL must not name a loopback, link-local,
//!   unspecified or metadata host.

use std::net::IpAddr;
use std::path::Path;

use crate::api::ApiError;
use crate::config::{Config, SourceConfig, StoreConfig};

/// Credential variables of the host or platform, never a source key.
const SYSTEM_ENVS: [&str; 12] = [
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AZURE_CLIENT_SECRET",
    "AZURE_CLIENT_CERTIFICATE_PASSWORD",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "GITHUB_TOKEN",
    "ACTIONS_RUNTIME_TOKEN",
    "VAULT_TOKEN",
    "DATABASE_URL",
    "PGPASSWORD",
];

/// Directories no source key file may resolve into. Both spellings are listed where
/// the platform aliases them (`/etc` is `/private/etc` on macOS; `/var/run` is `/run`
/// on most Linux distributions and `/private/var/run` on macOS).
const SYSTEM_DIRS: [&str; 13] = [
    "/etc",
    "/private/etc",
    "/proc",
    "/sys",
    "/dev",
    "/root",
    "/boot",
    "/var/run/secrets/kubernetes.io",
    "/run/secrets/kubernetes.io",
    "/private/var/run/secrets/kubernetes.io",
    "/var/run/secrets/eks.amazonaws.com",
    "/run/secrets/eks.amazonaws.com",
    "/private/var/run/secrets/eks.amazonaws.com",
];

/// The environment variables Tower reads its own secrets from.
fn reserved_envs(t: &Config) -> Vec<&str> {
    let mut out = vec![t.journal.signing_seed_env.as_str()];
    if let StoreConfig::Postgres { url_env, .. } = &t.store {
        out.push(url_env.as_str());
    }
    if !t.intelligence.api_key_env.is_empty() {
        out.push(t.intelligence.api_key_env.as_str());
    }
    if let Some(env) = t.sso.as_ref().and_then(|s| s.client_secret_env.as_deref()) {
        out.push(env);
    }
    out
}

fn in_system_dir(path: &Path) -> bool {
    SYSTEM_DIRS.iter().any(|dir| path.starts_with(dir))
}

/// Whether `ip` is loopback, link-local or unspecified, IPv4-mapped IPv6 included.
fn internal_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_link_local() || v4.is_unspecified(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => internal_ip(IpAddr::V4(v4)),
            None => v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xffc0) == 0xfe80,
        },
    }
}

fn internal_host(host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return internal_ip(ip);
    }
    let d = bare.trim_end_matches('.').to_ascii_lowercase();
    d == "localhost" || d.ends_with(".localhost") || d == "metadata.google.internal"
}

/// Refuses source references to Tower's own or the system's secrets, and (outside
/// development mode) URLs on loopback, link-local or metadata hosts.
pub(crate) fn guard(t: &Config, config: &SourceConfig) -> Result<(), ApiError> {
    if config.client_identity_file.is_some() {
        return Err(ApiError::bad(
            "client_identity_file is only available in Tower's configuration file",
        ));
    }
    let reserved = reserved_envs(t);
    for (field, env) in [
        ("token_env", config.token_env.as_deref()),
        ("control_token_env", config.control_token_env.as_deref()),
    ] {
        let Some(env) = env else { continue };
        if reserved.contains(&env) {
            return Err(ApiError::bad(format!(
                "{field} {env:?} is reserved for Tower's own secrets and cannot hold a source key"
            )));
        }
        if SYSTEM_ENVS.contains(&env) {
            return Err(ApiError::bad(format!(
                "{field} {env:?} names a platform credential, not a source key"
            )));
        }
    }
    for (field, file) in [
        ("token_file", config.token_file.as_deref()),
        ("control_token_file", config.control_token_file.as_deref()),
    ] {
        let Some(file) = file else { continue };
        let path = Path::new(file);
        let resolved = std::fs::canonicalize(path).ok();
        if in_system_dir(path) || resolved.as_deref().is_some_and(in_system_dir) {
            return Err(ApiError::bad(format!(
                "{field} {file:?} resolves into a system or service-account path; mount the source key elsewhere"
            )));
        }
    }
    if !t.server.development
        && let Ok(parsed) = reqwest::Url::parse(&config.url)
        && let Some(host) = parsed.host_str()
        && internal_host(host)
    {
        return Err(ApiError::bad(
            "source url cannot target loopback, link-local or metadata hosts outside development mode",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(development: bool) -> Config {
        Config::parse(&format!(
            r#"
            [server]
            listen = "127.0.0.1:0"
            development = {development}
            [journal]
            signing_seed_env = "TOWER_SEED"
            key_id = "tower-journal"
            "#
        ))
        .unwrap()
    }

    fn source(url: &str) -> SourceConfig {
        let mut s = config_source();
        s.url = url.into();
        s.token_env = None;
        s
    }

    fn config_source() -> SourceConfig {
        Config::parse(
            r#"
            [server]
            listen = "127.0.0.1:0"
            development = true
            [journal]
            signing_seed_env = "TOWER_SEED"
            key_id = "tower-journal"
            [[sources]]
            id = "s"
            url = "https://rt.example"
            token_env = "X"
            "#,
        )
        .unwrap()
        .sources
        .remove(0)
    }

    fn message(r: Result<(), ApiError>) -> String {
        format!("{:?}", r.expect_err("refused"))
    }

    #[test]
    fn any_source_env_name_works_but_tower_and_platform_secrets_do_not() {
        let t = config(false);
        for name in ["TOWER_US_CLAIMS_CONTROL", "TOWER_EU_SUPPORT_AUDIT", "CLAIMS_KEY"] {
            let mut s = source("https://rt.example");
            s.control_token_env = Some(name.into());
            assert!(guard(&t, &s).is_ok(), "{name}");
        }
        let mut s = source("https://rt.example");
        s.control_token_env = Some("TOWER_SEED".into());
        let m = message(guard(&t, &s));
        assert!(m.contains("control_token_env") && m.contains("reserved"), "{m}");
        let mut s = source("https://rt.example");
        s.token_env = Some("AWS_SECRET_ACCESS_KEY".into());
        assert!(message(guard(&t, &s)).contains("token_env"));
    }

    #[test]
    fn secret_files_follow_symlinks_and_refuse_system_paths() {
        let t = config(false);
        let dir = std::env::temp_dir().join(format!("towerd-refs-{}", std::process::id()));
        let data = dir.join("..data");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("key"), "k").unwrap();
        let link = dir.join("key");
        let _ = std::fs::remove_file(&link);
        #[cfg(unix)]
        std::os::unix::fs::symlink("..data/key", &link).unwrap();
        let mut s = source("https://rt.example");
        s.token_file = Some(link.to_string_lossy().into_owned());
        assert!(guard(&t, &s).is_ok(), "a Kubernetes-style secret mount is accepted");
        s.token_file = Some("/run/secrets/us-claims-audit".into());
        assert!(guard(&t, &s).is_ok(), "Docker secrets are accepted");

        #[cfg(unix)]
        {
            let escape = dir.join("escape");
            let _ = std::fs::remove_file(&escape);
            std::os::unix::fs::symlink("/etc/hosts", &escape).unwrap();
            s.token_file = Some(escape.to_string_lossy().into_owned());
            assert!(
                message(guard(&t, &s)).contains("token_file"),
                "a link into /etc is refused"
            );
        }
        for path in [
            "/etc/shadow",
            "/private/etc/master.passwd",
            "/proc/self/environ",
            "/var/run/secrets/kubernetes.io/serviceaccount/token",
            "/run/secrets/kubernetes.io/serviceaccount/token",
        ] {
            let mut s = source("https://rt.example");
            s.control_token_file = Some(path.into());
            assert!(message(guard(&t, &s)).contains("control_token_file"), "{path}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn client_identity_requires_a_configured_https_source() {
        let mut s = config_source();
        s.client_identity_file = Some("/run/secrets/tower-client.pem".into());
        assert!(s.check(false).is_ok());
        assert!(message(guard(&config(true), &s)).contains("client_identity_file"));
        s.url = "http://localhost:8010".into();
        assert!(s.check(true).is_err());
    }

    #[test]
    fn internal_hosts_are_refused_outside_development() {
        let t = config(false);
        for url in [
            "http://localhost:8080",
            "http://127.0.0.1",
            "http://[::1]",
            "http://[::ffff:127.0.0.1]",
            "http://169.254.169.254",
            "http://[::ffff:169.254.169.254]",
            "http://metadata.google.internal",
        ] {
            assert!(guard(&t, &source(url)).is_err(), "{url}");
        }
        assert!(guard(&t, &source("https://rt.example")).is_ok());
        assert!(guard(&config(true), &source("http://127.0.0.1:8080")).is_ok());
    }
}
