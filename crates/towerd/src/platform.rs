//! Static preflight for the optional combined gateway and Tower deployment.
//! No network, store access, or credential material needed for this check.

use std::collections::BTreeSet;

use crate::config::{Config, StoreConfig};

impl Config {
    pub fn check_platform(&self) -> Result<(), String> {
        if self.server.development || !matches!(self.store, StoreConfig::Postgres { .. }) {
            return Err("the platform needs production mode and a PostgreSQL store".into());
        }
        if !self.governance.two_person_restore || !self.governance.lifecycle_approval {
            return Err("enable two_person_restore and lifecycle_approval for the platform".into());
        }
        if self.server.listen != ([0, 0, 0, 0], 8090).into() || self.tower.is_none() {
            return Err("the platform chart expects listen = \"0.0.0.0:8090\" and [tower] dir".into());
        }
        if self.api_keys.is_empty() && self.sso.is_none() {
            return Err("configure single sign-on or a Tower API key".into());
        }
        if self.sources.is_empty() {
            return Err("configure at least one gateway source for the platform".into());
        }
        if self.journal.key_id.trim().is_empty() || self.collector.poll_ms == 0 || self.collector.reconcile_ms == 0 {
            return Err("set a journal key id and positive collector poll and reconciliation periods".into());
        }
        let mut keys = BTreeSet::new();
        for key in &self.api_keys {
            if key.principal_id.trim().is_empty() || !keys.insert(&key.key_sha256) {
                return Err("each API key needs a principal and a distinct hash".into());
            }
        }
        let mut credentials = BTreeSet::new();
        let mut register = |name: &str| {
            if name.trim().is_empty() || !credentials.insert(name.to_owned()) {
                return Err("use distinct, nonempty credential references for Tower and each source role".to_owned());
            }
            Ok(())
        };
        register(&self.journal.signing_seed_env)?;
        if let StoreConfig::Postgres {
            url_env,
            max_connections,
            acquire_timeout_ms,
            statement_timeout_ms,
        } = &self.store
        {
            if *max_connections == 0 || *acquire_timeout_ms == 0 || *statement_timeout_ms == 0 {
                return Err("set positive pool limits and database timeouts".into());
            }
            register(url_env)?;
        }
        if let Some(secret) = self.sso.as_ref().and_then(|s| s.client_secret_env.as_deref()) {
            register(secret)?;
        }
        if self.intelligence.provider == "anthropic" {
            register(&self.intelligence.api_key_env)?;
        }
        for source in &self.sources {
            for name in [
                &source.token_env,
                &source.token_file,
                &source.control_token_env,
                &source.control_token_file,
            ]
            .into_iter()
            .flatten()
            {
                register(name)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = include_str!("../../../deploy/towerd.platform.toml");

    #[test]
    fn the_platform_example_passes_but_unsafe_overrides_fail() {
        let config = Config::parse(SAMPLE).unwrap();
        assert!(config.check_platform().is_ok());
        assert_eq!(config.sources.len(), 2);
        for (old, new) in [
            ("[server]", "[server]\ndevelopment = true"),
            ("two_person_restore = true", "two_person_restore = false"),
            ("FINANCE_CONTROL", "SUPPORT_READER"),
            ("FINANCE_READER", "TOWER_DATABASE_URL"),
            ("0.0.0.0:8090", "127.0.0.1:8090"),
        ] {
            let invalid = Config::parse(&SAMPLE.replace(old, new)).unwrap();
            assert!(invalid.check_platform().is_err(), "{old}");
        }
        let mut bad = config;
        bad.store = StoreConfig::Memory;
        assert!(bad.check_platform().is_err());
    }
}
