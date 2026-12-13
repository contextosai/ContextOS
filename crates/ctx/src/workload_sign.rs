//! Run inside the external verifier, after authenticating the workload and
//! measuring the release. The signer itself performs no measurement.
use std::{cmp::Ordering, path::PathBuf};

use contextos_audit::workload_signature::{self, Claims};
use contextos_contract::{canonical::is_sha256_digest, validation::compare_contract_times};
use contextos_gateway::release_evaluations::{renewal::WorkloadStatus, valid_release};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{Failure, pack_sign, read, typed};

#[derive(clap::Args)]
pub struct Options {
    /// Claims JSON from the verifier, including measured_at and expires_at.
    #[arg(long, required_unless_present = "public_key", conflicts_with = "public_key")]
    claims: Option<PathBuf>,
    /// Sign a successor using the current GET /v1/runs/{run_id}/workload response.
    #[arg(long, requires = "claims")]
    renew_from: Option<PathBuf>,
    #[arg(long)]
    kid: String,
    /// Environment variable containing the verifier's 32-byte hex seed.
    #[arg(long, default_value = "CONTEXTOS_WORKLOAD_SEED")]
    seed_env: String,
    /// Print only the public key and key id.
    #[arg(long)]
    public_key: bool,
}

pub(crate) fn run(options: Options) -> Result<Value, Failure> {
    let Options {
        claims,
        renew_from,
        kid,
        seed_env,
        public_key,
    } = options;
    let exact = |s: &str| !s.trim().is_empty() && s != "*" && s.len() <= 256;
    if !exact(&kid) {
        return Err(Failure::Usage("give an exact verifier key id".into()));
    }
    if public_key {
        return pack_sign::trusted_key(&seed_env, &kid);
    }
    let path = claims.ok_or_else(|| Failure::Usage("give --claims or --public-key".into()))?;
    let c: Claims = typed(read(&path)?, "workload claims")?;
    if [&c.audience, &c.tenant_id, &c.run_id, &c.agent_id, &c.admitted_by]
        .iter()
        .any(|s| !exact(s))
        || c.workload_identity.trim().is_empty()
        || !is_sha256_digest(&c.client_cert_sha256)
        || !valid_release(&c.release)
        || compare_contract_times(&c.measured_at, &c.expires_at) != Some(Ordering::Less)
    {
        return Err(Failure::Usage("expected exact identities, a client certificate SHA-256 digest, an agent_release and an increasing UTC interval".into()));
    }
    let seed = Zeroizing::new(pack_sign::seed(&seed_env)?);
    if let Some(path) = renew_from {
        let status: WorkloadStatus = typed(read(&path)?, "current workload status")?;
        if c.run_id != status.run_id
            || status.current.executor_generation == 0
            || !is_sha256_digest(&status.current.statement_sha256)
            || compare_contract_times(&status.measured_at, &c.measured_at) != Some(Ordering::Less)
        {
            return Err(Failure::Usage(
                "renewal needs the same run, a valid prior binding and a newer measurement".into(),
            ));
        }
        let renewal = workload_signature::renew(&seed, &kid, &c, status.current)
            .ok_or_else(|| Failure::Usage("cannot encode the workload renewal".into()))?;
        return Ok(json!(renewal));
    }
    let proof = workload_signature::sign(&seed, &kid, &c)
        .ok_or_else(|| Failure::Usage("cannot encode the workload statement".into()))?;
    Ok(json!(proof))
}
