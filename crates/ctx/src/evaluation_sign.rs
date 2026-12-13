//! Prepare an evaluator statement without sending the signing key to the gateway.
use std::path::PathBuf;

use contextos_audit::evaluation_signature;
use contextos_contract::validation::is_contract_timestamp;
use contextos_gateway::release_evaluations::EvaluationResult;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{Failure, pack_sign, read, typed};

#[derive(clap::Args)]
pub struct Options {
    /// Unsigned evaluation JSON, with the release ref and complete suite result.
    #[arg(long, required_unless_present = "public_key", conflicts_with = "public_key")]
    result: Option<PathBuf>,
    /// Tenant of the evaluate credential.
    #[arg(long, requires = "result")]
    tenant_id: Option<String>,
    /// Principal that submits the result.
    #[arg(long, requires = "result")]
    evaluator: Option<String>,
    /// Actual suite completion time in UTC, including fractional seconds if needed.
    #[arg(long, requires = "result")]
    completed_at: Option<String>,
    #[arg(long)]
    kid: String,
    /// Environment variable containing the evaluator's 32-byte hex seed.
    #[arg(long, default_value = "CONTEXTOS_EVALUATION_SEED")]
    seed_env: String,
    /// Print only the public key and key id.
    #[arg(long)]
    public_key: bool,
}

pub(crate) fn run(options: Options) -> Result<Value, Failure> {
    let Options {
        result,
        tenant_id,
        evaluator,
        completed_at,
        kid,
        seed_env,
        public_key,
    } = options;
    let valid = |s: &str| !s.trim().is_empty() && s != "*" && s.len() <= 256;
    if !valid(&kid) {
        return Err(Failure::Usage("give a valid key id".into()));
    }
    if public_key {
        return pack_sign::trusted_key(&seed_env, &kid);
    }
    let (Some(path), Some(tenant), Some(evaluator), Some(completed)) = (result, tenant_id, evaluator, completed_at)
    else {
        return Err(Failure::Usage(
            "give --result, --tenant-id, --evaluator and --completed-at or use --public-key".into(),
        ));
    };
    if !valid(&tenant) || !valid(&evaluator) || !is_contract_timestamp(&completed) {
        return Err(Failure::Usage(
            "expected exact tenant and evaluator ids and a UTC completion time".into(),
        ));
    }
    let result: EvaluationResult = typed(read(&path)?, "release evaluation")?;
    result
        .validate()
        .map_err(|e| Failure::Rejected(json!({"error":e.to_string()})))?;
    let mut body = json!(result);
    let seed = Zeroizing::new(pack_sign::seed(&seed_env)?);
    let attestation = evaluation_signature::sign(&seed, &tenant, &evaluator, &body, &kid, &completed)
        .ok_or_else(|| Failure::Usage("cannot encode the evaluation statement".into()))?;
    body["attestation"] = json!(attestation);
    Ok(body)
}
