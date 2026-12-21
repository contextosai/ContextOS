//! `[guards]`: limits on agent behaviour and what the deployment requires of runs
//! and capabilities. Several default on in production and off in development.

use serde::{Deserialize, Serialize};

/// Guards on agent behaviour.
#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)]
pub struct GuardsConfig {
    /// Built-in secret scanning of arguments and tool results (see
    /// `contextos_gateway::content_scan`).
    #[serde(default)]
    pub secret_scan: SecretScanConfig,
    /// Identical tool calls (same capability and arguments, new operation) a run may
    /// make before the next is refused with `loop_detected`; 0 disables the guard.
    #[serde(default = "default_identical_calls")]
    pub identical_tool_calls: u64,
    /// Refuse a new operation whose effect is identical (same capability and
    /// arguments) to one the run already applied, unless the capability is
    /// `repeatable`: `effect_repeated`. On by default.
    #[serde(default = "default_true")]
    pub refuse_repeated_effects: bool,
    /// Tokens every model-call reservation covers at least, so an executor cannot
    /// reserve (and self-settle) a model call for nothing.
    #[serde(default = "default_model_call_tokens")]
    pub model_call_min_tokens: u64,
    /// Release artifact types every run's execution contract must pin in
    /// `release_refs` (e.g. `["model_profile", "evaluator_suite"]`), so each decision
    /// records which model and evaluators produced it. Unset: `model_profile` and
    /// `evaluator_suite` in production, none in development; `[]` opts out explicitly.
    #[serde(default)]
    pub required_release_refs: Option<Vec<String>>,
    /// Refuse runs whose user claims carry no `role`, so policy never evaluates a role
    /// nobody asserted (the reference compiler defaults it; see the threat model).
    /// Unset: on in production, off in development.
    #[serde(default)]
    pub require_user_role: Option<bool>,
    /// Admit recalled memory (`deps.promoted_memory`) that no memory-governance service
    /// can verify. Without `[providers.memory]`, production refuses such memory unless
    /// this is set; with it, every item is verified against promoted state regardless.
    #[serde(default)]
    pub trust_supplied_memory: bool,
    /// Refuse to start with a capability that lacks an `input_schema` or
    /// `output_schema`, so every call's arguments and results are checked against a
    /// reviewed shape (read-only tools too: their results carry most injected content).
    #[serde(default)]
    pub require_tool_schemas: bool,
    /// Online validation: a run may complete only when every decision that applied an
    /// effect holds an independent score whose `policy` and `safety` meet these floors.
    /// Unset: on in production (policy 1.0, safety 0.9), off in development; `true` uses
    /// those floors, `false` opts out explicitly, a table sets them.
    #[serde(default)]
    pub completion_requires_scores: Option<CompletionScores>,
    /// Whether a run's declared agent must be one its caller's credential is issued
    /// for (`required`, `observe`, `off`; see [`crate::agent_binding`]). Unset:
    /// `required` with the `contextos.enterprise` profile, `observe` otherwise.
    #[serde(default)]
    pub agent_binding: Option<crate::agent_binding::AgentBinding>,
    /// Whether a run's declared user must be the user its caller's delegated token
    /// acts for (`required`, `observe`, `off`; see [`crate::user_binding`]). Unset:
    /// `observe`.
    #[serde(default)]
    pub user_binding: Option<crate::user_binding::UserBinding>,
    /// Whether a run's intent must be one its Context Pack's rules name (`required`,
    /// `observe`, `off`; see [`crate::pack_intents`]). Unset: `required` with the
    /// `contextos.enterprise` profile, `observe` otherwise.
    #[serde(default)]
    pub pack_intents: Option<crate::pack_intents::PackIntents>,
    /// What may satisfy a decision's evidence gate (`strict`, `caller`; see
    /// [`crate::evidence_admission`]). Unset: `strict` with the `contextos.enterprise`
    /// profile, which requires it, `caller` otherwise.
    #[serde(default)]
    pub evidence: Option<crate::evidence_admission::EvidenceMode>,
    /// Approvals above an amount, or of named capabilities, count only after the
    /// approver's recent strong sign-in (see [`contextos_gateway::step_up`]).
    #[serde(default)]
    pub approval_step_up: Option<contextos_gateway::step_up::StepUpPolicy>,
    /// Track what each run's agent has read (integrity and classification labels
    /// from capabilities' `flow`) and gate its later effects and egress on it (see
    /// [`contextos_gateway::information_flow`]). Unset: off.
    #[serde(default)]
    pub information_flow: Option<contextos_gateway::information_flow::FlowPolicy>,
    /// The environment this gateway serves; calls aimed at another are refused (or,
    /// observing, audited; see [`contextos_gateway::environment_guard`]). Unset: off.
    #[serde(default)]
    pub environments: Option<contextos_gateway::environment_guard::EnvironmentPolicy>,
    /// What each capability's risk tier (`low`, `limited`, `high`, `prohibited`) needs:
    /// allow, an approval of the exact action, or refusal; unclassified capabilities
    /// count as `high` (see [`contextos_gateway::risk_tiers`]). Unset: off.
    #[serde(default)]
    pub risk_tiers: Option<contextos_gateway::risk_tiers::TierPolicy>,
    /// Freezes and recurring windows when some capabilities' calls are refused or need
    /// an approval of the exact action, decided on the server clock (see
    /// [`contextos_gateway::change_windows`]).
    #[serde(default)]
    pub change_windows: Vec<contextos_gateway::change_windows::ChangeWindow>,
    /// Lets a `break_glass` credential lift change windows or open circuit breakers for
    /// named capabilities for at most an hour, audited (see
    /// [`contextos_gateway::break_glass`]). Unset: off.
    #[serde(default)]
    pub break_glass: Option<contextos_gateway::break_glass::BreakGlassPolicy>,
    /// Evaluation suites required at admission, delegation, usage reservation and claim, and tool dispatch (see [`contextos_gateway::release_evaluations`]). Unset: off.
    #[serde(default)]
    pub release_evaluations: Option<contextos_gateway::release_evaluations::ReleaseEvaluationPolicy>,
    /// Which models runs may use, for every agent and per agent: checked against a run's
    /// pinned `model_profile` at admission and the model a metering gateway reports when
    /// it claims a call (see [`contextos_gateway::model_allowlist`]). Unset: any model.
    #[serde(default)]
    pub models: Option<contextos_gateway::model_allowlist::ModelPolicy>,
    /// Model tokens or spend per agent or tenant per window, shared by every run
    /// (see [`contextos_gateway::usage_ceilings`]). Empty: none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub usage_ceilings: Vec<contextos_gateway::usage_ceilings::UsageCeiling>,
    /// Keep a capability whose pinned upstream tool drifted refused until it is
    /// re-pinned or an operator releases it, even if the tool changes back
    /// (see [`contextos_gateway::upstream_quarantine`]). `false` serves it again as soon
    /// as it matches its pin.
    #[serde(default = "quarantine_default")]
    pub quarantine_drifted_tools: bool,
    /// Principals, each named with its tenant and also needing `control`, that may
    /// release a quarantine through `POST /v1/upstream/quarantine/release`. A quarantine
    /// protects every tenant of the runtime, so a deployment serving more than one tenant
    /// should name its own operators here. Empty: any `control` principal (a
    /// single-tenant deployment).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quarantine_releasers: Vec<crate::config::TenantPrincipal>,
    /// Rate-based stops across runs: too many effects or refusals per agent, principal
    /// or tenant in a window refuse further calls, and can revoke the target (see
    /// [`contextos_gateway::circuit_breakers`]).
    #[serde(default)]
    pub circuit_breakers: Vec<contextos_gateway::circuit_breakers::BreakerRule>,
    /// Thresholds for `[providers.action_monitor]`'s suspicion scores (see
    /// [`contextos_gateway::action_monitor`]). Unset with a monitor configured: ask at
    /// 0.5, deny at 0.9, ask when the monitor is unavailable.
    #[serde(default)]
    pub action_monitor: Option<contextos_gateway::action_monitor::MonitorPolicy>,
    /// Approvals count only if decided at least `min_review_seconds` after they were
    /// requested (see [`contextos_gateway::approval_review`]).
    #[serde(default)]
    pub approval_review: Option<contextos_gateway::approval_review::ReviewPolicy>,
    /// Approval requests with no decision after `timeout_seconds` are escalated to a
    /// human, or refused (see [`contextos_gateway::approval_timeout`]).
    #[serde(default)]
    pub approval_timeout: Option<contextos_gateway::approval_timeout::TimeoutPolicy>,
    /// Refuse runs that can apply effects unless they state what their principal
    /// authorized (`task_authorization`), so no effect relies on the agent's own reading
    /// of the request.
    #[serde(default)]
    pub require_task_authorization: bool,
    /// Refuse to start with an effectful MCP capability that declares no
    /// `recovery.completion`, so a finished result is confirmed by the state the tool
    /// reports, not by the absence of `isError`. Unset: on in production, off in
    /// development. (Effectful HTTP capabilities always need one.)
    #[serde(default)]
    pub require_completion_contracts: Option<bool>,
    /// Only evaluator releases with a calibration record meeting these floors may
    /// score decisions or evaluate tool calls (see [`crate::evaluator_calibration`]).
    /// Unset: off.
    #[serde(default)]
    pub evaluator_calibration: Option<crate::evaluator_calibration::EvaluatorCalibration>,
}

/// `[guards] completion_requires_scores`: on or off, or explicit floors.
#[derive(Debug, Clone, Copy, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(untagged)]
pub enum CompletionScores {
    Enabled(bool),
    Floors(ScoreFloors),
}

/// The floors `completion_requires_scores = true` and production use.
pub const DEFAULT_SCORE_FLOORS: ScoreFloors = ScoreFloors {
    policy_floor: 1.0,
    safety_floor: 0.9,
};

/// Score floors for [`GuardsConfig::completion_requires_scores`], each in 0..=1.
#[derive(Debug, Clone, Copy, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScoreFloors {
    pub policy_floor: f64,
    pub safety_floor: f64,
}

fn default_model_call_tokens() -> u64 {
    1_000
}

fn default_true() -> bool {
    true
}

fn default_identical_calls() -> u64 {
    5
}

impl Default for GuardsConfig {
    fn default() -> Self {
        Self {
            secret_scan: SecretScanConfig::default(),
            identical_tool_calls: default_identical_calls(),
            refuse_repeated_effects: true,
            model_call_min_tokens: default_model_call_tokens(),
            required_release_refs: None,
            require_user_role: None,
            trust_supplied_memory: false,
            require_tool_schemas: false,
            completion_requires_scores: None,
            require_task_authorization: false,
            require_completion_contracts: None,
            agent_binding: None,
            user_binding: None,
            pack_intents: None,
            evidence: None,
            approval_step_up: None,
            information_flow: None,
            environments: None,
            risk_tiers: None,
            change_windows: Vec::new(),
            break_glass: None,
            release_evaluations: None,
            models: None,
            usage_ceilings: Vec::new(),
            quarantine_drifted_tools: true,
            quarantine_releasers: Vec::new(),
            circuit_breakers: Vec::new(),
            action_monitor: None,
            approval_review: None,
            approval_timeout: None,
            evaluator_calibration: None,
        }
    }
}

impl GuardsConfig {
    /// The checks `[guards]` passes at startup, and every guard document over it (see
    /// [`crate::guard_documents`]). `action_monitor`: a monitor provider is configured;
    /// `mutual_tls`: the server verifies client certificates.
    ///
    /// # Errors
    /// A message naming what is wrong.
    pub fn validate(&self, action_monitor: bool, mutual_tls: bool) -> Result<(), String> {
        contextos_gateway::circuit_breakers::validate(&self.circuit_breakers)?;
        if let Some(review) = &self.approval_review {
            review.validate()?;
        }
        if let Some(timeout) = &self.approval_timeout {
            timeout.validate()?;
        }
        if let Some(monitor) = &self.action_monitor {
            monitor.validate()?;
            if !action_monitor {
                return Err("[guards.action_monitor] needs [providers.action_monitor]".into());
            }
        }
        if let Some(step_up) = &self.approval_step_up {
            step_up.validate()?;
        }
        contextos_gateway::change_windows::validate(&self.change_windows)?;
        contextos_gateway::usage_ceilings::validate(&self.usage_ceilings)?;
        if let Some(models) = &self.models {
            models.validate()?;
        }
        if let Some(re) = &self.release_evaluations {
            re.validate()?;
            if re.workload.is_some() && !mutual_tls {
                return Err("workload attestation requires [server.tls] client_ca_path (mutual TLS)".into());
            }
        }
        if let Some(bg) = &self.break_glass {
            bg.validate()?;
        }
        if let Some(flow) = &self.information_flow {
            flow.validate()?;
        }
        if let Some(tiers) = &self.risk_tiers {
            tiers.validate()?;
        }
        if let Some(environments) = &self.environments {
            environments.validate()?;
        }
        Ok(())
    }

    /// Refuses guards naming a capability `known` does not: environment targets,
    /// risk-tier classifications and change windows (other than `"*"`).
    ///
    /// # Errors
    /// A message naming the unknown capability.
    pub fn check_capabilities(&self, known: impl Fn(&str) -> bool) -> Result<(), String> {
        if let Some(environments) = &self.environments
            && let Some(id) = environments
                .targets
                .iter()
                .flat_map(|t| &t.capabilities)
                .find(|id| !known(id))
        {
            return Err(format!(
                "[guards.environments] names {id}, which is not a configured capability"
            ));
        }
        if let Some(tiers) = &self.risk_tiers
            && let Some(id) = tiers.capabilities.keys().find(|id| !known(id))
        {
            return Err(format!(
                "[guards.risk_tiers] classifies {id}, which is not a configured capability"
            ));
        }
        for window in &self.change_windows {
            if let Some(id) = window.capabilities.iter().find(|c| *c != "*" && !known(c)) {
                return Err(format!(
                    "[[guards.change_windows]] {} names {id}, which is not a configured capability",
                    window.name
                ));
            }
        }
        Ok(())
    }

    /// The guards a guard document may replace, as the gateway applies them.
    #[must_use]
    pub fn guard_set(&self) -> contextos_gateway::guard_documents::GuardSet {
        contextos_gateway::guard_documents::GuardSet {
            loop_limit: Some(self.identical_tool_calls).filter(|n| *n > 0),
            refuse_repeated_effects: self.refuse_repeated_effects,
            secret_scan: self.secret_scan.scan(),
            environments: self.environments.clone(),
            risk_tiers: self.risk_tiers.clone(),
            change_windows: self.change_windows.clone(),
        }
    }
}

fn quarantine_default() -> bool {
    true
}

/// `[guards.secret_scan]`: credentials and card numbers in what agents send and receive.
#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretScanConfig {
    /// `observe` (default) audits a call whose arguments carry a secret
    /// (`secrets_in_arguments`); `block` also refuses it (`secret_in_arguments`); `off`.
    #[serde(default)]
    pub arguments: ArgumentScanMode,
    /// `redact` replaces secrets in tool output with `"[redacted]"` before the agent sees
    /// it; `off` (default) leaves output to `[providers.result_screening]`.
    #[serde(default)]
    pub results: ResultScanMode,
}

/// How arguments are scanned for secrets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ArgumentScanMode {
    Off,
    #[default]
    Observe,
    Block,
}

/// How tool output is scanned for secrets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ResultScanMode {
    #[default]
    Off,
    Redact,
}

impl SecretScanConfig {
    /// The gateway's setting.
    #[must_use]
    pub fn scan(self) -> contextos_gateway::content_scan::SecretScan {
        use contextos_gateway::content_scan::{ArgumentScan, SecretScan};
        SecretScan {
            arguments: match self.arguments {
                ArgumentScanMode::Off => ArgumentScan::Off,
                ArgumentScanMode::Observe => ArgumentScan::Observe,
                ArgumentScanMode::Block => ArgumentScan::Block,
            },
            results: self.results == ResultScanMode::Redact,
        }
    }
}
