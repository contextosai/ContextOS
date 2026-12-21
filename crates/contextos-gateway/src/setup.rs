//! Gateway configuration, capabilities and provider registration.
use super::{
    Adapter, AppendLog, Arc, AuditWriter, CapabilityManifest, DocumentStore, Gateway, GatewayError, HashMap,
    ManifestError, Ports, Value, change_windows, circuit_breakers, content_scan, environment_guard, guard_documents,
    guard_policy, information_flow, json, result_screening, risk_tiers, step_up, upstream_drift,
};

impl<S: DocumentStore + 'static, L: AppendLog + 'static> Gateway<S, L> {
    pub fn new(store: Arc<S>, audit: Arc<AuditWriter<L>>, ports: Ports) -> Self {
        Self {
            store,
            audit,
            ports,
            adapters: HashMap::new(),
            manifests: HashMap::new(),
            retired: Vec::new(),
            schemas: HashMap::new(),
            output_schemas: HashMap::new(),
            result_schemas: HashMap::new(),
            model_call_floor: 0,
            completion_floor: None,
            require_result_schemas: false,
            shared_guarantees: Vec::new(),
            guards: Arc::default(),
            guard_documents: guard_documents::GuardDocuments::default(),
            drift: upstream_drift::DriftState::default(),
            quarantine_drifted: true,
            result_screening: None,
            resource_identity: None,
            approval_step_up: None,
            information_flow: None,
            subject_pointers: Vec::new(),
            subject_key: None,
            break_glass: None,
            release_evaluations: None,
            usage_ceilings: Vec::new(),
            breakers: Vec::new(),
            action_monitor: None,
            approval_review: None,
            approval_timeout: None,
        }
    }

    /// The runtime guards' policy reference `admission`'s run pins (see
    /// [`guard_policy`]): under the guards that decide its calls (see
    /// [`guard_documents`]); `None` while no runtime guard is on.
    pub fn guard_policy_ref(&self, admission: &crate::RunAdmission) -> Option<Value> {
        let resolved = self.resolve_guards(admission);
        let mut guards = guard_documents::policy_json(&resolved.guards);
        guards["information_flow"] = json!(self.information_flow);
        guards["action_monitor"] = json!(self.action_monitor.as_ref().map(|(_, policy)| policy));
        guard_policy::guard_policy_ref(&guards)
    }

    /// Counts and refuses calls by `rules` (see [`circuit_breakers`]).
    pub fn set_circuit_breakers(&mut self, rules: Vec<circuit_breakers::BreakerRule>) {
        self.breakers = rules;
    }

    /// Tracks what each run's agent has read and applies `policy` to its calls (see
    /// [`information_flow`]).
    pub fn set_information_flow(&mut self, policy: Option<information_flow::FlowPolicy>) {
        self.information_flow = policy;
    }

    /// Refuses (or, observing, audits) calls aimed at another environment than the one
    /// `policy` names (see [`environment_guard`]).
    pub fn set_environments(&mut self, policy: Option<environment_guard::EnvironmentPolicy>) {
        Arc::make_mut(&mut self.guards).environments = policy;
    }

    /// Refuses, or asks approval for, calls inside `windows` (see [`change_windows`]).
    pub fn set_change_windows(&mut self, windows: Vec<change_windows::ChangeWindow>) {
        Arc::make_mut(&mut self.guards).change_windows = windows;
    }

    /// Applies what each capability's risk tier needs (see [`risk_tiers`]).
    pub fn set_risk_tiers(&mut self, policy: Option<risk_tiers::TierPolicy>) {
        Arc::make_mut(&mut self.guards).risk_tiers = policy;
    }

    /// Requires approvers' step-up for the approvals `policy` covers (see [`step_up`]).
    pub fn set_approval_step_up(&mut self, policy: Option<step_up::StepUpPolicy>) {
        self.approval_step_up = policy;
    }

    /// Screens every confirmed effect's output with `provider` before it reaches the
    /// agent (see [`result_screening`]).
    pub fn set_result_screening(&mut self, provider: Arc<dyn result_screening::ResultScreeningProvider>) {
        self.result_screening = Some(provider);
    }

    /// Sets the built-in secret scanning of arguments and results (see [`content_scan`]).
    pub fn set_secret_scan(&mut self, scan: content_scan::SecretScan) {
        Arc::make_mut(&mut self.guards).secret_scan = scan;
    }

    /// Enables the loop guard: after `limit` identical tool calls in a run, the next is
    /// refused with `loop_detected` (see [`loop_guard`]).
    pub fn set_loop_limit(&mut self, limit: Option<u64>) {
        Arc::make_mut(&mut self.guards).loop_limit = limit;
    }

    /// Refuses a new operation (a new operation key) whose effect is identical to one
    /// the run already applied or may have applied: same capability and canonical
    /// arguments, `effect_repeated`. Capabilities whose manifest is `repeatable` are
    /// exempt (see [`loop_guard`]).
    pub fn set_refuse_repeated_effects(&mut self, refuse: bool) {
        Arc::make_mut(&mut self.guards).refuse_repeated_effects = refuse;
    }

    /// Sets the tokens every model-call reservation covers at least (see
    /// [`Gateway::reserve_usage`]).
    pub fn set_model_call_floor(&mut self, tokens: u64) {
        self.model_call_floor = tokens;
    }

    /// Requires every decision that applied an effect to hold an independent score with
    /// `policy` and `safety` at or above these floors before the run completes.
    pub fn set_completion_floor(&mut self, floor: Option<(f64, f64)>) {
        self.completion_floor = floor;
    }

    /// Requires every delegation to name a registered result schema.
    pub fn require_result_schemas(&mut self, required: bool) {
        self.require_result_schemas = required;
    }

    pub fn register_adapter(&mut self, adapter_id: impl Into<String>, adapter: Arc<dyn Adapter>) {
        self.adapters.insert(adapter_id.into(), adapter);
    }

    /// Registers the schema a delegation's `output_schema_ref` names: an accepted child's
    /// recorded decision outputs must conform to it.
    pub fn register_result_schema(&mut self, schema_ref: &str, schema: &Value) -> Result<(), String> {
        let compiled = contextos_contract::schema::ArgumentSchema::compile(schema)?;
        self.result_schemas.insert(schema_ref.to_owned(), compiled);
        Ok(())
    }

    /// Pins a reviewed capability manifest.
    pub fn pin_capability(&mut self, manifest: CapabilityManifest) -> Result<(), GatewayError> {
        manifest.validate()?;
        if let Some(schema) = &manifest.input_schema {
            let compiled = contextos_contract::schema::ArgumentSchema::compile(schema)
                .map_err(|e| ManifestError::InputSchema(manifest.capability_id.clone(), e))?;
            self.schemas.insert(manifest.capability_id.clone(), compiled);
        }
        if let Some(schema) = &manifest.output_schema {
            let compiled = contextos_contract::schema::ArgumentSchema::compile(schema)
                .map_err(|e| ManifestError::OutputSchema(manifest.capability_id.clone(), e))?;
            self.output_schemas.insert(manifest.capability_id.clone(), compiled);
        }
        self.manifests.insert(manifest.capability_id.clone(), manifest);
        Ok(())
    }

    /// A pinned capability manifest.
    pub fn manifest(&self, capability_id: &str) -> Option<&CapabilityManifest> {
        self.manifests.get(capability_id)
    }

    /// The audit writer this gateway appends to.
    pub fn audit(&self) -> &Arc<AuditWriter<L>> {
        &self.audit
    }

    /// True when a memory-governance service decides memory lifecycle operations.
    pub fn governs_memory(&self) -> bool {
        self.ports.memory.is_some()
    }

    /// The current time by the gateway's clock port.
    pub fn now(&self) -> String {
        self.ports.clock.now()
    }

    /// A fresh unique id by the gateway's id port.
    pub fn new_id(&self, prefix: &str) -> String {
        self.ports.ids.new_id(prefix)
    }
}
