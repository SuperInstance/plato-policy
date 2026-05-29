use crate::audit::AuditLog;
use crate::context::PolicyContext;
use crate::decision::PolicyDecision;
use crate::policy::{Policy, PolicyEffect};
use crate::store::PolicyStore;

/// The main policy evaluation engine.
pub struct PolicyEngine {
    store: PolicyStore,
    audit: AuditLog,
}

impl PolicyEngine {
    pub fn new() -> Self {
        Self {
            store: PolicyStore::new(),
            audit: AuditLog::new(),
        }
    }

    /// Add a policy to the engine.
    pub fn add_policy(&mut self, policy: Policy) {
        self.store.add(policy);
    }

    /// Remove a policy by id.
    pub fn remove_policy(&mut self, id: &str) -> bool {
        self.store.remove(id)
    }

    /// Evaluate policies for the given context.
    pub fn evaluate(&mut self, context: &PolicyContext) -> PolicyDecision {
        let decision = self.evaluate_internal(context);
        self.audit.log(decision.clone());
        decision
    }

    fn evaluate_internal(&self, context: &PolicyContext) -> PolicyDecision {
        for policy in self.store.all() {
            // Skip expired policies
            if policy.is_expired(context.timestamp) {
                continue;
            }
            if policy.matches_subject(&context.agent_id)
                && policy.matches_action(&context.action)
                && policy.matches_resource(&context.resource)
            {
                return PolicyDecision::from_policy(&policy.id, &policy.effect);
            }
        }
        PolicyDecision::deny_default()
    }

    /// Get a reference to the audit log.
    pub fn audit(&self) -> &AuditLog {
        &self.audit
    }

    /// Get a reference to the policy store.
    pub fn store(&self) -> &PolicyStore {
        &self.store
    }
}

/// Generate default policy set for Plato agents.
pub fn default_policies() -> Vec<Policy> {
    vec![
        // Deny all file writes outside workspace
        Policy::new(
            "deny-file-write-outside-workspace",
            "*",
            "file.write",
            "/*",
            PolicyEffect::Deny,
            100,
        ),
        // Allow all reads within workspace
        Policy::new(
            "allow-file-read-workspace",
            "*",
            "file.read",
            "/workspace/*",
            PolicyEffect::Allow,
            90,
        ),
        // Deny vision capture without explicit enable
        Policy::new(
            "deny-vision-capture",
            "*",
            "vision.capture",
            "*",
            PolicyEffect::Deny,
            100,
        ),
        // Allow text-based senses with rate limit
        Policy::new(
            "allow-text-senses-manus",
            "*",
            "manus.*",
            "*",
            PolicyEffect::Allow,
            80,
        ),
        Policy::new(
            "allow-text-senses-playwright",
            "*",
            "playwright.*",
            "*",
            PolicyEffect::Allow,
            80,
        ),
        // Ask for any external network access
        Policy::new(
            "ask-network-access",
            "*",
            "network.*",
            "*",
            PolicyEffect::Ask,
            95,
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::PolicyContext;

    fn ctx(action: &str, resource: &str) -> PolicyContext {
        PolicyContext::new("agent-1", "test", resource, action, 1000, "local")
    }

    #[test]
    fn deny_by_default_when_no_policies_match() {
        let mut engine = PolicyEngine::new();
        let decision = engine.evaluate(&ctx("unknown.action", "/something"));
        assert!(!decision.allowed);
        assert_eq!(decision.effect, PolicyEffect::Deny);
        assert!(decision.matched_policy.is_none());
    }

    #[test]
    fn explicit_allow_overrides_default_deny() {
        let mut engine = PolicyEngine::new();
        engine.add_policy(Policy::new(
            "allow-test",
            "agent-1",
            "file.read",
            "/workspace/docs",
            PolicyEffect::Allow,
            50,
        ));
        let decision = engine.evaluate(&ctx("file.read", "/workspace/docs"));
        assert!(decision.allowed);
        assert_eq!(decision.matched_policy.as_deref(), Some("allow-test"));
    }

    #[test]
    fn higher_priority_wins() {
        let mut engine = PolicyEngine::new();
        engine.add_policy(Policy::new(
            "low-allow",
            "agent-1",
            "file.read",
            "/workspace/data",
            PolicyEffect::Allow,
            10,
        ));
        engine.add_policy(Policy::new(
            "high-deny",
            "agent-1",
            "file.read",
            "/workspace/data",
            PolicyEffect::Deny,
            100,
        ));
        let decision = engine.evaluate(&ctx("file.read", "/workspace/data"));
        assert!(!decision.allowed);
        assert_eq!(decision.matched_policy.as_deref(), Some("high-deny"));
    }

    #[test]
    fn wildcard_subject_matches_any_agent() {
        let mut engine = PolicyEngine::new();
        engine.add_policy(Policy::new(
            "wildcard-allow",
            "*",
            "file.read",
            "/workspace/*",
            PolicyEffect::Allow,
            50,
        ));
        let context = PolicyContext::new("any-agent", "test", "/workspace/x", "file.read", 1000, "local");
        let decision = engine.evaluate(&context);
        assert!(decision.allowed);
    }

    #[test]
    fn deny_policy_blocks_action() {
        let mut engine = PolicyEngine::new();
        engine.add_policy(Policy::new(
            "block-write",
            "*",
            "file.write",
            "/*",
            PolicyEffect::Deny,
            100,
        ));
        let decision = engine.evaluate(&ctx("file.write", "/etc/passwd"));
        assert!(!decision.allowed);
    }

    #[test]
    fn ask_policy_returns_ask_effect() {
        let mut engine = PolicyEngine::new();
        engine.add_policy(Policy::new(
            "ask-network",
            "*",
            "network.*",
            "*",
            PolicyEffect::Ask,
            50,
        ));
        let decision = engine.evaluate(&ctx("network.http", "https://example.com"));
        assert!(!decision.allowed);
        assert_eq!(decision.effect, PolicyEffect::Ask);
    }

    #[test]
    fn expired_policy_is_ignored() {
        let mut engine = PolicyEngine::new();
        engine.add_policy(
            Policy::new(
                "expired-allow",
                "agent-1",
                "file.read",
                "/workspace/x",
                PolicyEffect::Allow,
                50,
            )
            .with_expiry(500), // expired before context timestamp of 1000
        );
        let decision = engine.evaluate(&ctx("file.read", "/workspace/x"));
        assert!(!decision.allowed); // falls through to default deny
    }

    #[test]
    fn multiple_policies_evaluated_in_priority_order() {
        let mut engine = PolicyEngine::new();
        engine.add_policy(Policy::new("p-low", "*", "action", "*", PolicyEffect::Allow, 10));
        engine.add_policy(Policy::new("p-mid", "*", "action", "*", PolicyEffect::Deny, 50));
        engine.add_policy(Policy::new("p-high", "*", "action", "*", PolicyEffect::Allow, 100));
        let decision = engine.evaluate(&ctx("action", "anything"));
        assert!(decision.allowed);
        assert_eq!(decision.matched_policy.as_deref(), Some("p-high"));
    }

    #[test]
    fn audit_log_records_all_decisions() {
        let mut engine = PolicyEngine::new();
        engine.add_policy(Policy::new("allow", "*", "a", "*", PolicyEffect::Allow, 10));
        engine.evaluate(&ctx("a", "r1"));
        engine.evaluate(&PolicyContext::new("x", "y", "z", "nope", 1000, "local"));
        assert_eq!(engine.audit().len(), 2);
        let recent = engine.audit().recent(2);
        // Most recent first
        assert!(!recent[0].allowed);
        assert!(recent[1].allowed);
    }

    #[test]
    fn default_policies_load_correctly() {
        let mut engine = PolicyEngine::new();
        for p in default_policies() {
            engine.add_policy(p);
        }
        // Deny write outside workspace
        let d = engine.evaluate(&ctx("file.write", "/etc/passwd"));
        assert!(!d.allowed);

        // Allow read within workspace
        let d = engine.evaluate(&ctx("file.read", "/workspace/foo.txt"));
        assert!(d.allowed);

        // Deny vision capture
        let d = engine.evaluate(&ctx("vision.capture", "camera-1"));
        assert!(!d.allowed);

        // Ask for network
        let d = engine.evaluate(&ctx("network.http", "https://example.com"));
        assert_eq!(d.effect, PolicyEffect::Ask);
    }

    #[test]
    fn remove_policy_works() {
        let mut engine = PolicyEngine::new();
        engine.add_policy(Policy::new("p1", "*", "a", "*", PolicyEffect::Allow, 10));
        assert!(engine.remove_policy("p1"));
        let d = engine.evaluate(&ctx("a", "r"));
        assert!(!d.allowed);
    }
}
