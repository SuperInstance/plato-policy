use crate::PolicyEffect;

/// Result of a policy evaluation.
#[derive(Debug, Clone)]
pub struct PolicyDecision {
    pub allowed: bool,
    pub effect: PolicyEffect,
    pub matched_policy: Option<String>,
    pub reason: String,
}

impl PolicyDecision {
    pub fn deny_default() -> Self {
        Self {
            allowed: false,
            effect: PolicyEffect::Deny,
            matched_policy: None,
            reason: "No matching policy found; default deny".to_string(),
        }
    }

    pub fn from_policy(id: &str, effect: &PolicyEffect) -> Self {
        Self {
            allowed: effect == &PolicyEffect::Allow,
            effect: effect.clone(),
            matched_policy: Some(id.to_string()),
            reason: format!("Matched policy: {}", id),
        }
    }
}
