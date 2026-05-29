use serde::{Deserialize, Serialize};

/// Effect of a policy rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PolicyEffect {
    Allow,
    Deny,
    /// Requires human approval before proceeding.
    Ask,
}

/// A single policy rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    pub id: String,
    /// Subject: agent_id or "*" for wildcard.
    pub subject: String,
    /// Action pattern, e.g. "file.read", "vision.capture".
    pub action: String,
    /// Resource path/pattern.
    pub resource: String,
    pub effect: PolicyEffect,
    /// Higher priority policies are evaluated first.
    pub priority: i32,
    /// Unix timestamp when this policy expires, if set.
    pub expires_at: Option<u64>,
}

impl Policy {
    pub fn new(
        id: impl Into<String>,
        subject: impl Into<String>,
        action: impl Into<String>,
        resource: impl Into<String>,
        effect: PolicyEffect,
        priority: i32,
    ) -> Self {
        Self {
            id: id.into(),
            subject: subject.into(),
            action: action.into(),
            resource: resource.into(),
            effect,
            priority,
            expires_at: None,
        }
    }

    pub fn with_expiry(mut self, expires_at: u64) -> Self {
        self.expires_at = Some(expires_at);
        self
    }

    /// Check if this policy has expired relative to `now` (unix timestamp).
    pub fn is_expired(&self, now: u64) -> bool {
        self.expires_at.map_or(false, |exp| now >= exp)
    }

    /// Does this policy's subject match the given agent?
    pub fn matches_subject(&self, agent_id: &str) -> bool {
        self.subject == "*" || self.subject == agent_id
    }

    /// Does this policy's action match? Supports prefix matching with "*".
    pub fn matches_action(&self, action: &str) -> bool {
        if self.action == "*" || self.action == action {
            return true;
        }
        // Support "file.*" style wildcards
        if let Some(prefix) = self.action.strip_suffix(".*") {
            return action.starts_with(prefix) && action.contains('.');
        }
        self.action == action
    }

    /// Does this policy's resource match? Supports simple glob-style "*" matching.
    pub fn matches_resource(&self, resource: &str) -> bool {
        if self.resource == "*" || self.resource == resource {
            return true;
        }
        // Simple prefix matching: "/workspace/*" matches "/workspace/foo"
        if let Some(prefix) = self.resource.strip_suffix("/*") {
            return resource == prefix || resource.starts_with(&format!("{}/", prefix));
        }
        self.resource == resource
    }
}
