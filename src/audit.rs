use crate::PolicyDecision;

/// Records all policy decisions for review.
#[derive(Debug)]
pub struct AuditLog {
    entries: Vec<PolicyDecision>,
}

impl AuditLog {
    pub fn new() -> Self {
        Self { entries: Vec::new() }
    }

    /// Log a policy decision.
    pub fn log(&mut self, decision: PolicyDecision) {
        self.entries.push(decision);
    }

    /// Get the N most recent decisions.
    pub fn recent(&self, count: usize) -> Vec<&PolicyDecision> {
        self.entries.iter().rev().take(count).collect()
    }

    /// Total number of logged decisions.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
