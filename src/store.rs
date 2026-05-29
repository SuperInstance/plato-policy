use crate::Policy;

/// Stores and retrieves policies with priority ordering.
#[derive(Debug, Default)]
pub struct PolicyStore {
    policies: Vec<Policy>,
}

impl PolicyStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Load policies, replacing any existing ones.
    pub fn load_policies(&mut self, policies: Vec<Policy>) {
        self.policies = policies;
        self.sort();
    }

    /// Add a single policy.
    pub fn add(&mut self, policy: Policy) {
        self.policies.push(policy);
        self.sort();
    }

    /// Remove a policy by id.
    pub fn remove(&mut self, id: &str) -> bool {
        let before = self.policies.len();
        self.policies.retain(|p| p.id != id);
        before != self.policies.len()
    }

    /// Get all policies for a given subject.
    pub fn policies_for(&self, subject: &str) -> Vec<&Policy> {
        self.policies
            .iter()
            .filter(|p| p.subject == subject || p.subject == "*")
            .collect()
    }

    /// Get all policies, sorted by priority (highest first).
    pub fn all(&self) -> &[Policy] {
        &self.policies
    }

    fn sort(&mut self) {
        self.policies.sort_by(|a, b| b.priority.cmp(&a.priority));
    }
}
