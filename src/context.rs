/// Context of a policy evaluation request.
#[derive(Debug, Clone)]
pub struct PolicyContext {
    pub agent_id: String,
    pub module: String,
    pub resource: String,
    pub action: String,
    pub timestamp: u64,
    pub location: String,
}

impl PolicyContext {
    pub fn new(
        agent_id: impl Into<String>,
        module: impl Into<String>,
        resource: impl Into<String>,
        action: impl Into<String>,
        timestamp: u64,
        location: impl Into<String>,
    ) -> Self {
        Self {
            agent_id: agent_id.into(),
            module: module.into(),
            resource: resource.into(),
            action: action.into(),
            timestamp,
            location: location.into(),
        }
    }
}
