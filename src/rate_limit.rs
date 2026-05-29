use std::collections::HashMap;

/// Per-agent rate limiting with configurable windows.
#[derive(Debug)]
pub struct RateLimit {
    /// Max requests per window.
    pub max_requests: u32,
    /// Window in seconds.
    pub window_secs: u64,
    /// agent_id -> action -> timestamps within the current window.
    counters: HashMap<String, HashMap<String, Vec<u64>>>,
}

impl RateLimit {
    pub fn new(max_requests: u32, window_secs: u64) -> Self {
        Self {
            max_requests,
            window_secs,
            counters: HashMap::new(),
        }
    }

    /// Check if the agent+action is within rate limits at `now`.
    pub fn check(&self, agent: &str, action: &str, now: u64) -> bool {
        let count = self.current_count(agent, action, now);
        count < self.max_requests
    }

    /// Record a request for the agent+action at `now`.
    pub fn record(&mut self, agent: &str, action: &str, now: u64) {
        let window_start = now.saturating_sub(self.window_secs);
        let entry = self
            .counters
            .entry(agent.to_string())
            .or_default()
            .entry(action.to_string())
            .or_default();
        entry.retain(|t| *t > window_start);
        entry.push(now);
    }

    fn current_count(&self, agent: &str, action: &str, now: u64) -> u32 {
        let window_start = now.saturating_sub(self.window_secs);
        self.counters
            .get(agent)
            .and_then(|m| m.get(action))
            .map(|v| v.iter().filter(|t| **t > window_start).count() as u32)
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limit_allows_under_threshold() {
        let mut rl = RateLimit::new(3, 60);
        assert!(rl.check("agent-1", "action", 100));
        rl.record("agent-1", "action", 100);
        assert!(rl.check("agent-1", "action", 110));
        rl.record("agent-1", "action", 110);
        assert!(rl.check("agent-1", "action", 120));
    }

    #[test]
    fn rate_limit_blocks_over_threshold() {
        let mut rl = RateLimit::new(2, 60);
        rl.record("agent-1", "action", 100);
        rl.record("agent-1", "action", 110);
        assert!(!rl.check("agent-1", "action", 120));
    }

    #[test]
    fn rate_limit_resets_after_window() {
        let mut rl = RateLimit::new(2, 60);
        rl.record("agent-1", "action", 100);
        rl.record("agent-1", "action", 110);
        // After the window expires (60s), old records are pruned
        assert!(rl.check("agent-1", "action", 200));
        rl.record("agent-1", "action", 200);
        assert!(rl.check("agent-1", "action", 210));
    }
}
