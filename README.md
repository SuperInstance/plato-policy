# plato-policy — Policy Engine for Agent Access Control

Evaluate every agent action against a prioritized rule set. Allow, deny, or require human approval. Rate limiting, audit logging, and deny-by-default included.

**Part of the [Plato](https://github.com/SuperInstance/plato-shell) ecosystem.**

## What This Gives You

- **Policy engine** — prioritize rules, evaluate top match, deny if no match
- **Three effects** — Allow, Deny, Ask (requires human approval)
- **Wildcard matching** — `file.*` matches `file.read` and `file.write`
- **Rate limiting** — per-agent, per-action, sliding window
- **Audit log** — every decision recorded with reason
- **Expiring policies** — time-limited access grants

## Quick Start

```rust
use plato_policy::*;

let mut engine = PolicyEngine::new();

// Add policies (highest priority wins)
engine.add_policy(Policy::new("deny-etc", "*", "file.*", "/etc/*", PolicyEffect::Deny, 100));
engine.add_policy(Policy::new("allow-workspace", "*", "file.*", "/workspace/*", PolicyEffect::Allow, 50));
engine.add_policy(Policy::new("ask-camera", "*", "vision.capture", "*", PolicyEffect::Ask, 75));

// Evaluate
let ctx = PolicyContext::new("agent-1", "manus", "/workspace/data.csv", "file.read", now, "room-1");
let decision = engine.evaluate(&ctx);
assert!(decision.allowed);

// Audit trail
let recent = engine.audit().recent(10);
```

### Rate Limiting

```rust
let mut rl = RateLimit::new(100, 60); // 100 requests per 60 seconds
if rl.check("agent-1", "file.read", now) {
    rl.record("agent-1", "file.read", now);
}
```

## How It Fits

Guards every agent action. [plato-manus](https://github.com/SuperInstance/plato-manus) checks policy before file/API/device operations. [plato-sandbox](https://github.com/SuperInstance/plato-sandbox) checks policy before code execution. [plato-observe](https://github.com/SuperInstance/plato-observe) records every policy decision.

## Installation

```toml
[dependencies]
plato-policy = "0.1"
```

## License

MIT
