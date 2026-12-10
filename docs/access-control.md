# Access control

`accessctl.Manager` coordinates Redis-backed `throttle` operations for rate limiting and bitmask-aggregated access control decisions. Read and write errors are always returned to the caller; there is no fail-open fallback.

- `ACAction` is a `uint32` bitmask (`ACAllowed = 0`, `ACCaptcha = 1`, `ACRateLimited = 2`, extensible with `4, 8, ...`). Multiple triggered actions aggregate via bitwise OR (`ACCaptcha | ACRateLimited`), checked with `Has` / `Any`, and multiple `Decision` values combine with `Decision.Merge`.
- `ProbeRate` checks and records request rates across one or more dimensions (`Policy.RateLimits`). With no policies it makes no Redis call. With multiple policies it peeks all dimensions before writing. Writes are atomic per dimension, not across dimensions: if a later write fails, stop processing even though earlier counters may have advanced.
- `Probe` inspects the current window without adding an event; `Strike` records an event and evaluates every rule attached via `Policy.On(threshold, action)` (`threshold == 0` always matches). `Reset` clears a counter key after successful verification. Keep failure counters separate from request-rate counters.
- All evaluation methods return `(Decision{Action, RetryAfter}, error)`. A nil error indicates a confirmed decision; when `Action.Has(ACRateLimited)` is true, `RetryAfter >= 1` is computed from the sliding-window release timestamp. A non-nil error is **not** a decision: stop processing and propagate it through the service boundary (HTTP 500). Only confirmed `ACRateLimited` decisions should be reported as HTTP 429.

Migration: `ACAction` is now a `uint32` bitmask; `Policy.On(threshold, action)` replaces separate action fields; `ProbeRate`, `Probe`, and `Strike` all return `(Decision, error)`, and `Reset(ctx, key)` clears counters. `NewManager` requires a non-nil `*throttle.Throttler` and no longer accepts a logger, because the caller owns error reporting.
