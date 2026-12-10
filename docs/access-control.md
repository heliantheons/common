# Access control

`accessctl.Manager` coordinates Redis-backed `throttle` operations for rate limiting and three-tier failure escalation (`ACAllowed` → `ACCaptcha` → `ACRateLimited`). Read and write errors are always returned to the caller; there is no fail-open fallback.

- `ProbeRate` checks and records request rates across one or more dimensions (`Policy.RateLimits`). With no policies it makes no Redis call. With multiple policies it peeks all dimensions before writing. Writes are atomic per dimension, not across dimensions: if a later write fails, stop processing even though earlier counters may have advanced.
- `Probe` inspects the current failure window without adding a failure. `Strike` records an actual verification failure and evaluates the updated decision (`ACRateLimited` takes precedence over `ACCaptcha`, which takes precedence over `ACAllowed`). `Reset` clears the failure counter key after successful verification. Keep failure counters separate from request-rate counters.
- `Policy` initializes `Captcha` and `Throttle` to `Disabled` (`-1`) via `NewPolicy`, so callers explicitly opt into `CaptchaAt(n)` and/or `ThrottleAt(n)` (`0` means always trigger).
- All evaluation methods return `(Decision{Action, RetryAfter}, error)`. A nil error indicates a confirmed decision (`ACAllowed`, `ACCaptcha`, or `ACRateLimited` with `RetryAfter >= 1` computed from the sliding-window release timestamp). A non-nil error is **not** a decision: stop processing and propagate it through the service boundary (HTTP 500). Only confirmed `ACRateLimited` decisions should be reported as HTTP 429.

Migration: `ProbeRate`, `Probe`, and `Strike` all return `(Decision, error)`, and `Reset(ctx, key)` clears counters. `NewManager` requires a non-nil `*throttle.Throttler` and no longer accepts a logger, because the caller owns error reporting.
