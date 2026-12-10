# Access control

`accessctl.Manager` coordinates the Redis-backed `throttle` operations. Read and write errors are returned to the caller; there is no fail-open fallback.

- `ProbeRate` checks and records the request in each configured dimension. With no policies it makes no Redis call. With multiple policies it checks all dimensions before recording. The writes are atomic per dimension, not across dimensions: if a later write fails, stop processing the request even though earlier counters may have advanced.
- `ProbeFailure` checks the current failure threshold without adding a failure. `Strike` records an actual verification failure and computes `retryAfter` from the sliding-window release timestamp (matching `ProbeFailure`). `Reset` clears the failure counter key after successful verification. Keep failure counters separate from request-rate counters.
- A nil error with a positive `retryAfter` means the request was rate-limited. A non-nil error is **not** a rate-limit decision: stop processing and pass the error through the service boundary. Redis operation failures, invalid policies, and invalid replies are internal errors (HTTP 500). Only confirmed limits should be reported as HTTP 429.

Migration: `ProbeRate` now returns `(retryAfter, error)`; `Strike` returns `(action, retryAfter, error)`. Handle the error before using the decision. `NewManager` requires a throttler and no longer accepts a logger, because the caller owns error reporting.
