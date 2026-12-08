# Platform Error Handling (`common/errs`)

Use `github.com/heliantheons/common/errs` to classify failures inside Go services and translate them at HTTP and gRPC boundaries. The initial rollout covers Aegis calling Hermes to read the current user's profile. Other endpoints keep their existing contracts until migrated.

## Model

`errs.Error` has three fields:

- `Kind`: the single classification that separates client-caused failures (4xx) from server failures (5xx) and drives HTTP status codes, gRPC codes, and log levels. Zero value defaults to `KindInternal`.
- `Message`: explicitly selected, client-safe text (4xx only). Server-side errors always emit generic default messages.
- `Cause`: optional underlying error preserved via `Unwrap` for `errors.Is` / `errors.As` and internal logs/traces.

Use standard Go `fmt.Errorf("...: %w", err)` for extra in-process context and OpenTelemetry traces (`common/observability` + `common/log`) for cross-service correlation. Protocol-specific payloads or sub-codes (such as OAuth `{error, error_description}` or flow preconditions) stay at the service boundary rather than in `common/errs`.

## Kind Matrix

| `Kind` | Code | HTTP | gRPC |
|---|---|---|---|
| `KindInternal` | `internal_error` | `500` | `Internal` |
| `KindUnavailable` | `unavailable` | `503` | `Unavailable` |
| `KindDeadlineExceeded` | `deadline_exceeded` | `504` | `DeadlineExceeded` |
| `KindCanceled` | `canceled` | `499` (non-standard; caller often already disconnected) | `Canceled` |
| `KindInvalid` | `invalid_request` | `400` | `InvalidArgument` |
| `KindUnauthenticated` | `unauthenticated` | `401` | `Unauthenticated` |
| `KindPermissionDenied` | `permission_denied` | `403` | `PermissionDenied` |
| `KindNotFound` | `not_found` | `404` | `NotFound` |
| `KindConflict` | `conflict` | `409` | `AlreadyExists` |
| `KindPreconditionFailed` | `precondition_failed` | `412` | `FailedPrecondition` |
| `KindUnprocessable` | `unprocessable_entity` | `422` | `InvalidArgument` |
| `KindRateLimited` | `rate_limited` | `429` | `ResourceExhausted` |

A caller canceling a request is not a service failure. An upstream deadline is not equivalent to an unavailable service, and neither makes it safe to retry a non-idempotent operation. Gateways should translate an upstream rejection or cancellation according to the request they received rather than blindly forwarding it as a client error.

## Usage

### Service layer

```go
rec, err := repo.FindByID(ctx, id)
if errors.Is(err, ErrRecipeMissing) {
    return nil, errs.Wrap(errs.KindNotFound, "recipe not found", err)
}
if err != nil {
    return nil, fmt.Errorf("lookup recipe: %w", err)
}
return rec, nil
```

### HTTP / Gin

Use `errs.Handle` to adapt an error-returning handler or `errs.WriteJSON` at an existing boundary. The default response body is `{code, message}`. Server-side causes are recorded in internal logs and traces and never returned to clients. A failure after the response has been committed is recorded without rewriting the response.

### gRPC

- Server: call `errs.ToGRPC` at the RPC boundary or use `errs.UnaryServerInterceptor` to translate once and record telemetry.
- Client: call `errs.FromGRPC(err)` at the RPC client boundary. Remote status messages are not reused as public messages; the original error remains available locally as `Cause`.
- Standard gRPC does not distinguish 422 from 400; `KindUnprocessable` maps to `InvalidArgument` over gRPC and decodes as `KindInvalid`.
