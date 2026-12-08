# Platform Error Handling (`common/errs`)

Use `github.com/heliantheons/common/errs` to classify failures inside Go services and translate them at HTTP and gRPC boundaries. The initial rollout covers Aegis calling Hermes to read the current user's profile. Other endpoints keep their existing contracts until migrated.

## Decision

A failure has two audiences. Operators need the failing operation and a way to inspect the cause; callers need stable outcomes without internal implementation details. Logging and forwarding raw errors would preserve text but could expose credentials or upstream diagnostics. Flattening every error at the boundary would lose actionable distinctions such as a missing user versus an unavailable dependency. Instead:

- Preserve the local cause with `Unwrap` and add static operation names with `errs.Wrap`. Explicitly classify a known error at the layer that understands it. Unclassified errors default to `KindInternal`; Go context cancellation and deadlines have separate kinds.
- Set `Code` and `Message` only to explicitly selected, client-safe values. Never use third-party error text or user-provided values as public codes or messages. `Meta` is internal only; document and type each detail that actually needs to cross a boundary.
- At the boundary, render the public payload and record the classification and operation path. Automatic logs and spans never include raw `Cause`, `Message`, or `Meta`. Inspect causes locally or explicitly log allowlisted diagnostic fields. Use the trace ID to correlate failures across services.
- HTTP and gRPC mappings are not a general-purpose, lossless serialization of Go errors. Preserve the protocol's envelope on existing endpoints (for example, OAuth `{error, error_description}`). Adoption does not add a retry policy.

## Kind Matrix

| `Kind` | Default `Code` | HTTP | gRPC |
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
| `KindUnprocessable` | `unprocessable_entity` | `422` | `InvalidArgument` with `ErrorInfo` |
| `KindRateLimited` | `rate_limited` | `429` | `ResourceExhausted` |

A caller canceling a request is not a service failure. An upstream deadline is not equivalent to an unavailable service, and neither makes it safe to retry a non-idempotent operation. Gateways should translate an upstream rejection or cancellation according to the request they received, not blindly forward it as a client error.

## Usage

### Service layer

```go
rec, err := repo.FindByID(ctx, id)
if errors.Is(err, ErrRecipeMissing) {
    return nil, errs.WrapKind(errs.KindNotFound, "recipe.lookup", "recipe not found", err)
}
if err != nil {
    return nil, errs.Wrap("recipe.lookup", err)
}
return rec, nil
```

### HTTP / Gin

Use `errs.Handle` to adapt an error-returning handler or `errs.WriteJSON` at an existing boundary. The default response is `{code, message, data?}`. Only a positive, bounded `RetryAfter` for a rate-limit failure populates `data.retry_after` and the `Retry-After` header. A failure after the response has been committed is recorded without rewriting the response.

### gRPC

- Server: call `errs.ToGRPC` at the RPC boundary or use `errs.UnaryServerInterceptor` to translate once and record telemetry.
- Client: call `errs.FromGRPC("hermes.GetDecryptedUser", err)` at the RPC client boundary. Remote messages, unknown status details, and arbitrary metadata are not forwarded. The original error remains available as a local cause.
- Platform peers send `google.rpc.ErrorInfo` with domain `errors.heliantheons.com`, reason `PLATFORM_ERROR`, and allowlisted keys `kind` and `code` for client errors. Codes must be stable lower snake case (up to 64 characters). The detail cannot replace the base status classification apart from disambiguating `InvalidArgument` as `KindUnprocessable`. Rate-limit delays use `google.rpc.RetryInfo` with a positive whole-second delay. Server errors have generic messages, canonical codes, and no structured details.
- Legacy peers sending only a gRPC status continue to interoperate through the canonical status mapping. In particular, `InvalidArgument` without platform details maps to `KindInvalid`.
