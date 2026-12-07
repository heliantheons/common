# Platform Error Handling (`common/errs`)

All Helios Go services share `github.com/heliantheons/common/errs` to enforce a single error discipline across internal layers, HTTP handlers, and gRPC boundaries.

## Core Principles

1. **Internal layers never touch HTTP or gRPC status codes.** Repositories, clients, and domain services return `*errs.Error` (classified by `Kind`) or wrapped standard errors (`errs.Wrap(op, err)`).
2. **Every failure explicitly separates client responsibility (4xx) from system responsibility (5xx).** Unclassified third-party errors default to `KindInternal` (500).
3. **Never lose the cause chain or operation trace.** Annotate boundary transitions with `errs.Wrap("pkg.Op", err)` so `errs.Ops(err)` reconstructs the exact failure path without stack-trace overhead.
4. **Redact server errors at every external boundary.** `KindInternal` and `KindUnavailable` never expose `Cause`, `Op`, or `Meta` in HTTP responses or gRPC status messages; full details go strictly to structured logs and OpenTelemetry spans.

## Kind Matrix

| `Kind` | Responsibility | Default `Code` | HTTP | gRPC |
|---|---|---|---|---|
| `KindInternal` | Server | `internal_error` | `500` | `codes.Internal` |
| `KindUnavailable` | Server | `unavailable` | `503` | `codes.Unavailable` |
| `KindInvalid` | Client | `invalid_request` | `400` | `codes.InvalidArgument` |
| `KindUnauthenticated` | Client | `unauthenticated` | `401` | `codes.Unauthenticated` |
| `KindPermissionDenied` | Client | `permission_denied` | `403` | `codes.PermissionDenied` |
| `KindNotFound` | Client | `not_found` | `404` | `codes.NotFound` |
| `KindConflict` | Client | `conflict` | `409` | `codes.AlreadyExists` |
| `KindPreconditionFailed` | Client | `precondition_failed` | `412` | `codes.FailedPrecondition` |
| `KindUnprocessable` | Client | `unprocessable_entity` | `422` | `codes.InvalidArgument` |
| `KindRateLimited` | Client | `rate_limited` | `429` | `codes.ResourceExhausted` |

## Usage

### 1. Domain & Service Layer

```go
func (s *Service) GetRecipe(ctx context.Context, id string) (*Recipe, error) {
	if id == "" {
		return nil, errs.Invalid("recipe id is required").WithOp("recipe.Get")
	}
	rec, err := s.repo.FindByID(ctx, id)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, errs.WrapKind(errs.KindNotFound, "recipe.Get", "recipe not found", err)
		}
		return nil, errs.Wrap("recipe.Get", err) // defaults to KindInternal
	}
	return rec, nil
}
```

### 2. HTTP / Gin Boundary

```go
router.GET("/recipes/:id", errs.Handle(logger, func(c *gin.Context) error {
	rec, err := svc.GetRecipe(c.Request.Context(), c.Param("id"))
	if err != nil {
		return err
	}
	c.JSON(http.StatusOK, rec)
	return nil
}))
```

Protocol-specific gateways (such as OAuth 2.1 `{error, error_description}` responses in Aegis) can call `errs.From(err)` and `errs.Record(ctx, logger, err)` while rendering their protocol-mandated wire format.

### 3. gRPC Server & Client Boundary

- **Server**: register `errs.UnaryServerInterceptor(logger)` to automatically log, record OTel span errors on 5xx, and translate `*errs.Error` via `errs.ToGRPC`.
- **Client**: wrap downstream RPC errors with `errs.FromGRPC("hermes.GetUser", err)` so client errors like `NotFound` or `AlreadyExists` keep their `Kind` instead of collapsing into `KindInternal`.
