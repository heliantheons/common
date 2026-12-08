package errs

import (
	"context"
	"log/slog"
	"strconv"

	"github.com/gin-gonic/gin"
	"go.opentelemetry.io/otel/attribute"
	otelcodes "go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

// PublicPayload is the default client-safe JSON body written by WriteJSON.
type PublicPayload struct {
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Data    map[string]any `json:"data,omitempty"`
}

// PublicPayload returns safe response data; arbitrary Meta is never serialized.
func (e *Error) PublicPayload() PublicPayload {
	payload := PublicPayload{Code: e.PublicCode(), Message: e.PublicMessage()}
	if e != nil && e.Kind == KindRateLimited && e.RetryAfter > 0 && e.RetryAfter <= maxRetrySeconds {
		payload.Data = map[string]any{"retry_after": e.RetryAfter}
	}
	return payload
}

// LogAttrs describes the classification and operation path without including
// raw error messages or metadata. Operation names must be static, non-secret labels.
func LogAttrs(err error) []slog.Attr {
	if err == nil {
		return nil
	}
	e := From(err)
	attrs := []slog.Attr{
		slog.String("error_kind", e.Kind.String()),
		slog.String("error_code", e.PublicCode()),
	}
	if ops := Ops(err); len(ops) > 0 {
		attrs = append(attrs, slog.Any("error_ops", ops))
	}
	return attrs
}

// Record logs the classification and records safe span attributes on server
// failures. Cause remains available to explicitly reviewed diagnostic code.
func Record(ctx context.Context, logger *slog.Logger, err error) {
	if err == nil {
		return
	}
	e := From(err)
	if e.Kind.IsServer() {
		span := trace.SpanFromContext(ctx)
		span.SetStatus(otelcodes.Error, e.Kind.DefaultMessage())
		span.AddEvent("request failed", trace.WithAttributes(
			attribute.String("error.kind", e.Kind.String()),
			attribute.StringSlice("error.ops", Ops(err)),
		))
	}
	if logger == nil {
		return
	}
	level, message := slog.LevelWarn, "request rejected"
	switch {
	case e.Kind.IsServer():
		level, message = slog.LevelError, "request failed"
	case e.Kind == KindCanceled:
		level, message = slog.LevelDebug, "request canceled"
	}
	logger.LogAttrs(ctx, level, message, LogAttrs(err)...)
}

// WriteJSON records err and writes the safe JSON response if it is not committed.
func WriteJSON(c *gin.Context, logger *slog.Logger, err error) {
	if err == nil {
		return
	}
	Record(c.Request.Context(), logger, err)
	c.Abort()
	if c.Writer.Written() {
		return
	}
	e := From(err)
	if e.Kind == KindRateLimited && e.RetryAfter > 0 && e.RetryAfter <= maxRetrySeconds {
		c.Header("Retry-After", strconv.Itoa(e.RetryAfter))
	}
	c.JSON(e.HTTPStatus(), e.PublicPayload())
}

// Handle adapts an error-returning Gin handler to the platform HTTP boundary.
func Handle(logger *slog.Logger, fn func(c *gin.Context) error) gin.HandlerFunc {
	return func(c *gin.Context) {
		WriteJSON(c, logger, fn(c))
	}
}
