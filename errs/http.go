package errs

import (
	"context"
	"log/slog"
	"strconv"

	"github.com/gin-gonic/gin"
	otelcodes "go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

// PublicPayload is the default client-safe JSON body written by WriteJSON.
type PublicPayload struct {
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Data    map[string]any `json:"data,omitempty"`
}

// PublicPayload builds the client-safe JSON representation of e.
// Server-side errors (5xx) redact Message and omit Data.
func (e *Error) PublicPayload() PublicPayload {
	if e == nil {
		return PublicPayload{
			Code:    KindInternal.String(),
			Message: KindInternal.DefaultMessage(),
		}
	}
	payload := PublicPayload{
		Code:    e.EffectiveCode(),
		Message: e.PublicMessage(),
	}
	if e.Kind.IsClient() && len(e.Meta) > 0 {
		payload.Data = e.Meta
	}
	return payload
}

// LogAttrs returns structured slog attributes describing err, including its
// Kind, business Code, HTTP status, full operation trace, and diagnostic string.
func LogAttrs(err error) []slog.Attr {
	if err == nil {
		return nil
	}
	e := From(err)
	attrs := []slog.Attr{
		slog.String("error_kind", e.Kind.String()),
		slog.String("error_code", e.EffectiveCode()),
		slog.Int("http_status", e.HTTPStatus()),
		slog.String("error", err.Error()),
	}
	if ops := Ops(err); len(ops) > 0 {
		attrs = append(attrs, slog.Any("error_ops", ops))
	}
	return attrs
}

// Record logs err at Warn (client 4xx) or Error (server 5xx) level and marks the
// active OpenTelemetry span as failed on server-side errors.
func Record(ctx context.Context, logger *slog.Logger, err error) {
	if err == nil {
		return
	}
	e := From(err)
	if e.Kind.IsServer() {
		if span := trace.SpanFromContext(ctx); span.IsRecording() {
			span.RecordError(err)
			span.SetStatus(otelcodes.Error, e.Error())
		}
	}
	if logger == nil {
		return
	}
	attrs := LogAttrs(err)
	if e.Kind.IsServer() {
		logger.LogAttrs(ctx, slog.LevelError, "request failed", attrs...)
		return
	}
	logger.LogAttrs(ctx, slog.LevelWarn, "request rejected", attrs...)
}

// WriteJSON records err for observability and writes the redacted JSON response to c.
// For KindRateLimited errors containing a positive integer retry_after in Meta,
// WriteJSON also sets the standard Retry-After HTTP response header.
func WriteJSON(c *gin.Context, logger *slog.Logger, err error) {
	if err == nil {
		return
	}
	e := From(err)
	Record(c.Request.Context(), logger, err)
	if e.Kind == KindRateLimited {
		if retryAfter, ok := retryAfterSeconds(e.Meta); ok {
			c.Header("Retry-After", strconv.Itoa(retryAfter))
		}
	}
	c.JSON(e.HTTPStatus(), e.PublicPayload())
}

// Handle adapts an error-returning Gin handler so every failure flows through
// a single HTTP mapping, redaction, and logging boundary.
func Handle(logger *slog.Logger, fn func(c *gin.Context) error) gin.HandlerFunc {
	return func(c *gin.Context) {
		if err := fn(c); err != nil && !c.Writer.Written() {
			WriteJSON(c, logger, err)
		}
	}
}

func retryAfterSeconds(meta map[string]any) (int, bool) {
	if len(meta) == 0 {
		return 0, false
	}
	v, ok := meta["retry_after"]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case int:
		return n, n > 0
	case int64:
		return int(n), n > 0
	default:
		return 0, false
	}
}
