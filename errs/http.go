package errs

import (
	"context"
	"log/slog"

	"github.com/gin-gonic/gin"
	otelcodes "go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

// PublicPayload is the client-safe JSON body written by WriteJSON.
type PublicPayload struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// PublicPayload returns the client-safe JSON payload for HTTP responses.
func (e *Error) PublicPayload() PublicPayload {
	if e == nil {
		return PublicPayload{
			Code:    KindInternal.String(),
			Message: KindInternal.DefaultMessage(),
		}
	}
	return PublicPayload{
		Code:    e.Kind.String(),
		Message: e.PublicMessage(),
	}
}

// LogAttrs returns structured attributes describing err for internal logs.
func LogAttrs(err error) []slog.Attr {
	if err == nil {
		return nil
	}
	e := From(err)
	return []slog.Attr{
		slog.String("error_kind", e.Kind.String()),
		slog.String("error", err.Error()),
	}
}

// Record logs err at a level matching its responsibility and marks the active
// span on server-side failures.
func Record(ctx context.Context, logger *slog.Logger, err error) {
	if err == nil {
		return
	}
	e := From(err)
	if e.Kind.IsServer() {
		span := trace.SpanFromContext(ctx)
		span.RecordError(err)
		span.SetStatus(otelcodes.Error, e.Kind.DefaultMessage())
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
	c.JSON(e.HTTPStatus(), e.PublicPayload())
}

// Handle adapts an error-returning Gin handler to the platform HTTP boundary.
func Handle(logger *slog.Logger, fn func(c *gin.Context) error) gin.HandlerFunc {
	return func(c *gin.Context) {
		WriteJSON(c, logger, fn(c))
	}
}
