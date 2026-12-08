package errs

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// Error is the structured platform error carrying responsibility classification,
// client-safe message, and optional underlying cause.
type Error struct {
	Kind    Kind   `json:"-"`
	Message string `json:"-"` // Explicitly safe client-facing text (4xx only).
	Cause   error  `json:"-"`
}

// New creates a new structured Error with the given Kind and public message.
func New(kind Kind, message string) *Error {
	return &Error{
		Kind:    kind,
		Message: message,
	}
}

// Newf creates a new structured Error with a formatted public message.
func Newf(kind Kind, format string, args ...any) *Error {
	return New(kind, fmt.Sprintf(format, args...))
}

// Error returns a diagnostic string for internal logs and debugging.
// It may include Cause and must never be returned verbatim to clients;
// use PublicMessage when rendering external responses.
func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	parts := []string{e.Kind.String()}
	if e.Message != "" {
		parts = append(parts, e.Message)
	}
	if e.Cause != nil {
		parts = append(parts, e.Cause.Error())
	}
	return strings.Join(parts, ": ")
}

// Unwrap returns the underlying cause for compatibility with errors.Is and errors.As.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// PublicMessage returns a client-safe message.
// Server-side errors are always redacted to their generic default.
func (e *Error) PublicMessage() string {
	if e == nil {
		return KindInternal.DefaultMessage()
	}
	if e.Kind.IsServer() {
		return e.Kind.DefaultMessage()
	}
	if e.Message != "" {
		return e.Message
	}
	return e.Kind.DefaultMessage()
}

// HTTPStatus returns the HTTP status code corresponding to e.Kind.
func (e *Error) HTTPStatus() int {
	if e == nil {
		return KindInternal.HTTPStatus()
	}
	return e.Kind.HTTPStatus()
}

// WithCause returns a shallow copy of e with Cause set.
func (e *Error) WithCause(cause error) *Error {
	if e == nil {
		return &Error{Kind: KindInternal, Cause: cause}
	}
	copied := *e
	copied.Cause = cause
	return &copied
}

// Wrap classifies an underlying error under an explicit Kind and public message.
// If cause is nil, Wrap returns nil.
func Wrap(kind Kind, message string, cause error) error {
	if cause == nil {
		return nil
	}
	return &Error{
		Kind:    kind,
		Message: message,
		Cause:   cause,
	}
}

// Invalid constructs a KindInvalid (400) error.
func Invalid(message string) *Error {
	return New(KindInvalid, message)
}

// Invalidf constructs a formatted KindInvalid (400) error.
func Invalidf(format string, args ...any) *Error {
	return Newf(KindInvalid, format, args...)
}

// Unauthenticated constructs a KindUnauthenticated (401) error.
func Unauthenticated(message string) *Error {
	return New(KindUnauthenticated, message)
}

// PermissionDenied constructs a KindPermissionDenied (403) error.
func PermissionDenied(message string) *Error {
	return New(KindPermissionDenied, message)
}

// NotFound constructs a KindNotFound (404) error.
func NotFound(message string) *Error {
	return New(KindNotFound, message)
}

// Conflict constructs a KindConflict (409) error.
func Conflict(message string) *Error {
	return New(KindConflict, message)
}

// PreconditionFailed constructs a KindPreconditionFailed (412) error.
func PreconditionFailed(message string) *Error {
	return New(KindPreconditionFailed, message)
}

// Unprocessable constructs a KindUnprocessable (422) error.
func Unprocessable(message string) *Error {
	return New(KindUnprocessable, message)
}

// RateLimited constructs a KindRateLimited (429) error.
func RateLimited(message string) *Error {
	return New(KindRateLimited, message)
}

// Internal constructs a KindInternal (500) error wrapping cause.
func Internal(cause error) *Error {
	return &Error{
		Kind:  KindInternal,
		Cause: cause,
	}
}

// Unavailable constructs a KindUnavailable (503) error wrapping cause.
func Unavailable(cause error) *Error {
	return &Error{
		Kind:  KindUnavailable,
		Cause: cause,
	}
}

// From extracts an *Error from err using errors.As, or classifies context and unknown errors.
// Returns nil when err is nil.
func From(err error) *Error {
	if err == nil {
		return nil
	}
	var e *Error
	if errors.As(err, &e) && e != nil {
		return e
	}
	kind := KindInternal
	switch {
	case errors.Is(err, context.Canceled):
		kind = KindCanceled
	case errors.Is(err, context.DeadlineExceeded):
		kind = KindDeadlineExceeded
	}
	return &Error{Kind: kind, Cause: err}
}

// KindOf returns the classified Kind of err, defaulting to KindInternal for unknown errors.
func KindOf(err error) Kind {
	if err == nil {
		return KindInternal
	}
	return From(err).Kind
}

// IsKind reports whether err is non-nil and classified as kind.
func IsKind(err error, kind Kind) bool {
	return err != nil && KindOf(err) == kind
}

// IsClient reports whether err is non-nil and represents a client-caused (4xx) error.
func IsClient(err error) bool {
	return err != nil && KindOf(err).IsClient()
}

// IsServer reports whether err is non-nil and represents a server-side (5xx) error.
func IsServer(err error) bool {
	return err != nil && KindOf(err).IsServer()
}
