package errs

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"strings"
)

const maxRetrySeconds = 1<<31 - 1

var publicCodePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// Error is the structured platform error carrying responsibility classification,
// optional domain code, internal operation trace, safe public message, and cause chain.
type Error struct {
	Kind       Kind           `json:"-"`
	Code       string         `json:"-"`
	Op         string         `json:"-"`
	Message    string         `json:"-"` // Explicitly safe client-facing text.
	Meta       map[string]any `json:"-"` // Internal only; never sent or logged automatically.
	Cause      error          `json:"-"`
	RetryAfter int            `json:"-"` // Public retry delay in seconds; only used for KindRateLimited.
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
// It may include Op and Cause and must never be returned verbatim to clients;
// use PublicMessage when rendering external responses.
func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	var parts []string
	if e.Op != "" {
		parts = append(parts, e.Op)
	}
	code := e.EffectiveCode()
	if code != "" {
		parts = append(parts, code)
	}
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

// EffectiveCode returns the explicit domain Code if present, otherwise the Kind's canonical code.
func (e *Error) EffectiveCode() string {
	if e == nil {
		return KindInternal.String()
	}
	if e.Code != "" {
		return e.Code
	}
	return e.Kind.String()
}

// PublicCode returns the safe machine-readable code used at transport boundaries.
// A server failure never exposes a private domain code.
func (e *Error) PublicCode() string {
	if e == nil {
		return KindInternal.String()
	}
	if e.Kind.IsClient() && publicCodePattern.MatchString(e.Code) {
		return e.Code
	}
	return e.Kind.String()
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

// WithOp returns a shallow copy of e with Op set.
func (e *Error) WithOp(op string) *Error {
	copied := e.clone()
	copied.Op = op
	return copied
}

// WithCode returns a shallow copy of e with domain Code set.
func (e *Error) WithCode(code string) *Error {
	copied := e.clone()
	copied.Code = code
	return copied
}

// WithMeta returns a shallow copy of e with an additional metadata entry.
func (e *Error) WithMeta(key string, value any) *Error {
	copied := e.clone()
	if copied.Meta == nil {
		copied.Meta = make(map[string]any, 1)
	}
	copied.Meta[key] = value
	return copied
}

// WithCause returns a shallow copy of e with Cause set.
func (e *Error) WithCause(cause error) *Error {
	copied := e.clone()
	copied.Cause = cause
	return copied
}

func (e *Error) clone() *Error {
	if e == nil {
		return &Error{Kind: KindInternal}
	}
	copied := *e
	copied.Meta = maps.Clone(e.Meta)
	return &copied
}

// Wrap annotates err with a logical operation name (e.g. "opaque.BeginLogin").
// If err is nil, Wrap returns nil.
// If err already wraps an *Error, its classification and details are preserved
// so inner client/server classification is never accidentally overwritten.
func Wrap(op string, err error) error {
	if err == nil {
		return nil
	}
	e := From(err).clone()
	e.Op = op
	e.Cause = err
	return e
}

// WrapKind classifies an underlying error under an explicit Kind, operation, and message.
// If cause is nil, WrapKind returns nil.
func WrapKind(kind Kind, op, message string, cause error) error {
	if cause == nil {
		return nil
	}
	return &Error{
		Kind:    kind,
		Op:      op,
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

// RateLimited constructs a KindRateLimited error with an optional public retry delay.
func RateLimited(message string, retryAfterSeconds int) *Error {
	e := New(KindRateLimited, message)
	if retryAfterSeconds > 0 {
		e.RetryAfter = retryAfterSeconds
	}
	return e
}

// Internal constructs a KindInternal (500) error recording operation and underlying cause.
func Internal(op string, cause error) *Error {
	return &Error{
		Kind:  KindInternal,
		Op:    op,
		Cause: cause,
	}
}

// Unavailable constructs a KindUnavailable (503) error recording operation and underlying cause.
func Unavailable(op string, cause error) *Error {
	return &Error{
		Kind:  KindUnavailable,
		Op:    op,
		Cause: cause,
	}
}

// From extracts an *Error from err using errors.As, or wraps an unknown error as KindInternal.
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

// Ops walks the error unwrap chain and collects non-empty operation names from outermost to innermost.
func Ops(err error) []string {
	var ops []string
	for cur := err; cur != nil; {
		var e *Error
		if !errors.As(cur, &e) || e == nil {
			break
		}
		if e.Op != "" {
			ops = append(ops, e.Op)
		}
		cur = e.Cause
	}
	return ops
}
