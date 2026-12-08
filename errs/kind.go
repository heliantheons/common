// Package errs provides a unified, transport-independent error model shared across Helios services.
//
// Errors are classified by Kind so every failure boundary clearly distinguishes
// client-caused failures (4xx) from system failures (5xx), preserves full cause
// chains and logical operation traces for observability, and prevents internal
// details from leaking across HTTP or gRPC boundaries.
package errs

import "net/http"

// Kind classifies the root responsibility of an error.
// The zero value (KindInternal) always defaults to a server-side failure.
type Kind uint8

const (
	// KindInternal represents an unexpected server-side or infrastructure failure (500).
	KindInternal Kind = iota
	// KindInvalid represents malformed syntax or invalid client input (400).
	KindInvalid
	// KindUnauthenticated represents missing, expired, or invalid authentication credentials (401).
	KindUnauthenticated
	// KindPermissionDenied represents an authenticated caller lacking permission (403).
	KindPermissionDenied
	// KindNotFound represents a requested resource that does not exist (404).
	KindNotFound
	// KindConflict represents a state conflict such as duplicate resource creation (409).
	KindConflict
	// KindPreconditionFailed represents an unmet precondition or expired workflow state (412).
	KindPreconditionFailed
	// KindUnprocessable represents syntactically valid input rejected by domain semantics (422).
	KindUnprocessable
	// KindRateLimited represents a caller exceeding rate or quota limits (429).
	KindRateLimited
	// KindUnavailable represents a temporarily unavailable upstream or service (503).
	KindUnavailable
	// KindCanceled indicates the caller canceled the operation (HTTP 499).
	KindCanceled
	// KindDeadlineExceeded indicates the operation exceeded its deadline (HTTP 504).
	KindDeadlineExceeded
)

// String returns the canonical machine-readable snake_case code for the Kind.
func (k Kind) String() string {
	switch k {
	case KindInvalid:
		return "invalid_request"
	case KindUnauthenticated:
		return "unauthenticated"
	case KindPermissionDenied:
		return "permission_denied"
	case KindNotFound:
		return "not_found"
	case KindConflict:
		return "conflict"
	case KindPreconditionFailed:
		return "precondition_failed"
	case KindUnprocessable:
		return "unprocessable_entity"
	case KindRateLimited:
		return "rate_limited"
	case KindUnavailable:
		return "unavailable"
	case KindCanceled:
		return "canceled"
	case KindDeadlineExceeded:
		return "deadline_exceeded"
	default:
		return "internal_error"
	}
}

// HTTPStatus returns the canonical HTTP status code for the Kind.
func (k Kind) HTTPStatus() int {
	switch k {
	case KindInvalid:
		return http.StatusBadRequest
	case KindUnauthenticated:
		return http.StatusUnauthorized
	case KindPermissionDenied:
		return http.StatusForbidden
	case KindNotFound:
		return http.StatusNotFound
	case KindConflict:
		return http.StatusConflict
	case KindPreconditionFailed:
		return http.StatusPreconditionFailed
	case KindUnprocessable:
		return http.StatusUnprocessableEntity
	case KindRateLimited:
		return http.StatusTooManyRequests
	case KindUnavailable:
		return http.StatusServiceUnavailable
	case KindCanceled:
		return 499 // Client Closed Request; no standard HTTP equivalent.
	case KindDeadlineExceeded:
		return http.StatusGatewayTimeout
	default:
		return http.StatusInternalServerError
	}
}

// IsClient reports whether the Kind corresponds to a client-side HTTP status.
func (k Kind) IsClient() bool {
	switch k {
	case KindInvalid,
		KindUnauthenticated,
		KindPermissionDenied,
		KindNotFound,
		KindConflict,
		KindPreconditionFailed,
		KindUnprocessable,
		KindRateLimited, KindCanceled:
		return true
	default:
		return false
	}
}

// IsServer reports whether the Kind represents a server-side (5xx) failure.
func (k Kind) IsServer() bool {
	return !k.IsClient()
}

// DefaultMessage returns a safe, generic public message for the Kind.
func (k Kind) DefaultMessage() string {
	switch k {
	case KindInvalid:
		return "invalid request"
	case KindUnauthenticated:
		return "authentication required"
	case KindPermissionDenied:
		return "permission denied"
	case KindNotFound:
		return "resource not found"
	case KindConflict:
		return "resource conflict"
	case KindPreconditionFailed:
		return "precondition failed"
	case KindUnprocessable:
		return "unprocessable request"
	case KindRateLimited:
		return "too many requests"
	case KindUnavailable:
		return "service temporarily unavailable"
	case KindCanceled:
		return "request canceled"
	case KindDeadlineExceeded:
		return "deadline exceeded"
	default:
		return "internal server error"
	}
}
