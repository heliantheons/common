package errs

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"
)

const (
	grpcErrorDomain = "errors.heliantheons.com"
	grpcErrorReason = "PLATFORM_ERROR"
)

// GRPCCode maps the Kind to its canonical gRPC status code.
func (k Kind) GRPCCode() codes.Code {
	switch k {
	case KindInvalid, KindUnprocessable:
		return codes.InvalidArgument
	case KindUnauthenticated:
		return codes.Unauthenticated
	case KindPermissionDenied:
		return codes.PermissionDenied
	case KindNotFound:
		return codes.NotFound
	case KindConflict:
		return codes.AlreadyExists
	case KindPreconditionFailed:
		return codes.FailedPrecondition
	case KindRateLimited:
		return codes.ResourceExhausted
	case KindUnavailable:
		return codes.Unavailable
	case KindCanceled:
		return codes.Canceled
	case KindDeadlineExceeded:
		return codes.DeadlineExceeded
	default:
		return codes.Internal
	}
}

// KindFromGRPCCode maps a gRPC status code to a platform Kind when no platform details are present.
func KindFromGRPCCode(code codes.Code) Kind {
	switch code {
	case codes.InvalidArgument, codes.OutOfRange:
		return KindInvalid
	case codes.Unauthenticated:
		return KindUnauthenticated
	case codes.PermissionDenied:
		return KindPermissionDenied
	case codes.NotFound:
		return KindNotFound
	case codes.AlreadyExists, codes.Aborted:
		return KindConflict
	case codes.FailedPrecondition:
		return KindPreconditionFailed
	case codes.ResourceExhausted:
		return KindRateLimited
	case codes.Unavailable:
		return KindUnavailable
	case codes.Canceled:
		return KindCanceled
	case codes.DeadlineExceeded:
		return KindDeadlineExceeded
	default:
		return KindInternal
	}
}

// ToGRPC renders a safe status. For client errors, ErrorInfo preserves the
// public code and disambiguates Invalid from Unprocessable across opted-in peers.
func ToGRPC(err error) error {
	if err == nil {
		return nil
	}
	e := From(FromGRPC("", err))
	if e == nil {
		return nil
	}
	st := status.New(e.Kind.GRPCCode(), e.PublicMessage())
	if e.Kind.IsServer() {
		return st.Err()
	}
	withInfo, detailErr := st.WithDetails(&errdetails.ErrorInfo{
		Domain: grpcErrorDomain,
		Reason: grpcErrorReason,
		Metadata: map[string]string{
			"kind": e.Kind.String(),
			"code": e.PublicCode(),
		},
	})
	if detailErr == nil {
		st = withInfo
	}
	if e.Kind == KindRateLimited && e.RetryAfter > 0 && e.RetryAfter <= maxRetrySeconds {
		withRetry, detailErr := st.WithDetails(&errdetails.RetryInfo{
			RetryDelay: durationpb.New(time.Duration(e.RetryAfter) * time.Second),
		})
		if detailErr == nil {
			st = withRetry
		}
	}
	return st.Err()
}

// FromGRPC reads known status codes and supported public details. Remote messages,
// wrappers, and arbitrary status details are diagnostic only and never reused as
// public text. The original error remains available locally as the cause.
func FromGRPC(op string, err error) error {
	if err == nil {
		return nil
	}
	var classified *Error
	if errors.As(err, &classified) && classified != nil {
		if op == "" {
			return err
		}
		return Wrap(op, err)
	}
	st, ok := status.FromError(err)
	if !ok {
		return Wrap(op, err)
	}
	out := &Error{Kind: KindFromGRPCCode(st.Code()), Op: op, Cause: err}
	if out.Kind.IsClient() {
		applyGRPCDetails(out, st.Details())
	}
	return out
}

// UnaryServerInterceptor records safe error telemetry and translates handler errors.
func UnaryServerInterceptor(logger *slog.Logger) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		resp, err := handler(ctx, req)
		if err == nil {
			return resp, nil
		}
		classified := FromGRPC(info.FullMethod, err)
		Record(ctx, logger, classified)
		return nil, ToGRPC(classified)
	}
}

func applyGRPCDetails(out *Error, details []any) {
	for _, detail := range details {
		switch d := detail.(type) {
		case *errdetails.ErrorInfo:
			if d.GetDomain() == grpcErrorDomain && d.GetReason() == grpcErrorReason {
				applyGRPCErrorInfo(out, d.GetMetadata())
			}
		case *errdetails.RetryInfo:
			if delay := d.GetRetryDelay(); out.Kind == KindRateLimited && delay != nil && delay.CheckValid() == nil {
				seconds := delay.GetSeconds()
				if seconds > 0 && seconds <= maxRetrySeconds && delay.GetNanos() == 0 {
					out.RetryAfter = int(seconds)
				}
			}
		}
	}
}

func applyGRPCErrorInfo(out *Error, meta map[string]string) {
	kind := meta["kind"]
	if out.Kind == KindInvalid && kind == KindUnprocessable.String() {
		out.Kind = KindUnprocessable
	}
	if code := meta["code"]; kind == out.Kind.String() && publicCodePattern.MatchString(code) {
		out.Code = code
	}
}
