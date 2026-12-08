package errs

import (
	"context"
	"errors"
	"log/slog"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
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

// KindFromGRPCCode maps a gRPC status code to a platform Kind.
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

// ToGRPC renders a client-safe gRPC status error.
// Server-side errors always use generic messages so internal causes never cross the wire.
func ToGRPC(err error) error {
	if err == nil {
		return nil
	}
	e := From(FromGRPC(err))
	return status.Error(e.Kind.GRPCCode(), e.PublicMessage())
}

// FromGRPC maps a gRPC error to a classified *Error, keeping the original error
// as the local cause without adopting remote text as a public message.
func FromGRPC(err error) error {
	if err == nil {
		return nil
	}
	var classified *Error
	if errors.As(err, &classified) && classified != nil {
		return err
	}
	st, ok := status.FromError(err)
	if !ok {
		return From(err)
	}
	return &Error{
		Kind:  KindFromGRPCCode(st.Code()),
		Cause: err,
	}
}

// UnaryServerInterceptor records error telemetry and translates handler errors.
func UnaryServerInterceptor(logger *slog.Logger) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		resp, err := handler(ctx, req)
		if err == nil {
			return resp, nil
		}
		classified := FromGRPC(err)
		recordLogger := logger
		if recordLogger != nil && info != nil && info.FullMethod != "" {
			recordLogger = recordLogger.With(slog.String("rpc.method", info.FullMethod))
		}
		Record(ctx, recordLogger, classified)
		return nil, ToGRPC(classified)
	}
}
