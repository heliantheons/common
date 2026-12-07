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
	default:
		return codes.Internal
	}
}

// KindFromGRPCCode maps a gRPC status code back to a platform Kind.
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
	case codes.Unavailable, codes.DeadlineExceeded:
		return KindUnavailable
	default:
		return KindInternal
	}
}

// ToGRPC converts any error into a gRPC status error.
// Server-side errors (KindInternal / KindUnavailable) are redacted to their generic public message.
func ToGRPC(err error) error {
	if err == nil {
		return nil
	}
	var e *Error
	if errors.As(err, &e) {
		return status.Error(e.Kind.GRPCCode(), e.PublicMessage())
	}
	if st, ok := status.FromError(err); ok {
		kind := KindFromGRPCCode(st.Code())
		if kind.IsServer() {
			return status.Error(kind.GRPCCode(), kind.DefaultMessage())
		}
		return st.Err()
	}
	return status.Error(codes.Internal, KindInternal.DefaultMessage())
}

// FromGRPC converts an error returned by a gRPC client call into a structured *Error,
// preserving client/server classification across service boundaries.
func FromGRPC(op string, err error) error {
	if err == nil {
		return nil
	}
	st, ok := status.FromError(err)
	if !ok {
		return Wrap(op, err)
	}
	if st.Code() == codes.OK {
		return nil
	}
	kind := KindFromGRPCCode(st.Code())
	out := &Error{
		Kind:  kind,
		Op:    op,
		Cause: err,
	}
	if kind.IsClient() {
		out.Message = st.Message()
	}
	return out
}

// UnaryServerInterceptor returns a gRPC unary server interceptor that logs errors
// with structured context, marks spans on server failures, and translates returned
// errors via ToGRPC.
func UnaryServerInterceptor(logger *slog.Logger) grpc.UnaryServerInterceptor {
	return func(
		ctx context.Context,
		req any,
		info *grpc.UnaryServerInfo,
		handler grpc.UnaryHandler,
	) (any, error) {
		resp, err := handler(ctx, req)
		if err == nil {
			return resp, nil
		}
		var target error
		var e *Error
		if errors.As(err, &e) {
			target = Wrap(info.FullMethod, err)
		} else if _, ok := status.FromError(err); ok {
			target = FromGRPC(info.FullMethod, err)
		} else {
			target = Wrap(info.FullMethod, err)
		}
		Record(ctx, logger, target)
		return nil, ToGRPC(target)
	}
}
