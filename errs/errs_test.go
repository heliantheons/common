package errs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

func TestKindClassificationAndMappings(t *testing.T) {
	t.Parallel()

	cases := []struct {
		kind       Kind
		wantHTTP   int
		wantGRPC   codes.Code
		wantClient bool
	}{
		{KindInternal, http.StatusInternalServerError, codes.Internal, false},
		{KindInvalid, http.StatusBadRequest, codes.InvalidArgument, true},
		{KindUnauthenticated, http.StatusUnauthorized, codes.Unauthenticated, true},
		{KindPermissionDenied, http.StatusForbidden, codes.PermissionDenied, true},
		{KindNotFound, http.StatusNotFound, codes.NotFound, true},
		{KindConflict, http.StatusConflict, codes.AlreadyExists, true},
		{KindPreconditionFailed, http.StatusPreconditionFailed, codes.FailedPrecondition, true},
		{KindUnprocessable, http.StatusUnprocessableEntity, codes.InvalidArgument, true},
		{KindRateLimited, http.StatusTooManyRequests, codes.ResourceExhausted, true},
		{KindUnavailable, http.StatusServiceUnavailable, codes.Unavailable, false},
		{KindCanceled, 499, codes.Canceled, true},
		{KindDeadlineExceeded, http.StatusGatewayTimeout, codes.DeadlineExceeded, false},
	}

	for _, tc := range cases {
		if got := tc.kind.HTTPStatus(); got != tc.wantHTTP {
			t.Errorf("Kind(%v).HTTPStatus() = %d, want %d", tc.kind, got, tc.wantHTTP)
		}
		if got := tc.kind.GRPCCode(); got != tc.wantGRPC {
			t.Errorf("Kind(%v).GRPCCode() = %v, want %v", tc.kind, got, tc.wantGRPC)
		}
		if got := tc.kind.IsClient(); got != tc.wantClient {
			t.Errorf("Kind(%v).IsClient() = %v, want %v", tc.kind, got, tc.wantClient)
		}
		if got := tc.kind.IsServer(); got == tc.wantClient {
			t.Errorf("Kind(%v).IsServer() = %v, want %v", tc.kind, got, !tc.wantClient)
		}
		if tc.kind.String() == "" || tc.kind.DefaultMessage() == "" {
			t.Errorf("Kind(%v) has empty String or DefaultMessage", tc.kind)
		}
	}
}

func TestWrapPreservesClassificationAndCause(t *testing.T) {
	t.Parallel()

	sentinel := errors.New("record missing")
	inner := NotFound("user not found").WithCause(sentinel)
	outer := fmt.Errorf("profile lookup: %w", inner)

	if !errors.Is(outer, sentinel) {
		t.Fatalf("errors.Is(outer, sentinel) = false, want true")
	}
	if !IsKind(outer, KindNotFound) {
		t.Fatalf("KindOf(outer) = %v, want KindNotFound", KindOf(outer))
	}
	if !IsClient(outer) || IsServer(outer) {
		t.Fatalf("IsClient=%v IsServer=%v, want true/false", IsClient(outer), IsServer(outer))
	}

	e := From(outer)
	if e.Kind.String() != "not_found" {
		t.Errorf("Kind.String() = %q, want not_found", e.Kind.String())
	}
	if e.PublicMessage() != "user not found" {
		t.Errorf("PublicMessage() = %q, want %q", e.PublicMessage(), "user not found")
	}

	// WithCause returns a copy without mutating inner.
	other := errors.New("other cause")
	copied := inner.WithCause(other)
	if !errors.Is(inner, sentinel) {
		t.Errorf("inner cause mutated: %v", inner.Cause)
	}
	if !errors.Is(copied, other) {
		t.Errorf("copied cause = %v, want %v", copied.Cause, other)
	}

	if err := Wrap(KindInvalid, "invalid", nil); err != nil {
		t.Fatalf("Wrap(..., nil) = %v, want nil", err)
	}
}

func TestServerErrorsAreAlwaysRedactedPublicly(t *testing.T) {
	t.Parallel()

	secretCause := errors.New("pq: password authentication failed for user postgres")
	err := Internal(secretCause)

	if !IsServer(err) {
		t.Fatal("IsServer(err) = false, want true")
	}
	if got := err.PublicMessage(); got != "internal server error" {
		t.Fatalf("PublicMessage() = %q, want redacted generic message", got)
	}
	payload := err.PublicPayload()
	if payload.Message != "internal server error" || payload.Code != "internal_error" {
		t.Fatalf("PublicPayload() = %+v, want redacted internal_error", payload)
	}
	if !strings.Contains(err.Error(), "password authentication failed") {
		t.Fatalf("diagnostic Error() = %q, want internal cause preserved", err.Error())
	}
}

func TestGRPCRoundTripAndInterceptor(t *testing.T) {
	t.Parallel()

	// Client error round-trip preserves Kind without trusting remote text.
	rpcNotFound := ToGRPC(NotFound("user not found"))
	if status.Code(rpcNotFound) != codes.NotFound {
		t.Fatalf("ToGRPC(NotFound) code = %v, want NotFound", status.Code(rpcNotFound))
	}
	back := FromGRPC(rpcNotFound)
	if !IsKind(back, KindNotFound) {
		t.Fatalf("FromGRPC kind = %v, want KindNotFound", KindOf(back))
	}
	if From(back).PublicMessage() != "resource not found" {
		t.Fatalf("FromGRPC message = %q, want %q", From(back).PublicMessage(), "resource not found")
	}

	// Server error is redacted across gRPC.
	rpcInternal := ToGRPC(Internal(errors.New("sql syntax secret")))
	if status.Code(rpcInternal) != codes.Internal {
		t.Fatalf("ToGRPC(Internal) code = %v, want Internal", status.Code(rpcInternal))
	}
	if strings.Contains(rpcInternal.Error(), "sql syntax secret") {
		t.Fatalf("ToGRPC(Internal) leaked internal message: %q", rpcInternal.Error())
	}

	// UnaryServerInterceptor logs cause internally, marks span on 5xx, and redacts wire status.
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	interceptor := UnaryServerInterceptor(logger)

	exporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	t.Cleanup(func() {
		if err := tp.Shutdown(context.Background()); err != nil {
			t.Errorf("shutdown tracer provider: %v", err)
		}
	})

	ctx, span := tp.Tracer("test").Start(context.Background(), "rpc-call")
	_, err := interceptor(ctx, nil, &grpc.UnaryServerInfo{FullMethod: "/hermes.v1.UserService/GetUser"}, func(context.Context, any) (any, error) {
		return nil, Internal(errors.New("redis connection refused"))
	})
	span.End()

	if status.Code(err) != codes.Internal {
		t.Fatalf("interceptor status code = %v, want Internal", status.Code(err))
	}
	if strings.Contains(err.Error(), "redis connection refused") {
		t.Fatalf("interceptor leaked internal detail: %q", err.Error())
	}
	if !strings.Contains(logBuf.String(), "redis connection refused") || !strings.Contains(logBuf.String(), "/hermes.v1.UserService/GetUser") {
		t.Fatalf("expected internal cause and rpc.method in logs: %s", logBuf.String())
	}
	spans := exporter.GetSpans()
	if len(spans) != 1 || len(spans[0].Events) == 0 {
		t.Fatalf("expected OTel span error recorded, got spans=%+v", spans)
	}
}

type failingHealthService struct {
	healthpb.UnimplementedHealthServer
}

func (failingHealthService) Check(context.Context, *healthpb.HealthCheckRequest) (*healthpb.HealthCheckResponse, error) {
	return nil, NotFound("user missing").WithCause(errors.New("private sql detail"))
}

func TestGRPCTransportRedaction(t *testing.T) {
	t.Parallel()
	listener := bufconn.Listen(1 << 16)
	server := grpc.NewServer(grpc.UnaryInterceptor(UnaryServerInterceptor(nil)))
	healthpb.RegisterHealthServer(server, failingHealthService{})
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			t.Error(err)
		}
	}()
	t.Cleanup(server.Stop)

	conn, err := grpc.NewClient("passthrough:///bufconn", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
	})

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, err = healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{})
	if strings.Contains(err.Error(), "private sql detail") {
		t.Fatalf("gRPC wire error leaked cause: %v", err)
	}
	got := From(FromGRPC(err))
	if got.Kind != KindNotFound || got.PublicMessage() != KindNotFound.DefaultMessage() {
		t.Fatalf("unexpected decoded RPC error: %+v", got)
	}
}

func TestGRPCDoesNotForwardRemoteText(t *testing.T) {
	t.Parallel()

	wrapped := fmt.Errorf("private local context: %w", status.Error(codes.NotFound, "private RPC text"))
	out := status.Convert(ToGRPC(wrapped))
	if out.Code() != codes.NotFound || out.Message() != KindNotFound.DefaultMessage() {
		t.Fatalf("unexpected public status: %v", out)
	}
	e := From(FromGRPC(wrapped))
	if e.PublicMessage() != KindNotFound.DefaultMessage() || !errors.Is(e, wrapped) {
		t.Fatalf("unexpected local classification: %+v", e)
	}
}

func TestContextFailuresKeepTheirMeaning(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		err  error
		kind Kind
		code codes.Code
	}{
		{context.Canceled, KindCanceled, codes.Canceled},
		{context.DeadlineExceeded, KindDeadlineExceeded, codes.DeadlineExceeded},
	} {
		wrapped := fmt.Errorf("waiting: %w", tc.err)
		if KindOf(wrapped) != tc.kind || !errors.Is(From(wrapped), tc.err) || status.Code(ToGRPC(wrapped)) != tc.code {
			t.Fatalf("context error mapped incorrectly: %v", wrapped)
		}
	}
}

func TestHTTPHandleWriteJSONAndCommittedFailures(t *testing.T) {
	t.Parallel()

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))

	router := gin.New()
	router.GET("/bad", Handle(logger, func(_ *gin.Context) error {
		return Invalid("invalid input").WithCause(errors.New("private parser detail"))
	}))
	router.GET("/boom", Handle(logger, func(_ *gin.Context) error {
		return fmt.Errorf("recipe list: %w", errors.New("postgres timeout"))
	}))
	router.GET("/committed", Handle(logger, func(c *gin.Context) error {
		c.String(http.StatusOK, "already sent")
		return Internal(errors.New("stream write broken"))
	}))

	// 400 client error sends safe payload without internal cause.
	bad := httptest.NewRecorder()
	router.ServeHTTP(bad, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/bad", nil))
	if bad.Code != http.StatusBadRequest || strings.Contains(bad.Body.String(), "private parser detail") {
		t.Fatalf("unexpected 400 response: %d %s", bad.Code, bad.Body.String())
	}
	var badBody PublicPayload
	if err := json.Unmarshal(bad.Body.Bytes(), &badBody); err != nil {
		t.Fatalf("unmarshal 400 body: %v", err)
	}
	if badBody.Code != "invalid_request" || badBody.Message != "invalid input" {
		t.Fatalf("badBody = %+v", badBody)
	}

	// 500 internal error redacts response body while logging cause at ERROR.
	boom := httptest.NewRecorder()
	router.ServeHTTP(boom, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/boom", nil))
	if boom.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", boom.Code)
	}
	if strings.Contains(boom.Body.String(), "postgres timeout") {
		t.Fatalf("HTTP 500 leaked internal cause: %s", boom.Body.String())
	}

	// Error after committed response does not rewrite body but still logs.
	committed := httptest.NewRecorder()
	router.ServeHTTP(committed, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/committed", nil))
	if committed.Code != http.StatusOK || committed.Body.String() != "already sent" {
		t.Fatalf("committed response changed: %d %s", committed.Code, committed.Body.String())
	}

	logs := logBuf.String()
	if !strings.Contains(logs, "postgres timeout") || !strings.Contains(logs, `"level":"ERROR"`) || !strings.Contains(logs, "stream write broken") {
		t.Fatalf("expected internal causes in ERROR logs: %s", logs)
	}
}
