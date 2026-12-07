package errs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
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

func TestWrapPreservesClassificationCauseAndOps(t *testing.T) {
	t.Parallel()

	sentinel := errors.New("record missing")
	inner := WrapKind(KindNotFound, "repo.GetUser", "user not found", sentinel).
		WithCode("user_not_found").
		WithMeta("field", "openid")
	middle := fmt.Errorf("extra layer: %w", inner)
	outer := Wrap("service.GetProfile", middle)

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
	if e.EffectiveCode() != "user_not_found" {
		t.Errorf("EffectiveCode() = %q, want user_not_found", e.EffectiveCode())
	}
	if e.PublicMessage() != "user not found" {
		t.Errorf("PublicMessage() = %q, want %q", e.PublicMessage(), "user not found")
	}

	wantOps := []string{"service.GetProfile", "repo.GetUser"}
	if gotOps := Ops(outer); !slices.Equal(gotOps, wantOps) {
		t.Errorf("Ops(outer) = %v, want %v", gotOps, wantOps)
	}

	// Mutating outer copy does not mutate inner sentinel error.
	mutated := inner.WithCode("other_code").WithMeta("extra", 1)
	if inner.Code != "user_not_found" {
		t.Errorf("inner.Code mutated to %q", inner.Code)
	}
	if _, leaked := inner.Meta["extra"]; leaked {
		t.Errorf("inner.Meta mutated: %v", inner.Meta)
	}
	if mutated.Code != "other_code" {
		t.Errorf("mutated.Code = %q, want other_code", mutated.Code)
	}
}

func TestServerErrorsAreAlwaysRedactedPublicly(t *testing.T) {
	t.Parallel()

	secretCause := errors.New("pq: password authentication failed for user postgres")
	err := Internal("db.Connect", secretCause).
		WithMeta("dsn", "postgres://secret").
		WithCode("db_failure")

	if !IsServer(err) {
		t.Fatal("IsServer(err) = false, want true")
	}
	if got := err.PublicMessage(); got != "internal server error" {
		t.Fatalf("PublicMessage() = %q, want redacted generic message", got)
	}
	payload := err.PublicPayload()
	if payload.Message != "internal server error" {
		t.Fatalf("PublicPayload().Message = %q, want redacted generic message", payload.Message)
	}
	if payload.Data != nil {
		t.Fatalf("PublicPayload().Data = %v, want nil for 5xx error", payload.Data)
	}
	if !strings.Contains(err.Error(), "password authentication failed") {
		t.Fatalf("diagnostic Error() = %q, want internal cause preserved for logs", err.Error())
	}
}

func TestGRPCRoundTripAndInterceptor(t *testing.T) {
	t.Parallel()

	// Client error round-trip preserves Kind and safe message.
	rpcNotFound := ToGRPC(NotFound("user not found").WithOp("hermes.GetUser"))
	if status.Code(rpcNotFound) != codes.NotFound {
		t.Fatalf("ToGRPC(NotFound) code = %v, want NotFound", status.Code(rpcNotFound))
	}
	back := FromGRPC("aegis.FetchUser", rpcNotFound)
	if !IsKind(back, KindNotFound) {
		t.Fatalf("FromGRPC kind = %v, want KindNotFound", KindOf(back))
	}
	if From(back).PublicMessage() != "user not found" {
		t.Fatalf("FromGRPC message = %q, want %q", From(back).PublicMessage(), "user not found")
	}

	// Server error is redacted across gRPC.
	rpcInternal := ToGRPC(Internal("hermes.DB", errors.New("sql syntax secret")))
	if status.Code(rpcInternal) != codes.Internal {
		t.Fatalf("ToGRPC(Internal) code = %v, want Internal", status.Code(rpcInternal))
	}
	if strings.Contains(rpcInternal.Error(), "sql syntax secret") {
		t.Fatalf("ToGRPC(Internal) leaked internal message: %q", rpcInternal.Error())
	}

	// UnaryServerInterceptor logs, marks span on 5xx, and translates errors.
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
		return nil, Internal("repo.Query", errors.New("redis connection refused"))
	})
	span.End()

	if status.Code(err) != codes.Internal {
		t.Fatalf("interceptor status code = %v, want Internal", status.Code(err))
	}
	if strings.Contains(err.Error(), "redis connection refused") {
		t.Fatalf("interceptor leaked internal detail: %q", err.Error())
	}
	if !strings.Contains(logBuf.String(), "redis connection refused") || !strings.Contains(logBuf.String(), "/hermes.v1.UserService/GetUser") {
		t.Fatalf("log output missing diagnostic cause or op: %s", logBuf.String())
	}
	spans := exporter.GetSpans()
	if len(spans) != 1 || len(spans[0].Events) == 0 {
		t.Fatalf("expected OTel span error recorded, got spans=%+v", spans)
	}
}

func TestHTTPHandleAndWriteJSON(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))

	router := gin.New()
	router.GET("/rate-limit", Handle(logger, func(_ *gin.Context) error {
		return Wrap("auth.Login", RateLimited("too many attempts", 45))
	}))
	router.GET("/boom", Handle(logger, func(_ *gin.Context) error {
		return Wrap("recipe.List", errors.New("postgres timeout"))
	}))

	// 429 rate-limited response sets Retry-After and logs at WARN.
	req1 := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/rate-limit", nil)
	rec1 := httptest.NewRecorder()
	router.ServeHTTP(rec1, req1)

	if rec1.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", rec1.Code)
	}
	if got := rec1.Header().Get("Retry-After"); got != "45" {
		t.Fatalf("Retry-After = %q, want 45", got)
	}
	var body1 PublicPayload
	if err := json.Unmarshal(rec1.Body.Bytes(), &body1); err != nil {
		t.Fatalf("unmarshal body1: %v", err)
	}
	if body1.Code != "rate_limited" || body1.Message != "too many attempts" {
		t.Fatalf("body1 = %+v", body1)
	}

	// 500 internal error redacts response body while logging full cause at ERROR.
	req2 := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/boom", nil)
	rec2 := httptest.NewRecorder()
	router.ServeHTTP(rec2, req2)

	if rec2.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec2.Code)
	}
	if strings.Contains(rec2.Body.String(), "postgres timeout") {
		t.Fatalf("HTTP 500 leaked internal cause: %s", rec2.Body.String())
	}
	if !strings.Contains(logBuf.String(), "postgres timeout") || !strings.Contains(logBuf.String(), `"level":"ERROR"`) {
		t.Fatalf("log output missing ERROR record with cause: %s", logBuf.String())
	}
}
