package eventing

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	cloudevents "github.com/cloudevents/sdk-go/v2"
	"github.com/gin-gonic/gin"

	cryptoutil "github.com/heliantheons/common/crypto"
)

func TestSignAndVerifyRequest(t *testing.T) {
	pub, priv, err := cryptoutil.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair() error = %v", err)
	}
	signer, err := cryptoutil.NewEd25519Signer("keryx-2026-01", priv)
	if err != nil {
		t.Fatalf("NewEd25519Signer() error = %v", err)
	}
	verifier, err := cryptoutil.NewEd25519VerifierFromSpec("keryx-2026-01:" + cryptoutil.EncodeKey(pub))
	if err != nil {
		t.Fatalf("NewEd25519VerifierFromSpec() error = %v", err)
	}

	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	body := []byte(`{"specversion":"1.0","id":"evt-1","source":"aegis","type":"com.heliantheons.challenge.email-code.initiated"}`)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://chaos.heliantheon-system.svc.cluster.local:18000/events/mail", bytes.NewReader(body))

	if err := SignRequest(t.Context(), signer, req, body, now); err != nil {
		t.Fatalf("SignRequest() error = %v", err)
	}
	opts := VerifyOptions{
		MaxSkew: 5 * time.Minute,
		Now:     func() time.Time { return now.Add(30 * time.Second) },
	}
	if err := VerifyRequest(t.Context(), verifier, req, body, opts); err != nil {
		t.Fatalf("VerifyRequest() error = %v", err)
	}

	// Expired outside skew window
	expiredOpts := VerifyOptions{
		MaxSkew: 5 * time.Minute,
		Now:     func() time.Time { return now.Add(6 * time.Minute) },
	}
	if err := VerifyRequest(t.Context(), verifier, req, body, expiredOpts); !errors.Is(err, ErrSignatureExpired) {
		t.Fatalf("VerifyRequest(expired) err = %v, want ErrSignatureExpired", err)
	}

	// Tampered body
	if err := VerifyRequest(t.Context(), verifier, req, append(body, ' '), opts); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("VerifyRequest(tampered body) err = %v, want ErrInvalidSignature", err)
	}

	// Tampered path
	tamperedReq := req.Clone(t.Context())
	tamperedReq.URL.Path = "/events/other"
	tamperedReq.RequestURI = "/events/other"
	if err := VerifyRequest(t.Context(), verifier, tamperedReq, body, opts); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("VerifyRequest(tampered path) err = %v, want ErrInvalidSignature", err)
	}

	// Missing headers
	unsignedReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://chaos.heliantheon-system.svc.cluster.local:18000/events/mail", bytes.NewReader(body))
	if err := VerifyRequest(t.Context(), verifier, unsignedReq, body, opts); !errors.Is(err, ErrMissingSignature) {
		t.Fatalf("VerifyRequest(unsigned) err = %v, want ErrMissingSignature", err)
	}
}

func TestVerifyGinMiddlewarePreservesCloudEventBody(t *testing.T) {
	gin.SetMode(gin.TestMode)

	pub, priv, err := cryptoutil.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair() error = %v", err)
	}
	signer, err := cryptoutil.NewEd25519Signer("keryx-2026-01", priv)
	if err != nil {
		t.Fatalf("NewEd25519Signer() error = %v", err)
	}
	verifier, err := cryptoutil.NewEd25519VerifierFromSpec("keryx-2026-01:" + cryptoutil.EncodeKey(pub))
	if err != nil {
		t.Fatalf("NewEd25519VerifierFromSpec() error = %v", err)
	}

	now := time.Now().UTC()
	ev, err := NewEvent("com.heliantheons.challenge.email-code.initiated", "ch-001", map[string]string{"channel": "user@example.com"})
	if err != nil {
		t.Fatalf("NewEvent() error = %v", err)
	}
	ev.SetSource("aegis")
	body, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}

	var received *cloudevents.Event
	router := gin.New()
	eventsGroup := router.Group("/events", VerifyGinMiddleware(verifier, VerifyOptions{
		Now: func() time.Time { return now },
	}))
	eventsGroup.POST("/mail", func(c *gin.Context) {
		parsed, parseErr := cloudevents.NewEventFromHTTPRequest(c.Request)
		if parseErr != nil {
			c.Status(http.StatusBadRequest)
			return
		}
		received = parsed
		c.Status(http.StatusNoContent)
	})

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://chaos.heliantheon-system.svc.cluster.local:18000/events/mail", bytes.NewReader(body))
	req.Header.Set("Content-Type", ContentTypeCloudEvents)
	if err := SignRequest(t.Context(), signer, req, body, now); err != nil {
		t.Fatalf("SignRequest() error = %v", err)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204, body = %s", rec.Code, rec.Body.String())
	}
	if received == nil || received.ID() != ev.ID() || received.Source() != "aegis" {
		t.Fatalf("unexpected received CloudEvent: %+v", received)
	}

	// Unsigned request rejected with 401
	unsigned := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://chaos.heliantheon-system.svc.cluster.local:18000/events/mail", bytes.NewReader(body))
	unsigned.Header.Set("Content-Type", ContentTypeCloudEvents)
	recUnauth := httptest.NewRecorder()
	router.ServeHTTP(recUnauth, unsigned)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned status = %d, want 401", recUnauth.Code)
	}

	// Oversized body rejected with 413
	smallRouter := gin.New()
	smallRouter.POST("/events/mail", VerifyGinMiddleware(verifier, VerifyOptions{MaxBodyBytes: 16}), func(c *gin.Context) {
		c.Status(http.StatusNoContent)
	})
	bigReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://chaos/events/mail", strings.NewReader(strings.Repeat("a", 64)))
	recBig := httptest.NewRecorder()
	smallRouter.ServeHTTP(recBig, bigReq)
	if recBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized status = %d, want 413", recBig.Code)
	}
}

func TestVerifyHTTPMiddlewareAndDefaultPortNormalization(t *testing.T) {
	pub, priv, err := cryptoutil.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair() error = %v", err)
	}
	signer, err := cryptoutil.NewEd25519Signer("k1", priv)
	if err != nil {
		t.Fatalf("NewEd25519Signer() error = %v", err)
	}
	verifier, err := cryptoutil.NewEd25519VerifierFromSpec("k1:" + cryptoutil.EncodeKey(pub))
	if err != nil {
		t.Fatalf("NewEd25519VerifierFromSpec() error = %v", err)
	}

	now := time.Now().UTC()
	body := []byte(`{"ok":true}`)
	handler := VerifyHTTPMiddleware(verifier, VerifyOptions{Now: func() time.Time { return now }}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	// Sign with explicit :80, verify when Host omits :80.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://chaos.heliantheon-system.svc.cluster.local:80/events/mail", bytes.NewReader(body))
	if err := SignRequest(t.Context(), signer, req, body, now); err != nil {
		t.Fatalf("SignRequest() error = %v", err)
	}
	req.Host = "chaos.heliantheon-system.svc.cluster.local"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
}
