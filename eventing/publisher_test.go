package eventing

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	cloudevents "github.com/cloudevents/sdk-go/v2"
	"github.com/spf13/viper"

	"github.com/heliantheons/common/async"
	baseconfig "github.com/heliantheons/common/config"
)

func TestConfigLoadAndValidate(t *testing.T) {
	v := viper.New()
	c := &baseconfig.Cfg{Viper: v}

	cfg := LoadConfig(c, "urn:heliantheon:aegis:challenge")
	if cfg.Enabled() {
		t.Fatal("expected Enabled() = false when endpoint is unset")
	}
	if cfg.Source != "urn:heliantheon:aegis:challenge" || cfg.Timeout != DefaultTimeout {
		t.Fatalf("unexpected defaults: %#v", cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("optional Validate() should pass when unset, got %v", err)
	}
	if err := cfg.ValidateRequired(); err == nil {
		t.Fatal("ValidateRequired() should fail when endpoint is empty")
	}

	v.Set("eventing.endpoint", "http://event-bus.eventing.svc.cluster.local:8080/v1/events")
	v.Set("eventing.source", "urn:heliantheon:custom")
	v.Set("eventing.timeout", "3s")

	cfg = LoadConfig(c, "urn:heliantheon:aegis:challenge")
	if !cfg.Enabled() {
		t.Fatal("expected Enabled() = true")
	}
	if cfg.Source != "urn:heliantheon:custom" || cfg.Timeout != 3*time.Second {
		t.Fatalf("unexpected loaded config: %#v", cfg)
	}
	if err := cfg.ValidateRequired(); err != nil {
		t.Fatalf("ValidateRequired() unexpected error: %v", err)
	}

	for _, bad := range []string{
		"ftp://events.invalid/v1",
		"not-a-url",
		"https://user:pass@events.heliannuuthus.com/v1/events",
		"https://events.heliannuuthus.com/v1/events#frag",
	} {
		if err := ValidateEndpoint(bad); err == nil {
			t.Fatalf("ValidateEndpoint(%q) expected error, got nil", bad)
		}
	}
}

func TestNewFromConfigReturnsNoopWhenUnconfigured(t *testing.T) {
	c := &baseconfig.Cfg{Viper: viper.New()}
	pub, err := NewFromConfig(c, "urn:heliantheon:test")
	if err != nil {
		t.Fatalf("NewFromConfig() error = %v", err)
	}
	if _, ok := pub.(*NoopPublisher); !ok {
		t.Fatalf("expected *NoopPublisher, got %T", pub)
	}
	ev, err := NewEvent("com.heliantheon.test.v1", "s1", nil)
	if err != nil {
		t.Fatalf("NewEvent() error = %v", err)
	}
	if err := pub.Publish(t.Context(), ev); err != nil {
		t.Fatalf("NoopPublisher.Publish() error = %v", err)
	}
	pub.PublishAsync(t.Context(), ev)
}

func TestClientPublishSync(t *testing.T) {
	type captured struct {
		contentType string
		event       Event
	}
	received := make(chan captured, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ev, err := cloudevents.NewEventFromHTTPRequest(r)
		if err != nil {
			t.Errorf("decode event: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		received <- captured{contentType: r.Header.Get("Content-Type"), event: *ev}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	v := viper.New()
	v.Set("eventing.endpoint", srv.URL)
	pub, err := NewFromConfig(&baseconfig.Cfg{Viper: v}, "urn:heliantheon:aegis:challenge")
	if err != nil {
		t.Fatalf("NewFromConfig() error = %v", err)
	}

	ev, err := NewEvent("com.heliantheon.aegis.challenge.initiated.v1", "ch-1", map[string]any{
		"channel": "user@example.com",
	})
	if err != nil {
		t.Fatalf("NewEvent() error = %v", err)
	}
	if err := pub.Publish(t.Context(), ev); err != nil {
		t.Fatalf("Publish() error = %v", err)
	}

	got := <-received
	if got.contentType != ContentTypeCloudEvents {
		t.Fatalf("Content-Type = %q, want %q", got.contentType, ContentTypeCloudEvents)
	}
	if got.event.SpecVersion() != SpecVersionV1 || got.event.Source() != "urn:heliantheon:aegis:challenge" || got.event.Subject() != "ch-1" || got.event.ID() == "" {
		t.Fatalf("unexpected envelope: %s", got.event.String())
	}
	var dataMap map[string]any
	if err := got.event.DataAs(&dataMap); err != nil {
		t.Fatalf("DataAs() error = %v", err)
	}
	if dataMap["channel"] != "user@example.com" {
		t.Fatalf("unexpected data: %#v", dataMap)
	}
}

func TestClientRejectsRedirectAndNon2xx(t *testing.T) {
	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example/steal", http.StatusFound)
	}))
	defer redirectSrv.Close()

	client, err := New(Config{
		Endpoint: redirectSrv.URL,
		Source:   "urn:heliantheon:test",
		Timeout:  2 * time.Second,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	ev, err := NewEvent("com.heliantheon.test.v1", "s1", nil)
	if err != nil {
		t.Fatalf("NewEvent() error = %v", err)
	}
	if err := client.Publish(t.Context(), ev); err == nil || !strings.Contains(err.Error(), "redirects") {
		t.Fatalf("expected redirect error, got %v", err)
	}

	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer errSrv.Close()

	client2, err := New(Config{
		Endpoint: errSrv.URL,
		Source:   "urn:heliantheon:test",
		Timeout:  2 * time.Second,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if err := client2.Publish(t.Context(), ev); err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("expected 502 error, got %v", err)
	}
}

func TestClientPublishAsyncDetachesCancelAndReportsErrors(t *testing.T) {
	received := make(chan Event, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ev, err := cloudevents.NewEventFromHTTPRequest(r)
		if err != nil {
			t.Errorf("decode event: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		received <- *ev
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	pool, err := async.NewPool(4)
	if err != nil {
		t.Fatalf("async.NewPool() error = %v", err)
	}
	defer pool.Release()

	client, err := New(Config{
		Endpoint: srv.URL,
		Source:   "urn:heliantheon:test",
		Timeout:  2 * time.Second,
	}, WithPool(pool))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()

	asyncEv, err := NewEvent("com.heliantheon.test.async.v1", "sub-1", map[string]string{"k": "v"})
	if err != nil {
		t.Fatalf("NewEvent() error = %v", err)
	}
	client.PublishAsync(canceledCtx, asyncEv)

	select {
	case ev := <-received:
		if ev.Type() != "com.heliantheon.test.async.v1" || ev.Subject() != "sub-1" {
			t.Fatalf("unexpected async event: %s", ev.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for async event")
	}

	errCh := make(chan error, 1)
	errClient, err := New(Config{
		Endpoint: srv.URL,
		Source:   "urn:heliantheon:test",
		Timeout:  2 * time.Second,
	}, WithErrorHandler(func(_ Event, pubErr error) {
		errCh <- pubErr
	}))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	errClient.PublishAsync(t.Context(), Event{})

	select {
	case gotErr := <-errCh:
		if gotErr == nil {
			t.Fatal("expected validation error callback")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for error callback")
	}
}

func TestClientPublishWithTokenProvider(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	ev, err := NewEvent("com.heliantheon.test.auth.v1", "sub-auth", map[string]string{"ok": "1"})
	if err != nil {
		t.Fatalf("NewEvent() error = %v", err)
	}

	client, err := New(Config{
		Endpoint: srv.URL,
		Source:   "urn:heliantheon:test",
		Timeout:  2 * time.Second,
	}, WithTokenProvider(func(context.Context) (string, error) {
		return "v4.public.sat-token", nil
	}))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if err := client.Publish(t.Context(), ev); err != nil {
		t.Fatalf("Publish() error = %v", err)
	}
	if gotAuth != "Bearer v4.public.sat-token" {
		t.Fatalf("Authorization = %q, want %q", gotAuth, "Bearer v4.public.sat-token")
	}

	emptyClient, err := New(Config{
		Endpoint: srv.URL,
		Source:   "urn:heliantheon:test",
		Timeout:  2 * time.Second,
	}, WithTokenProvider(func(context.Context) (string, error) {
		return "   ", nil
	}))
	if err != nil {
		t.Fatalf("New(empty) error = %v", err)
	}
	if err := emptyClient.Publish(t.Context(), ev); err == nil {
		t.Fatal("Publish() with empty token expected error, got nil")
	}

	failClient, err := New(Config{
		Endpoint: srv.URL,
		Source:   "urn:heliantheon:test",
		Timeout:  2 * time.Second,
	}, WithTokenProvider(func(context.Context) (string, error) {
		return "", errors.New("token service down")
	}))
	if err != nil {
		t.Fatalf("New(fail) error = %v", err)
	}
	if err := failClient.Publish(t.Context(), ev); err == nil {
		t.Fatal("Publish() with failing provider expected error, got nil")
	}
}
