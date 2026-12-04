package eventing

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/spf13/viper"

	"github.com/heliantheon/common/async"
	baseconfig "github.com/heliantheon/common/config"
)

func TestConfigLoadAndValidate(t *testing.T) {
	v := viper.New()
	c := &baseconfig.Cfg{Viper: v}

	cfg := LoadConfig(c, "urn:heliantheon:aegis:challenge")
	if cfg.Enabled() {
		t.Fatal("expected Enabled() = false when broker-url is unset")
	}
	if cfg.Source != "urn:heliantheon:aegis:challenge" || cfg.Timeout != DefaultTimeout {
		t.Fatalf("unexpected defaults: %#v", cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("optional Validate() should pass when unset, got %v", err)
	}
	if err := cfg.ValidateRequired(); err == nil {
		t.Fatal("ValidateRequired() should fail when broker-url is empty")
	}

	v.Set("eventing.broker-url", "https://events.heliannuuthus.com/v1/events")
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
		if err := ValidateBrokerURL(bad); err == nil {
			t.Fatalf("ValidateBrokerURL(%q) expected error, got nil", bad)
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
	if err := pub.Publish(t.Context(), NewEvent("com.heliantheon.test.v1", "s1", nil)); err != nil {
		t.Fatalf("NoopPublisher.Publish() error = %v", err)
	}
	pub.PublishAsync(t.Context(), NewEvent("com.heliantheon.test.v1", "s1", nil))
}

func TestHTTPPublisherPublishSync(t *testing.T) {
	type captured struct {
		contentType string
		event       Event
	}
	received := make(chan captured, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev Event
		if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
			t.Errorf("decode event: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		received <- captured{contentType: r.Header.Get("Content-Type"), event: ev}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	v := viper.New()
	v.Set("eventing.broker-url", srv.URL)
	pub, err := NewFromConfig(&baseconfig.Cfg{Viper: v}, "urn:heliantheon:aegis:challenge")
	if err != nil {
		t.Fatalf("NewFromConfig() error = %v", err)
	}

	ev := NewEvent("com.heliantheon.aegis.challenge.initiated.v1", "ch-1", map[string]any{
		"channel": "user@example.com",
	})
	if err := pub.Publish(t.Context(), ev); err != nil {
		t.Fatalf("Publish() error = %v", err)
	}

	got := <-received
	if got.contentType != ContentTypeCloudEvents {
		t.Fatalf("Content-Type = %q, want %q", got.contentType, ContentTypeCloudEvents)
	}
	if got.event.SpecVersion != SpecVersionV1 || got.event.Source != "urn:heliantheon:aegis:challenge" || got.event.Subject != "ch-1" || got.event.ID == "" {
		t.Fatalf("unexpected envelope: %#v", got.event)
	}
	dataMap, ok := got.event.Data.(map[string]any)
	if !ok || dataMap["channel"] != "user@example.com" {
		t.Fatalf("unexpected data: %#v", got.event.Data)
	}
}

func TestHTTPPublisherRejectsRedirectAndNon2xx(t *testing.T) {
	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example/steal", http.StatusFound)
	}))
	defer redirectSrv.Close()

	pub, err := NewPublisher(Config{
		BrokerURL: redirectSrv.URL,
		Source:    "urn:heliantheon:test",
		Timeout:   2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewPublisher() error = %v", err)
	}
	if err := pub.Publish(t.Context(), NewEvent("com.heliantheon.test.v1", "s1", nil)); err == nil || !strings.Contains(err.Error(), "redirects") {
		t.Fatalf("expected redirect error, got %v", err)
	}

	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer errSrv.Close()

	pub2, err := NewPublisher(Config{
		BrokerURL: errSrv.URL,
		Source:    "urn:heliantheon:test",
		Timeout:   2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewPublisher() error = %v", err)
	}
	if err := pub2.Publish(t.Context(), NewEvent("com.heliantheon.test.v1", "s1", nil)); err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("expected 502 error, got %v", err)
	}
}

func TestHTTPPublisherPublishAsyncDetachesCancelAndReportsErrors(t *testing.T) {
	received := make(chan Event, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev Event
		if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
			t.Errorf("decode event: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		received <- ev
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	pool, err := async.NewPool(4)
	if err != nil {
		t.Fatalf("async.NewPool() error = %v", err)
	}
	defer pool.Release()

	pub, err := NewPublisher(Config{
		BrokerURL: srv.URL,
		Source:    "urn:heliantheon:test",
		Timeout:   2 * time.Second,
	}, WithPool(pool))
	if err != nil {
		t.Fatalf("NewPublisher() error = %v", err)
	}

	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()

	pub.PublishAsync(canceledCtx, NewEvent("com.heliantheon.test.async.v1", "sub-1", map[string]string{"k": "v"}))

	select {
	case ev := <-received:
		if ev.Type != "com.heliantheon.test.async.v1" || ev.Subject != "sub-1" {
			t.Fatalf("unexpected async event: %#v", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for async event")
	}

	errCh := make(chan error, 1)
	errPub, err := NewPublisher(Config{
		BrokerURL: srv.URL,
		Source:    "urn:heliantheon:test",
		Timeout:   2 * time.Second,
	}, WithErrorHandler(func(_ Event, pubErr error) {
		errCh <- pubErr
	}))
	if err != nil {
		t.Fatalf("NewPublisher() error = %v", err)
	}
	errPub.PublishAsync(t.Context(), Event{})

	select {
	case gotErr := <-errCh:
		if gotErr == nil {
			t.Fatal("expected validation error callback")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for error callback")
	}
}
