package eventing

import (
	"crypto/ecdh"
	"crypto/hpke"
	"testing"

	cryptoutil "github.com/heliantheons/common/crypto"
)

func TestSealAndOpenPayloadBindsEventContext(t *testing.T) {
	kem := hpke.DHKEM(ecdh.X25519())
	pub, priv, err := cryptoutil.GenerateHPKEKeyPair(kem)
	if err != nil {
		t.Fatalf("GenerateHPKEKeyPair() error = %v", err)
	}
	privRaw, err := priv.Bytes()
	if err != nil {
		t.Fatalf("priv.Bytes() error = %v", err)
	}
	sealer, err := cryptoutil.NewHPKESealer("mail-2026-01", pub, cryptoutil.WithInfo([]byte("test-domain")))
	if err != nil {
		t.Fatalf("NewHPKESealer() error = %v", err)
	}
	opener, err := cryptoutil.NewHPKEOpenerFromSpec(kem, "mail-2026-01:"+cryptoutil.EncodeKey(privRaw), cryptoutil.WithInfo([]byte("test-domain")))
	if err != nil {
		t.Fatalf("NewHPKEOpenerFromSpec() error = %v", err)
	}

	ev, err := NewEvent("com.heliantheons.challenge.email-code.initiated", "ch-123", nil)
	if err != nil {
		t.Fatalf("NewEvent() error = %v", err)
	}
	ev.SetSource("aegis")

	type secretPayload struct {
		Code  string `json:"code"`
		Scene string `json:"scene"`
	}
	want := secretPayload{Code: "918273", Scene: "otp_login"}
	env, err := SealPayload(t.Context(), sealer, ev, want)
	if err != nil {
		t.Fatalf("SealPayload() error = %v", err)
	}

	var got secretPayload
	if err := OpenPayload(t.Context(), opener, ev, env, &got); err != nil {
		t.Fatalf("OpenPayload() error = %v", err)
	}
	if got != want {
		t.Fatalf("OpenPayload() = %+v, want %+v", got, want)
	}

	// Transplanting envelope onto another event ID must fail AAD verification.
	other := ev.Clone()
	other.SetID("evt-other")
	var transplanted secretPayload
	if err := OpenPayload(t.Context(), opener, other, env, &transplanted); err == nil {
		t.Fatal("expected OpenPayload() to fail when event id changes")
	}

	// Changing source must also fail.
	spoofedSource := ev.Clone()
	spoofedSource.SetSource("other-service")
	if err := OpenPayload(t.Context(), opener, spoofedSource, env, &transplanted); err == nil {
		t.Fatal("expected OpenPayload() to fail when event source changes")
	}

	// Missing source before sealing must fail.
	noSource, err := NewEvent("com.heliantheons.challenge.email-code.initiated", "ch-123", nil)
	if err != nil {
		t.Fatalf("NewEvent() error = %v", err)
	}
	if _, err := SealPayload(t.Context(), sealer, noSource, want); err == nil {
		t.Fatal("expected SealPayload() to reject event without source")
	}
}
