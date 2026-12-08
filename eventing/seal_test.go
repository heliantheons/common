package eventing

import (
	"testing"

	cryptoutil "github.com/heliantheons/common/crypto"
)

func TestSealAndOpenPayloadBindsEventContext(t *testing.T) {
	pub, priv, err := cryptoutil.GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateX25519KeyPair() error = %v", err)
	}
	sealer, err := cryptoutil.NewX25519Sealer("mail-2026-01", pub, "test-domain")
	if err != nil {
		t.Fatalf("NewX25519Sealer() error = %v", err)
	}
	opener, err := cryptoutil.NewX25519OpenerFromSpec("mail-2026-01:"+cryptoutil.EncodeKey(priv.Bytes()), "test-domain")
	if err != nil {
		t.Fatalf("NewX25519OpenerFromSpec() error = %v", err)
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
	box, err := SealPayload(t.Context(), sealer, ev, want)
	if err != nil {
		t.Fatalf("SealPayload() error = %v", err)
	}

	var got secretPayload
	if err := OpenPayload(t.Context(), opener, ev, box, &got); err != nil {
		t.Fatalf("OpenPayload() error = %v", err)
	}
	if got != want {
		t.Fatalf("OpenPayload() = %+v, want %+v", got, want)
	}

	// Transplanting sealed box onto another event ID must fail AAD verification.
	other := ev.Clone()
	other.SetID("evt-other")
	var transplanted secretPayload
	if err := OpenPayload(t.Context(), opener, other, box, &transplanted); err == nil {
		t.Fatal("expected OpenPayload() to fail when event id changes")
	}

	// Changing source must also fail.
	spoofedSource := ev.Clone()
	spoofedSource.SetSource("other-service")
	if err := OpenPayload(t.Context(), opener, spoofedSource, box, &transplanted); err == nil {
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
