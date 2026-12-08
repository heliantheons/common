package cryptoutil

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"testing"
)

func TestEd25519SignAndVerifyRotation(t *testing.T) {
	pub1, priv1, err := GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair() 1 error = %v", err)
	}
	pub2, priv2, err := GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair() 2 error = %v", err)
	}

	// Verify seed-only encoding and full 64-byte encoding both work.
	parsedFromSeed, err := ParseEd25519PrivateKey(EncodeKey(priv1.Seed()))
	if err != nil {
		t.Fatalf("ParseEd25519PrivateKey(seed) error = %v", err)
	}
	parsedFromFull, err := ParseEd25519PrivateKey(base64.StdEncoding.EncodeToString(priv2))
	if err != nil {
		t.Fatalf("ParseEd25519PrivateKey(full) error = %v", err)
	}

	signer1, err := NewEd25519Signer("keryx-2026-01", parsedFromSeed)
	if err != nil {
		t.Fatalf("NewEd25519Signer(1) error = %v", err)
	}
	signer2, err := NewEd25519Signer("keryx-2026-02", parsedFromFull)
	if err != nil {
		t.Fatalf("NewEd25519Signer(2) error = %v", err)
	}
	if !bytes.Equal(signer1.PublicKey(), pub1) {
		t.Fatal("signer1 public key mismatch")
	}

	spec := "keryx-2026-01:" + EncodeKey(pub1) + ",keryx-2026-02:" + EncodeKey(pub2)
	verifier, err := NewEd25519VerifierFromSpec(spec)
	if err != nil {
		t.Fatalf("NewEd25519VerifierFromSpec() error = %v", err)
	}

	msg := []byte("POST\nservice.internal:18000\n/events/mail\n1765160000\nabc")
	sig1, err := signer1.Sign(t.Context(), msg)
	if err != nil {
		t.Fatalf("signer1.Sign() error = %v", err)
	}
	if err := verifier.Verify(t.Context(), signer1.KeyID(), msg, sig1); err != nil {
		t.Fatalf("verifier.Verify(key1) error = %v", err)
	}

	sig2, err := signer2.Sign(t.Context(), msg)
	if err != nil {
		t.Fatalf("signer2.Sign() error = %v", err)
	}
	if err := verifier.Verify(t.Context(), signer2.KeyID(), msg, sig2); err != nil {
		t.Fatalf("verifier.Verify(key2) error = %v", err)
	}

	// Wrong key ID
	if err := verifier.Verify(t.Context(), "unknown-kid", msg, sig1); !errors.Is(err, ErrUnknownKeyID) {
		t.Fatalf("Verify(unknown kid) err = %v, want ErrUnknownKeyID", err)
	}
	// Cross key mismatch
	if err := verifier.Verify(t.Context(), signer2.KeyID(), msg, sig1); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("Verify(wrong kid) err = %v, want ErrInvalidSignature", err)
	}
	// Tampered message
	if err := verifier.Verify(t.Context(), signer1.KeyID(), append(msg, '!'), sig1); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("Verify(tampered msg) err = %v, want ErrInvalidSignature", err)
	}
	// Short signature
	if err := verifier.Verify(t.Context(), signer1.KeyID(), msg, []byte("short")); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("Verify(short sig) err = %v, want ErrInvalidSignature", err)
	}
}

func TestX25519SealAndOpen(t *testing.T) {
	pub1, priv1, err := GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateX25519KeyPair() 1 error = %v", err)
	}
	pub2, priv2, err := GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateX25519KeyPair() 2 error = %v", err)
	}

	sealer1, err := NewX25519SealerFromSpec("mail-2026-01:" + EncodeKey(pub1.Bytes()))
	if err != nil {
		t.Fatalf("NewX25519SealerFromSpec(1) error = %v", err)
	}
	sealer2, err := NewX25519Sealer("mail-2026-02", pub2)
	if err != nil {
		t.Fatalf("NewX25519Sealer(2) error = %v", err)
	}

	openerSpec := "mail-2026-01:" + EncodeKey(priv1.Bytes()) + ",mail-2026-02:" + EncodeKey(priv2.Bytes())
	opener, err := NewX25519OpenerFromSpec(openerSpec)
	if err != nil {
		t.Fatalf("NewX25519OpenerFromSpec() error = %v", err)
	}

	plaintext := []byte(`{"code":"482910","scene":"otp_login"}`)
	aad := []byte("source-a|event.type|evt-1|sub-1")

	box1, err := sealer1.Seal(t.Context(), plaintext, aad)
	if err != nil {
		t.Fatalf("sealer1.Seal() error = %v", err)
	}
	box1Again, err := sealer1.Seal(t.Context(), plaintext, aad)
	if err != nil {
		t.Fatalf("sealer1.Seal() second call error = %v", err)
	}
	if box1.Ephemeral == box1Again.Ephemeral || box1.Ciphertext == box1Again.Ciphertext {
		t.Fatal("expected distinct ephemeral keys and ciphertexts per seal")
	}

	got1, err := opener.Open(t.Context(), box1, aad)
	if err != nil {
		t.Fatalf("opener.Open(box1) error = %v", err)
	}
	if !bytes.Equal(got1, plaintext) {
		t.Fatalf("Open(box1) = %q, want %q", got1, plaintext)
	}

	box2, err := sealer2.Seal(t.Context(), plaintext, aad)
	if err != nil {
		t.Fatalf("sealer2.Seal() error = %v", err)
	}
	got2, err := opener.Open(t.Context(), box2, aad)
	if err != nil {
		t.Fatalf("opener.Open(box2) error = %v", err)
	}
	if !bytes.Equal(got2, plaintext) {
		t.Fatalf("Open(box2) = %q, want %q", got2, plaintext)
	}

	// Wrong AAD must fail
	if _, err := opener.Open(t.Context(), box1, []byte("other-event")); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("Open(wrong aad) err = %v, want ErrDecryptFailed", err)
	}

	// Tampered ciphertext must fail
	tamperedCipher := box1
	rawCT, err := DecodeKey(box1.Ciphertext)
	if err != nil {
		t.Fatalf("DecodeKey(ciphertext) error = %v", err)
	}
	rawCT[len(rawCT)-1] ^= 0xff
	tamperedCipher.Ciphertext = EncodeKey(rawCT)
	if _, err := opener.Open(t.Context(), tamperedCipher, aad); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("Open(tampered ciphertext) err = %v, want ErrDecryptFailed", err)
	}

	// Tampered key ID must fail
	tamperedKID := box1
	tamperedKID.KeyID = "mail-2026-02"
	if _, err := opener.Open(t.Context(), tamperedKID, aad); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("Open(swapped kid) err = %v, want ErrDecryptFailed", err)
	}

	// Unknown key ID
	unknownKID := box1
	unknownKID.KeyID = "mail-2099-99"
	if _, err := opener.Open(t.Context(), unknownKID, aad); !errors.Is(err, ErrUnknownKeyID) {
		t.Fatalf("Open(unknown kid) err = %v, want ErrUnknownKeyID", err)
	}

	// Unsupported algorithm
	badAlg := box1
	badAlg.Algorithm = "unknown"
	if _, err := opener.Open(t.Context(), badAlg, aad); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("Open(bad alg) err = %v, want ErrUnsupportedAlgorithm", err)
	}

	// Context cancellation honored
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := sealer1.Seal(canceledCtx, plaintext, aad); !errors.Is(err, context.Canceled) {
		t.Fatalf("Seal(canceled) err = %v, want context.Canceled", err)
	}
	if _, err := opener.Open(canceledCtx, box1, aad); !errors.Is(err, context.Canceled) {
		t.Fatalf("Open(canceled) err = %v, want context.Canceled", err)
	}
}

func TestX25519SealAndOpenWithCustomDomain(t *testing.T) {
	pub, priv, err := GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateX25519KeyPair() error = %v", err)
	}
	sealer, err := NewX25519Sealer("k1", pub, WithDomain("my-app:otp"))
	if err != nil {
		t.Fatalf("NewX25519Sealer() error = %v", err)
	}
	sameDomainOpener, err := NewX25519OpenerFromSpec("k1:"+EncodeKey(priv.Bytes()), WithDomain("my-app:otp"))
	if err != nil {
		t.Fatalf("NewX25519OpenerFromSpec(same) error = %v", err)
	}
	otherDomainOpener, err := NewX25519OpenerFromSpec("k1:"+EncodeKey(priv.Bytes()), WithDomain("other-app:otp"))
	if err != nil {
		t.Fatalf("NewX25519OpenerFromSpec(other) error = %v", err)
	}
	noDomainOpener, err := NewX25519OpenerFromSpec("k1:" + EncodeKey(priv.Bytes()))
	if err != nil {
		t.Fatalf("NewX25519OpenerFromSpec(none) error = %v", err)
	}

	plaintext := []byte(`{"code":"123456"}`)
	box, err := sealer.Seal(t.Context(), plaintext, nil)
	if err != nil {
		t.Fatalf("Seal() error = %v", err)
	}
	got, err := sameDomainOpener.Open(t.Context(), box, nil)
	if err != nil {
		t.Fatalf("Open(same domain) error = %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("Open(same domain) = %q, want %q", got, plaintext)
	}
	if _, err := otherDomainOpener.Open(t.Context(), box, nil); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("Open(other domain) err = %v, want ErrDecryptFailed", err)
	}
	if _, err := noDomainOpener.Open(t.Context(), box, nil); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("Open(no domain) err = %v, want ErrDecryptFailed", err)
	}
}

func TestParseKeyValidation(t *testing.T) {
	if _, err := ParseKeyMap(""); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("ParseKeyMap(empty) err = %v, want ErrInvalidKey", err)
	}
	if _, err := ParseKeyMap("k1:abc,k1:def"); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("ParseKeyMap(duplicate) err = %v, want ErrInvalidKey", err)
	}
	if _, err := ParseKeyMap("bad kid:abc"); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("ParseKeyMap(invalid kid) err = %v, want ErrInvalidKey", err)
	}
	if _, err := ParseEd25519PrivateKey(EncodeKey([]byte("too-short"))); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("ParseEd25519PrivateKey(short) err = %v, want ErrInvalidKey", err)
	}
	if _, err := NewEd25519Verifier(map[string]ed25519.PublicKey{}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("NewEd25519Verifier(empty) err = %v, want ErrInvalidKey", err)
	}
	if _, err := ParseX25519PublicKey(EncodeKey([]byte("short"))); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("ParseX25519PublicKey(short) err = %v, want ErrInvalidKey", err)
	}
}
