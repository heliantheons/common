package cryptoutil

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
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

	signer1, err := NewEd25519Signer("k1", parsedFromSeed)
	if err != nil {
		t.Fatalf("NewEd25519Signer(1) error = %v", err)
	}
	signer2, err := NewEd25519Signer("k2", parsedFromFull)
	if err != nil {
		t.Fatalf("NewEd25519Signer(2) error = %v", err)
	}
	if !bytes.Equal(signer1.PublicKey(), pub1) {
		t.Fatal("signer1 public key mismatch")
	}

	spec := "k1:" + EncodeKey(pub1) + ",k2:" + EncodeKey(pub2)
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

	if err := verifier.Verify(t.Context(), "unknown-kid", msg, sig1); !errors.Is(err, ErrUnknownKeyID) {
		t.Fatalf("Verify(unknown kid) err = %v, want ErrUnknownKeyID", err)
	}
	if err := verifier.Verify(t.Context(), signer2.KeyID(), msg, sig1); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("Verify(wrong kid) err = %v, want ErrInvalidSignature", err)
	}
	if err := verifier.Verify(t.Context(), signer1.KeyID(), append(msg, '!'), sig1); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("Verify(tampered msg) err = %v, want ErrInvalidSignature", err)
	}
	if err := verifier.Verify(t.Context(), signer1.KeyID(), msg, []byte("short")); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("Verify(short sig) err = %v, want ErrInvalidSignature", err)
	}
}

func TestHPKESealAndOpenRotationAndTamperResistance(t *testing.T) {
	kem := hpke.DHKEM(ecdh.X25519())
	pub1, priv1, err := GenerateHPKEKeyPair(kem)
	if err != nil {
		t.Fatalf("GenerateHPKEKeyPair() 1 error = %v", err)
	}
	pub2, priv2, err := GenerateHPKEKeyPair(kem)
	if err != nil {
		t.Fatalf("GenerateHPKEKeyPair() 2 error = %v", err)
	}

	priv1Raw, err := priv1.Bytes()
	if err != nil {
		t.Fatalf("priv1.Bytes() error = %v", err)
	}
	priv2Raw, err := priv2.Bytes()
	if err != nil {
		t.Fatalf("priv2.Bytes() error = %v", err)
	}

	sealer1, err := NewHPKESealerFromSpec(kem, "mail-2026-01:"+EncodeKey(pub1.Bytes()))
	if err != nil {
		t.Fatalf("NewHPKESealerFromSpec(1) error = %v", err)
	}
	sealer2, err := NewHPKESealer("mail-2026-02", pub2, WithKDF(hpke.HKDFSHA512()), WithAEAD(hpke.ChaCha20Poly1305()))
	if err != nil {
		t.Fatalf("NewHPKESealer(2) error = %v", err)
	}

	openerSpec := "mail-2026-01:" + EncodeKey(priv1Raw) + ",mail-2026-02:" + EncodeKey(priv2Raw)
	opener, err := NewHPKEOpenerFromSpec(kem, openerSpec)
	if err != nil {
		t.Fatalf("NewHPKEOpenerFromSpec() error = %v", err)
	}

	plaintext := []byte(`{"code":"482910","scene":"otp_login"}`)
	aad := []byte("source-a|event.type|evt-1|sub-1")

	env1, err := sealer1.Seal(t.Context(), plaintext, aad)
	if err != nil {
		t.Fatalf("sealer1.Seal() error = %v", err)
	}
	env1Again, err := sealer1.Seal(t.Context(), plaintext, aad)
	if err != nil {
		t.Fatalf("sealer1.Seal() second call error = %v", err)
	}
	if env1.Enc == env1Again.Enc || env1.Ciphertext == env1Again.Ciphertext {
		t.Fatal("expected distinct encapsulated keys and ciphertexts per seal")
	}

	got1, err := opener.Open(t.Context(), env1, aad)
	if err != nil {
		t.Fatalf("opener.Open(env1) error = %v", err)
	}
	if !bytes.Equal(got1, plaintext) {
		t.Fatalf("Open(env1) = %q, want %q", got1, plaintext)
	}

	// Single opener seamlessly decrypts a second key & different KDF/AEAD suite.
	env2, err := sealer2.Seal(t.Context(), plaintext, aad)
	if err != nil {
		t.Fatalf("sealer2.Seal() error = %v", err)
	}
	if env2.KDF != hpke.HKDFSHA512().ID() || env2.AEAD != hpke.ChaCha20Poly1305().ID() {
		t.Fatalf("unexpected envelope suite: %+v", env2)
	}
	got2, err := opener.Open(t.Context(), env2, aad)
	if err != nil {
		t.Fatalf("opener.Open(env2) error = %v", err)
	}
	if !bytes.Equal(got2, plaintext) {
		t.Fatalf("Open(env2) = %q, want %q", got2, plaintext)
	}

	// Wrong AAD must fail.
	if _, err := opener.Open(t.Context(), env1, []byte("other-event")); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("Open(wrong aad) err = %v, want ErrDecryptFailed", err)
	}

	// Tampered ciphertext must fail.
	tamperedCipher := env1
	rawCT, err := DecodeKey(env1.Ciphertext)
	if err != nil {
		t.Fatalf("DecodeKey(ciphertext) error = %v", err)
	}
	rawCT[len(rawCT)-1] ^= 0xff
	tamperedCipher.Ciphertext = EncodeKey(rawCT)
	if _, err := opener.Open(t.Context(), tamperedCipher, aad); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("Open(tampered ciphertext) err = %v, want ErrDecryptFailed", err)
	}

	// Swapped key ID must fail.
	tamperedKID := env1
	tamperedKID.KeyID = "mail-2026-02"
	if _, err := opener.Open(t.Context(), tamperedKID, aad); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("Open(swapped kid) err = %v, want ErrDecryptFailed", err)
	}

	// Unknown key ID.
	unknownKID := env1
	unknownKID.KeyID = "mail-2099-99"
	if _, err := opener.Open(t.Context(), unknownKID, aad); !errors.Is(err, ErrUnknownKeyID) {
		t.Fatalf("Open(unknown kid) err = %v, want ErrUnknownKeyID", err)
	}

	// Unsupported algorithm IDs.
	badKDF := env1
	badKDF.KDF = 9999
	if _, err := opener.Open(t.Context(), badKDF, aad); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("Open(bad kdf) err = %v, want ErrUnsupportedAlgorithm", err)
	}

	// Context cancellation honored.
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := sealer1.Seal(canceledCtx, plaintext, aad); !errors.Is(err, context.Canceled) {
		t.Fatalf("Seal(canceled) err = %v, want context.Canceled", err)
	}
	if _, err := opener.Open(canceledCtx, env1, aad); !errors.Is(err, context.Canceled) {
		t.Fatalf("Open(canceled) err = %v, want context.Canceled", err)
	}
}

func TestHPKEOptionsSuiteAllowlistAndCustomInfo(t *testing.T) {
	// Exercise a non-X25519 KEM (P-256) with custom KDF, AEAD, and Info.
	kem := hpke.DHKEM(ecdh.P256())
	pub, priv, err := GenerateHPKEKeyPair(kem)
	if err != nil {
		t.Fatalf("GenerateHPKEKeyPair(P256) error = %v", err)
	}

	opts := []HPKEOption{
		WithKDF(hpke.SHAKE256()),
		WithAEAD(hpke.ChaCha20Poly1305()),
		WithInfo([]byte("my-service:otp")),
	}
	sealer, err := NewHPKESealer("p256-1", pub, opts...)
	if err != nil {
		t.Fatalf("NewHPKESealer() error = %v", err)
	}
	sameOpener, err := NewHPKEOpener(map[string]hpke.PrivateKey{"p256-1": priv}, opts...)
	if err != nil {
		t.Fatalf("NewHPKEOpener(same) error = %v", err)
	}
	otherInfoOpener, err := NewHPKEOpener(map[string]hpke.PrivateKey{"p256-1": priv},
		WithAllowedKDFs(hpke.SHAKE256()),
		WithAllowedAEADs(hpke.ChaCha20Poly1305()),
		WithInfo([]byte("other-service:otp")),
	)
	if err != nil {
		t.Fatalf("NewHPKEOpener(other info) error = %v", err)
	}
	restrictiveOpener, err := NewHPKEOpener(map[string]hpke.PrivateKey{"p256-1": priv},
		WithAllowedKDFs(hpke.HKDFSHA256()),
		WithAllowedAEADs(hpke.AES256GCM()),
		WithInfo([]byte("my-service:otp")),
	)
	if err != nil {
		t.Fatalf("NewHPKEOpener(restrictive) error = %v", err)
	}

	plaintext := []byte(`{"code":"123456"}`)
	env, err := sealer.Seal(t.Context(), plaintext, nil)
	if err != nil {
		t.Fatalf("Seal() error = %v", err)
	}
	got, err := sameOpener.Open(t.Context(), env, nil)
	if err != nil {
		t.Fatalf("Open(same) error = %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("Open(same) = %q, want %q", got, plaintext)
	}
	if _, err := otherInfoOpener.Open(t.Context(), env, nil); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("Open(other info) err = %v, want ErrDecryptFailed", err)
	}
	if _, err := restrictiveOpener.Open(t.Context(), env, nil); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("Open(disallowed kdf) err = %v, want ErrUnsupportedAlgorithm", err)
	}
	if _, err := NewHPKESealer("p256-1", pub, WithAEAD(hpke.ExportOnly())); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("NewHPKESealer(ExportOnly) err = %v, want ErrUnsupportedAlgorithm", err)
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
	if _, err := ParseHPKEPublicKey(hpke.DHKEM(ecdh.X25519()), EncodeKey([]byte("short"))); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("ParseHPKEPublicKey(short) err = %v, want ErrInvalidKey", err)
	}
}
