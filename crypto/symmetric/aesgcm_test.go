package symmetric

import (
	"bytes"
	"encoding/base64"
	"testing"
)

func TestAESGCMWireCompatibility(t *testing.T) {
	t.Parallel()
	key := make([]byte, 32)
	aad := "fixture-context"
	plaintext := "test payload"
	encoded, err := Encrypt(key, plaintext, aad)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 12+len(plaintext)+16 {
		t.Fatalf("ciphertext length = %d, want 12-byte nonce + payload + 16-byte tag", len(raw))
	}
	got, err := DecryptAESGCM(key, raw, aad)
	if err != nil || string(got) != plaintext {
		t.Fatalf("DecryptAESGCM of encoded interface output = %q, %v", got, err)
	}
	raw2, err := EncryptAESGCM(key, []byte(plaintext), aad)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(raw[:12], raw2[:12]) {
		t.Fatal("successive encryptions reused a nonce")
	}
	str, err := Decrypt(key, base64.StdEncoding.EncodeToString(raw2), aad)
	if err != nil || str != plaintext {
		t.Fatalf("Decrypt of byte interface output = %q, %v", str, err)
	}
}

func TestAESGCMRejectsInvalidCiphertext(t *testing.T) {
	t.Parallel()
	key := make([]byte, 32)
	sealed, err := EncryptAESGCM(key, []byte("test payload"), "context")
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Clone(sealed)
	tampered[len(tampered)-1] ^= 1
	for _, tt := range []struct {
		name   string
		key    []byte
		sealed []byte
		aad    string
	}{
		{"wrong key size", key[:16], sealed, "context"},
		{"wrong key", bytes.Repeat([]byte{1}, 32), sealed, "context"},
		{"wrong context", key, sealed, "other"},
		{"tampered tag", key, tampered, "context"},
		{"truncated ciphertext", key, sealed[:11], "context"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := DecryptAESGCM(tt.key, tt.sealed, tt.aad); err == nil {
				t.Fatal("invalid ciphertext accepted")
			}
		})
	}
}
