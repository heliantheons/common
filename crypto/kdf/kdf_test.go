package kdf

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestHKDFSHA512(t *testing.T) {
	t.Parallel()
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	salt := make([]byte, 16)
	for i := range salt {
		salt[i] = byte(i)
	}
	const want = "76f1a630b4628c3081a1d3c751b28b8f480e01f089589a722592230f726e7cf38e167e7a6ca04f1210f5660831f61c8a9775cb49fa54f4a08f36daf282d952d4"
	got, err := HKDFSHA512(secret, salt, "fixture-purpose", 64)
	if err != nil || hex.EncodeToString(got) != want {
		t.Fatalf("HKDF-SHA512 did not match the known answer: %v", err)
	}
	other, err := HKDFSHA512(secret, salt, "other-purpose", 64)
	if err != nil || bytes.Equal(got, other) {
		t.Fatalf("HKDF-SHA512 did not separate purposes: %v", err)
	}
}

func TestHKDFSHA512RejectsInvalidInputs(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		secret []byte
		label  string
		length int
	}{
		{"empty secret", nil, "purpose", 64},
		{"empty label", make([]byte, 32), "", 64},
		{"nonpositive length", make([]byte, 32), "purpose", 0},
		{"excessive length", make([]byte, 32), "purpose", 255*64 + 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := HKDFSHA512(tt.secret, nil, tt.label, tt.length); err == nil {
				t.Fatal("invalid key derivation accepted")
			}
		})
	}
}
