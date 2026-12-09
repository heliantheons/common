package cryptoutil

import (
	"github.com/heliantheons/common/crypto/kdf"
	"github.com/heliantheons/common/crypto/symmetric"
)

// Hash returns a SHA-256 digest encoded as lowercase hex.
//
// Deprecated: use kdf.SHA256Hex.
func Hash(data string) string { return kdf.SHA256Hex(data) }

// Encrypt returns Base64-encoded AES-256-GCM ciphertext.
//
// Deprecated: use symmetric.Encrypt.
func Encrypt(key []byte, plaintext, aad string) (string, error) {
	return symmetric.Encrypt(key, plaintext, aad)
}

// Decrypt opens Base64-encoded AES-256-GCM ciphertext.
//
// Deprecated: use symmetric.Decrypt.
func Decrypt(key []byte, encrypted, aad string) (string, error) {
	return symmetric.Decrypt(key, encrypted, aad)
}

// EncryptAESGCM returns nonce || ciphertext || tag.
//
// Deprecated: use symmetric.EncryptAESGCM.
func EncryptAESGCM(key, plaintext []byte, aad string) ([]byte, error) {
	return symmetric.EncryptAESGCM(key, plaintext, aad)
}

// DecryptAESGCM opens nonce || ciphertext || tag.
//
// Deprecated: use symmetric.DecryptAESGCM.
func DecryptAESGCM(key, encrypted []byte, aad string) ([]byte, error) {
	return symmetric.DecryptAESGCM(key, encrypted, aad)
}
