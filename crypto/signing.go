// Package cryptoutil preserves the original cryptographic API for existing consumers.
//
// Deprecated: import the independently versioned crypto/asymmetric,
// crypto/symmetric, and crypto/kdf modules as needed.
package cryptoutil

import (
	"crypto/ed25519"

	"github.com/heliantheons/common/crypto/asymmetric"
)

// AlgEd25519 is the Ed25519 algorithm identifier.
const AlgEd25519 = asymmetric.AlgEd25519

var (
	// ErrInvalidKey indicates an invalid key encoding, length, or format.
	ErrInvalidKey = asymmetric.ErrInvalidKey
	// ErrUnknownKeyID indicates that no key matches the key identifier.
	ErrUnknownKeyID = asymmetric.ErrUnknownKeyID
	// ErrInvalidSignature indicates a malformed or incorrect signature.
	ErrInvalidSignature = asymmetric.ErrInvalidSignature
)

// Signer signs messages using a local or remote key.
type Signer = asymmetric.Signer

// Verifier verifies signatures by key identifier.
type Verifier = asymmetric.Verifier

// Ed25519Signer signs with a local Ed25519 private key.
type Ed25519Signer = asymmetric.Ed25519Signer

// Ed25519Verifier verifies Ed25519 signatures with a set of public keys.
type Ed25519Verifier = asymmetric.Ed25519Verifier

// EncodeKey returns the unpadded Base64URL representation of raw key bytes.
func EncodeKey(raw []byte) string { return asymmetric.EncodeKey(raw) }

// DecodeKey decodes a Base64URL or standard Base64 key.
func DecodeKey(encoded string) ([]byte, error) { return asymmetric.DecodeKey(encoded) }

// ValidateKeyID validates the format of a key identifier.
func ValidateKeyID(keyID string) error { return asymmetric.ValidateKeyID(keyID) }

// ParseKeySpec parses a single kid:key pair.
func ParseKeySpec(spec string) (keyID, encoded string, err error) {
	return asymmetric.ParseKeySpec(spec)
}

// ParseKeyMap parses comma-separated kid:key pairs.
func ParseKeyMap(spec string) (map[string]string, error) { return asymmetric.ParseKeyMap(spec) }

// GenerateEd25519KeyPair generates a random Ed25519 key pair.
func GenerateEd25519KeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return asymmetric.GenerateEd25519KeyPair()
}

// ParseEd25519PrivateKey decodes an Ed25519 seed or full private key.
func ParseEd25519PrivateKey(encoded string) (ed25519.PrivateKey, error) {
	return asymmetric.ParseEd25519PrivateKey(encoded)
}

// ParseEd25519PublicKey decodes an Ed25519 public key.
func ParseEd25519PublicKey(encoded string) (ed25519.PublicKey, error) {
	return asymmetric.ParseEd25519PublicKey(encoded)
}

// NewEd25519Signer constructs a signer from a private key and key identifier.
func NewEd25519Signer(keyID string, privateKey ed25519.PrivateKey) (*Ed25519Signer, error) {
	return asymmetric.NewEd25519Signer(keyID, privateKey)
}

// NewEd25519Verifier constructs a verifier from public keys by identifier.
func NewEd25519Verifier(publicKeys map[string]ed25519.PublicKey) (*Ed25519Verifier, error) {
	return asymmetric.NewEd25519Verifier(publicKeys)
}

// NewEd25519VerifierFromSpec constructs a verifier from comma-separated kid:key pairs.
func NewEd25519VerifierFromSpec(spec string) (*Ed25519Verifier, error) {
	return asymmetric.NewEd25519VerifierFromSpec(spec)
}
