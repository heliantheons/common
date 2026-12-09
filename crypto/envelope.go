package cryptoutil

import (
	"crypto/hpke"

	"github.com/heliantheons/common/crypto/asymmetric"
)

var (
	// ErrUnsupportedAlgorithm indicates a suite not accepted by the opener.
	ErrUnsupportedAlgorithm = asymmetric.ErrUnsupportedAlgorithm
	// ErrDecryptFailed indicates an envelope could not be opened or authenticated.
	ErrDecryptFailed = asymmetric.ErrDecryptFailed
)

// Envelope is a self-describing RFC 9180 ciphertext.
type Envelope = asymmetric.Envelope

// Sealer encrypts a payload for a recipient.
type Sealer = asymmetric.Sealer

// Opener authenticates and decrypts an envelope.
type Opener = asymmetric.Opener

// HPKEOption configures an HPKE sealer or opener.
type HPKEOption = asymmetric.HPKEOption

// HPKESealer seals payloads with an HPKE public key.
type HPKESealer = asymmetric.HPKESealer

// HPKEOpener opens envelopes using a set of HPKE private keys.
type HPKEOpener = asymmetric.HPKEOpener

// WithKDF sets the KDF used for sealing or allowed for opening.
func WithKDF(kdf hpke.KDF) HPKEOption { return asymmetric.WithKDF(kdf) }

// WithAEAD sets the AEAD used for sealing or allowed for opening.
func WithAEAD(aead hpke.AEAD) HPKEOption { return asymmetric.WithAEAD(aead) }

// WithInfo binds sealing and opening to public context information.
func WithInfo(info []byte) HPKEOption { return asymmetric.WithInfo(info) }

// WithAllowedKDFs restricts the KDFs an opener will accept.
func WithAllowedKDFs(kdfs ...hpke.KDF) HPKEOption { return asymmetric.WithAllowedKDFs(kdfs...) }

// WithAllowedAEADs restricts the AEADs an opener will accept.
func WithAllowedAEADs(aeads ...hpke.AEAD) HPKEOption { return asymmetric.WithAllowedAEADs(aeads...) }

// GenerateHPKEKeyPair generates a random key pair for the specified KEM.
func GenerateHPKEKeyPair(kem hpke.KEM) (hpke.PublicKey, hpke.PrivateKey, error) {
	return asymmetric.GenerateHPKEKeyPair(kem)
}

// ParseHPKEPublicKey decodes a public key for the specified KEM.
func ParseHPKEPublicKey(kem hpke.KEM, encoded string) (hpke.PublicKey, error) {
	return asymmetric.ParseHPKEPublicKey(kem, encoded)
}

// ParseHPKEPrivateKey decodes a private key for the specified KEM.
func ParseHPKEPrivateKey(kem hpke.KEM, encoded string) (hpke.PrivateKey, error) {
	return asymmetric.ParseHPKEPrivateKey(kem, encoded)
}

// NewHPKESealer constructs a sealer for a recipient's public key.
func NewHPKESealer(keyID string, recipientPub hpke.PublicKey, opts ...HPKEOption) (*HPKESealer, error) {
	return asymmetric.NewHPKESealer(keyID, recipientPub, opts...)
}

// NewHPKESealerFromSpec constructs a sealer from a kid:key pair.
func NewHPKESealerFromSpec(kem hpke.KEM, spec string, opts ...HPKEOption) (*HPKESealer, error) {
	return asymmetric.NewHPKESealerFromSpec(kem, spec, opts...)
}

// NewHPKEOpener constructs an opener from private keys by identifier.
func NewHPKEOpener(privateKeys map[string]hpke.PrivateKey, opts ...HPKEOption) (*HPKEOpener, error) {
	return asymmetric.NewHPKEOpener(privateKeys, opts...)
}

// NewHPKEOpenerFromSpec constructs an opener from comma-separated kid:key pairs.
func NewHPKEOpenerFromSpec(kem hpke.KEM, spec string, opts ...HPKEOption) (*HPKEOpener, error) {
	return asymmetric.NewHPKEOpenerFromSpec(kem, spec, opts...)
}
