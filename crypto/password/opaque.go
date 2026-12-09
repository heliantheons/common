// Package password provides password cryptography without application identity,
// session or storage policy. It currently supports RFC 9807 OPAQUE-3DH with
// the Ristretto255-SHA512 suite.
package password

import (
	"bytes"
	"crypto/sha512"
	"errors"
	"fmt"

	bytemare "github.com/bytemare/opaque"
	"github.com/bytemare/opaque/message"
)

// ErrInvalidOPAQUEMessage indicates a malformed OPAQUE wire message or record.
var ErrInvalidOPAQUEMessage = errors.New("invalid opaque protocol message")

// OPAQUESeedSize is the size of each of the AKE material and OPRF seed inputs in bytes.
const OPAQUESeedSize = sha512.Size

// OPAQUEServer runs the OPAQUE server operations. It may be shared by concurrent requests.
type OPAQUEServer struct {
	cfg  *bytemare.Configuration
	impl *bytemare.Server
}

// OPAQUEKE1 is a parsed client login request. Construct it with OPAQUEServer.ParseKE1.
type OPAQUEKE1 struct{ message *message.KE1 }

// OPAQUERecord is a parsed registration record or a generated fake record.
type OPAQUERecord struct{ record *message.RegistrationRecord }

// NewOPAQUEServer initializes the fixed suite. The 64-byte akeMaterial and
// 64-byte oprfSeed must be independently generated or derived. akeDomain is the
// caller's stable domain separation tag for HashToScalar. Changing any of
// these values, or identity, invalidates existing password records.
func NewOPAQUEServer(identity string, akeMaterial []byte, akeDomain string, oprfSeed []byte) (*OPAQUEServer, error) {
	if identity == "" || akeDomain == "" || len(akeMaterial) != OPAQUESeedSize || len(oprfSeed) != OPAQUESeedSize {
		return nil, errors.New("opaque: server requires identity, AKE domain, and two 64-byte key inputs")
	}
	cfg := bytemare.DefaultConfiguration()
	group := cfg.AKE.Group()
	sk := group.HashToScalar(akeMaterial, []byte(akeDomain))
	if sk.IsZero() {
		return nil, errors.New("derive opaque server private key: zero scalar")
	}
	pk := group.Base().Multiply(sk)
	impl, err := cfg.Server()
	if err != nil {
		return nil, fmt.Errorf("init opaque server: %w", err)
	}
	if err := impl.SetKeyMaterial(&bytemare.ServerKeyMaterial{
		PrivateKey:     sk,
		PublicKeyBytes: pk.Encode(),
		OPRFGlobalSeed: bytes.Clone(oprfSeed),
		Identity:       []byte(identity),
	}); err != nil {
		return nil, fmt.Errorf("set opaque key material: %w", err)
	}
	return &OPAQUEServer{cfg: cfg, impl: impl}, nil
}

// RegistrationResponse evaluates the blinded password. credentialID must be
// unique per credential and stable across registration and login.
func (s *OPAQUEServer) RegistrationResponse(request, credentialID []byte) ([]byte, error) {
	req, err := s.impl.Deserialize.RegistrationRequest(request)
	if err != nil {
		return nil, fmt.Errorf("%w: deserialize registration request: %w", ErrInvalidOPAQUEMessage, err)
	}
	resp, err := s.impl.RegistrationResponse(req, credentialID, nil)
	if err != nil {
		return nil, fmt.Errorf("compute opaque registration response: %w", err)
	}
	return resp.Serialize(), nil
}

// ParseRecord validates a serialized registration record without changing it.
func (s *OPAQUEServer) ParseRecord(raw []byte) (*OPAQUERecord, error) {
	record, err := s.impl.Deserialize.RegistrationRecord(bytes.Clone(raw))
	if err != nil {
		return nil, fmt.Errorf("%w: deserialize registration record: %w", ErrInvalidOPAQUEMessage, err)
	}
	return &OPAQUERecord{record: record}, nil
}

// FakeRecord generates a randomized substitute for an unavailable record.
// The caller must never authenticate a login that used a fake record.
func (s *OPAQUEServer) FakeRecord() (*OPAQUERecord, error) {
	record, err := s.cfg.GetFakeRecord(nil)
	if err != nil {
		return nil, fmt.Errorf("generate fake opaque record: %w", err)
	}
	return &OPAQUERecord{record: record.RegistrationRecord}, nil
}

// ParseKE1 validates a serialized client login request.
func (s *OPAQUEServer) ParseKE1(raw []byte) (*OPAQUEKE1, error) {
	msg, err := s.impl.Deserialize.KE1(bytes.Clone(raw))
	if err != nil {
		return nil, fmt.Errorf("%w: deserialize KE1: %w", ErrInvalidOPAQUEMessage, err)
	}
	return &OPAQUEKE1{message: msg}, nil
}

// GenerateKE2 returns the serialized server response and expected client MAC.
// The MAC is sensitive server state. It must not be sent to the client; protect
// it at rest and clear it after use. This API does not return a session key.
func (s *OPAQUEServer) GenerateKE2(ke1 *OPAQUEKE1, credentialID []byte, record *OPAQUERecord) (response, expectedMAC []byte, err error) {
	if ke1 == nil || ke1.message == nil || record == nil || record.record == nil {
		return nil, nil, ErrInvalidOPAQUEMessage
	}
	ke2, output, err := s.impl.GenerateKE2(ke1.message, &bytemare.ClientRecord{
		CredentialIdentifier: credentialID,
		RegistrationRecord:   record.record,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("generate opaque KE2: %w", err)
	}
	clear(output.SessionSecret)
	return ke2.Serialize(), output.ClientMAC, nil
}

// VerifyKE3 checks a serialized client proof against the expected client MAC.
func (s *OPAQUEServer) VerifyKE3(rawKE3, expectedMAC []byte) error {
	ke3, err := s.impl.Deserialize.KE3(rawKE3)
	if err != nil {
		return fmt.Errorf("%w: deserialize KE3: %w", ErrInvalidOPAQUEMessage, err)
	}
	return s.impl.LoginFinish(ke3, expectedMAC)
}
