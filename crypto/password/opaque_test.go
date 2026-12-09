package password_test

import (
	"bytes"
	"errors"
	"testing"

	bytemare "github.com/bytemare/opaque"

	"github.com/heliantheons/common/crypto/password"
)

const (
	serverIdentity = "opaque-test"
	keyDomain      = "test-ake-domain-v1"
	credentialID   = "test-user-1"
)

func TestOPAQUEOperations(t *testing.T) {
	t.Parallel()
	akeMaterial := bytes.Repeat([]byte{0x37}, 64)
	oprfSeed := bytes.Repeat([]byte{0x48}, 64)
	server, err := password.NewOPAQUEServer(serverIdentity, akeMaterial, keyDomain, oprfSeed)
	if err != nil {
		t.Fatal(err)
	}
	// The server must own its seed and derive the same AKE key as its replicas.
	replica, err := password.NewOPAQUEServer(serverIdentity, akeMaterial, keyDomain, oprfSeed)
	if err != nil {
		t.Fatal(err)
	}
	clear(oprfSeed)
	clear(akeMaterial)
	pwd := []byte("test password only")
	client, err := bytemare.NewClient(nil)
	if err != nil {
		t.Fatal(err)
	}
	req, err := client.RegistrationInit(pwd)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := server.RegistrationResponse(req.Serialize(), []byte(credentialID))
	if err != nil {
		t.Fatal(err)
	}
	regResp, err := client.Deserialize.RegistrationResponse(resp)
	if err != nil {
		t.Fatal(err)
	}
	params := &bytemare.ClientOptions{KSFSalt: make([]byte, 16), KSFLength: 64, KSFParameters: []uint64{3, 65536, 4}}
	record, _, err := client.RegistrationFinalize(regResp, nil, []byte(serverIdentity), params)
	if err != nil {
		t.Fatal(err)
	}
	rawRecord := record.Serialize()
	parsedRecord, err := replica.ParseRecord(rawRecord)
	if err != nil {
		t.Fatal(err)
	}
	clear(rawRecord)
	client.ClearState()
	pwd = []byte("test password only")
	ke1, err := client.GenerateKE1(pwd)
	if err != nil {
		t.Fatal(err)
	}
	rawKE1 := ke1.Serialize()
	parsedKE1, err := replica.ParseKE1(rawKE1)
	if err != nil {
		t.Fatal(err)
	}
	clear(rawKE1)
	ke2, expectedMAC, err := replica.GenerateKE2(parsedKE1, []byte(credentialID), parsedRecord)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(expectedMAC)
	fake, err := replica.FakeRecord()
	if err != nil {
		t.Fatal(err)
	}
	fakeKE2, fakeMAC, err := replica.GenerateKE2(parsedKE1, []byte("fake-id"), fake)
	defer clear(fakeMAC)
	if err != nil || len(fakeKE2) != len(ke2) {
		t.Fatalf("fake KE2 must have the same wire length as real KE2: %v", err)
	}
	parsedKE2, err := client.Deserialize.KE2(ke2)
	if err != nil {
		t.Fatal(err)
	}
	ke3, _, _, err := client.GenerateKE3(parsedKE2, nil, []byte(serverIdentity), params)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.VerifyKE3(ke3.Serialize(), expectedMAC); err != nil {
		t.Fatalf("valid client proof rejected: %v", err)
	}
	if err := server.VerifyKE3(ke3.Serialize(), fakeMAC); err == nil {
		t.Fatal("proof accepted against a different exchange's MAC")
	}
}

func TestOPAQUERejectsMalformedInputs(t *testing.T) {
	t.Parallel()
	akeMaterial := bytes.Repeat([]byte{0x37}, 64)
	oprfSeed := bytes.Repeat([]byte{0x48}, 64)
	if _, err := password.NewOPAQUEServer(serverIdentity, akeMaterial[:32], keyDomain, oprfSeed); err == nil {
		t.Fatal("expected constructor to reject invalid AKE material")
	}
	server, err := password.NewOPAQUEServer(serverIdentity, akeMaterial, keyDomain, oprfSeed)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		run  func() error
	}{
		{"registration request", func() error {
			_, err := server.RegistrationResponse(nil, []byte(credentialID))
			return err
		}},
		{"record", func() error { _, err := server.ParseRecord(nil); return err }},
		{"KE1", func() error { _, err := server.ParseKE1(nil); return err }},
		{"KE2 input", func() error {
			_, _, err := server.GenerateKE2(&password.OPAQUEKE1{}, []byte(credentialID), &password.OPAQUERecord{})
			return err
		}},
		{"KE3", func() error { return server.VerifyKE3(nil, nil) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if err := tt.run(); !errors.Is(err, password.ErrInvalidOPAQUEMessage) {
				t.Fatalf("malformed input error = %v, want ErrInvalidOPAQUEMessage", err)
			}
		})
	}
}
