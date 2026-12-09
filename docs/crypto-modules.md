# Cryptography modules

Each row is a Go module with its own `go.mod`. Import only what the application uses, under the `github.com/heliantheons/common/` prefix.

| Module path suffix | Responsibility | Example release tag |
| --- | --- | --- |
| `crypto/symmetric` | AES-256-GCM authenticated encryption | `crypto/symmetric/v0.1.0` |
| `crypto/asymmetric` | Ed25519 signing and verification, and RFC 9180 HPKE sealing | `crypto/asymmetric/v0.1.0` |
| `crypto/kdf` | SHA-256 digests and HKDF-SHA512 for high-entropy key material | `crypto/kdf/v0.1.0` |
| `crypto/password` | [Password cryptography](password-crypto.md), currently RFC 9807 OPAQUE server operations | `crypto/password/v0.1.0` |

Only `crypto/password` declares the OPAQUE dependency. The other three modules use the Go standard library and have no dependency on the root module or on each other. Password parameters and wire encoding still belong to the client/application contract; this layout does not change either.

The root `github.com/heliantheons/common/crypto` package is a deprecated compatibility layer that delegates to the tagged modules. `common/eventing` uses the `asymmetric` module directly. Its former `crypto.Envelope`, `crypto.Sealer`, and other public-key types are aliases of the new types, so existing Go callers can upgrade without an atomic source migration. The serialized event and ciphertext formats are unchanged. Remove the deprecated entry point only after known consumers migrate.

Tags for nested modules use their full repository-relative directory prefix (`crypto/<module>/vX.Y.Z`), not the root `vX.Y.Z` tag. Create tags only after the change is merged and verified. Verify modules independently with `GOWORK=off`; use a temporary Go workspace to test a cross-repository change before the tags exist. Do not commit a local `replace` or an unreleased dependency to consumer repositories.
