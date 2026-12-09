# Cryptography modules

Each row is a Go module with its own `go.mod`. Import only what the application uses, under the `github.com/heliantheons/common/` prefix.

| Module path suffix | Responsibility | Example release tag |
| --- | --- | --- |
| `crypto/symmetric` | AES-256-GCM authenticated encryption | `crypto/symmetric/v0.1.0` |
| `crypto/asymmetric` | Ed25519 signing and verification, and RFC 9180 HPKE sealing | `crypto/asymmetric/v0.1.0` |
| `crypto/kdf` | SHA-256 digests and HKDF-SHA512 for high-entropy key material | `crypto/kdf/v0.1.0` |
| `crypto/password` | [Password cryptography](password-crypto.md), currently RFC 9807 OPAQUE server operations | `crypto/password/v0.1.0` |

Only `crypto/password` declares the OPAQUE dependency. The other three modules use the Go standard library and have no dependency on the root module or on each other. Password parameters and wire encoding still belong to the client/application contract; this layout does not change either.

The root `github.com/heliantheons/common/crypto` package remains available for existing consumers, including `common/eventing`. Its implementation is kept unchanged in this stage so the root does not need a dependency on an unreleased module. After the new modules are tagged, migrate callers in their own PRs. In particular, migrate the eventing helpers and their callers together before removing legacy public-key types: matching method names are not enough when a method returns a different module's `Envelope` type. Remove the legacy package only after the migrations are complete. New consumers should use the specific modules.

Tags for nested modules use their full repository-relative directory prefix (`crypto/<module>/vX.Y.Z`), not the root `vX.Y.Z` tag. Create tags only after the change is merged and verified. Verify modules independently with `GOWORK=off`; use a temporary Go workspace to test a cross-repository change before the tags exist. Do not commit a local `replace` or an unreleased dependency to consumer repositories.
