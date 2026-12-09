# Password cryptography

`github.com/heliantheons/common/crypto/password` groups password-related cryptography without merging incompatible APIs. It currently wraps `bytemare/opaque` for the RFC 9807 OPAQUE-3DH Ristretto255-SHA512 suite. The server takes binary protocol messages and credential identifiers. It does not encode HTTP payloads, look up users, store credentials, or manage authentication sessions.

- Initialize once with `NewOPAQUEServer`. Supply independently derived 64-byte AKE material and OPRF seed, a stable AKE domain tag, and the server identity used by clients. `kdf.HKDFSHA512` can derive these from high-entropy key material with different, non-empty purpose labels. It is not a password KDF. Changing the key material, AKE domain, or server identity invalidates existing records.
- `RegistrationResponse` evaluates the blinded registration request. `ParseRecord` validates the binary registration record before the caller persists it. Use the same stable credential identifier for registration and login.
- Use `ParseKE1` before record lookup, then `GenerateKE2` with the parsed record. The caller may use `FakeRecord` for unavailable credentials, but must reject the corresponding login. A corrupted stored record is a system error, not a reason to generate a fake one.
- `GenerateKE2` returns the wire response and an expected client MAC. Never send the expected MAC to the client. Use a separate encryption key for temporary storage, bind it to the authentication context as AAD, and consume it only once before `VerifyKE3`.

The application owns credential format versioning, client password stretching, key storage, replay protection, authorization, and rate limiting. This server API does not expose a session key.
