// Package cryptoutil 提供哈希、对称加密、数字签名与密钥交换密封等通用密码学原语。
// 签名/验签与密封/解封均抽象为接口，便于本地密钥实现平滑演进至独立 KMS。
package cryptoutil

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const (
	// AlgEd25519 Ed25519 非对称签名算法标识
	AlgEd25519 = "ed25519"
)

var (
	// ErrInvalidKey 密钥编码、长度或格式非法
	ErrInvalidKey = errors.New("crypto: invalid key")
	// ErrUnknownKeyID 未找到对应的密钥标识
	ErrUnknownKeyID = errors.New("crypto: unknown key id")
	// ErrInvalidSignature 签名格式非法或校验不通过
	ErrInvalidSignature = errors.New("crypto: invalid signature")

	keyIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
)

// Signer 对字节消息生成数字签名，可由本地私钥或未来 KMS 实现。
type Signer interface {
	KeyID() string
	Algorithm() string
	Sign(ctx context.Context, message []byte) ([]byte, error)
}

// Verifier 按密钥标识校验数字签名，可由静态公钥集合、JWKS 或未来 KMS 实现。
type Verifier interface {
	Verify(ctx context.Context, keyID string, message, signature []byte) error
}

// EncodeKey 将原始密钥字节编码为无填充的 base64url 字符串。
func EncodeKey(raw []byte) string {
	return base64.RawURLEncoding.EncodeToString(raw)
}

// DecodeKey 解码 base64url 或标准 base64 编码的密钥字节。
func DecodeKey(encoded string) ([]byte, error) {
	trimmed := strings.TrimSpace(encoded)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: empty key", ErrInvalidKey)
	}
	encodings := []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	}
	for _, enc := range encodings {
		if raw, err := enc.DecodeString(trimmed); err == nil {
			return raw, nil
		}
	}
	return nil, fmt.Errorf("%w: invalid base64 encoding", ErrInvalidKey)
}

// ValidateKeyID 校验密钥标识格式。
func ValidateKeyID(keyID string) error {
	if !keyIDPattern.MatchString(strings.TrimSpace(keyID)) {
		return fmt.Errorf("%w: invalid key id %q", ErrInvalidKey, keyID)
	}
	return nil
}

// ParseKeySpec 解析单条 "kid:encoded_key" 配置。
func ParseKeySpec(spec string) (keyID string, encoded string, err error) {
	trimmed := strings.TrimSpace(spec)
	kid, rawKey, ok := strings.Cut(trimmed, ":")
	if !ok {
		return "", "", fmt.Errorf("%w: key spec must use kid:key format", ErrInvalidKey)
	}
	kid = strings.TrimSpace(kid)
	rawKey = strings.TrimSpace(rawKey)
	if err := ValidateKeyID(kid); err != nil {
		return "", "", err
	}
	if rawKey == "" {
		return "", "", fmt.Errorf("%w: key value for %q is empty", ErrInvalidKey, kid)
	}
	return kid, rawKey, nil
}

// ParseKeyMap 解析逗号分隔的多密钥配置 "kid1:key1,kid2:key2"。
func ParseKeyMap(spec string) (map[string]string, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: key map is empty", ErrInvalidKey)
	}
	parts := strings.Split(trimmed, ",")
	result := make(map[string]string, len(parts))
	for _, part := range parts {
		if strings.TrimSpace(part) == "" {
			return nil, fmt.Errorf("%w: empty entry in key map", ErrInvalidKey)
		}
		kid, rawKey, err := ParseKeySpec(part)
		if err != nil {
			return nil, err
		}
		if _, exists := result[kid]; exists {
			return nil, fmt.Errorf("%w: duplicate key id %q", ErrInvalidKey, kid)
		}
		result[kid] = rawKey
	}
	return result, nil
}

// GenerateEd25519KeyPair 生成一对新的 Ed25519 签名密钥。
func GenerateEd25519KeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: generate ed25519 key pair: %w", err)
	}
	return pub, priv, nil
}

// ParseEd25519PrivateKey 解析编码的 Ed25519 私钥（支持 32 字节 seed 或 64 字节完整私钥）。
func ParseEd25519PrivateKey(encoded string) (ed25519.PrivateKey, error) {
	raw, err := DecodeKey(encoded)
	if err != nil {
		return nil, err
	}
	switch len(raw) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	case ed25519.PrivateKeySize:
		priv := make(ed25519.PrivateKey, ed25519.PrivateKeySize)
		copy(priv, raw)
		return priv, nil
	default:
		return nil, fmt.Errorf("%w: ed25519 private key must be %d or %d bytes, got %d", ErrInvalidKey, ed25519.SeedSize, ed25519.PrivateKeySize, len(raw))
	}
}

// ParseEd25519PublicKey 解析编码的 32 字节 Ed25519 公钥。
func ParseEd25519PublicKey(encoded string) (ed25519.PublicKey, error) {
	raw, err := DecodeKey(encoded)
	if err != nil {
		return nil, err
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: ed25519 public key must be %d bytes, got %d", ErrInvalidKey, ed25519.PublicKeySize, len(raw))
	}
	pub := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(pub, raw)
	return pub, nil
}

// Ed25519Signer 基于本地 Ed25519 私钥的 Signer 实现。
type Ed25519Signer struct {
	keyID      string
	privateKey ed25519.PrivateKey
}

// NewEd25519Signer 使用指定 kid 和本地 Ed25519 私钥构造签名器。
func NewEd25519Signer(keyID string, privateKey ed25519.PrivateKey) (*Ed25519Signer, error) {
	if err := ValidateKeyID(keyID); err != nil {
		return nil, err
	}
	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: ed25519 private key must be %d bytes, got %d", ErrInvalidKey, ed25519.PrivateKeySize, len(privateKey))
	}
	copied := make(ed25519.PrivateKey, ed25519.PrivateKeySize)
	copy(copied, privateKey)
	return &Ed25519Signer{
		keyID:      strings.TrimSpace(keyID),
		privateKey: copied,
	}, nil
}

// KeyID 返回当前签名密钥标识。
func (s *Ed25519Signer) KeyID() string {
	return s.keyID
}

// Algorithm 返回签名算法标识。
func (*Ed25519Signer) Algorithm() string {
	return AlgEd25519
}

// PublicKey 返回对应的 Ed25519 公钥副本。
func (s *Ed25519Signer) PublicKey() ed25519.PublicKey {
	pub, ok := s.privateKey.Public().(ed25519.PublicKey)
	if !ok {
		return nil
	}
	copied := make(ed25519.PublicKey, len(pub))
	copy(copied, pub)
	return copied
}

// Sign 使用本地 Ed25519 私钥对消息签名。
func (s *Ed25519Signer) Sign(ctx context.Context, message []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return ed25519.Sign(s.privateKey, message), nil
}

// Ed25519Verifier 支持多 kid 公钥集合的本地 Ed25519 验签器（便于密钥轮换）。
type Ed25519Verifier struct {
	publicKeys map[string]ed25519.PublicKey
}

// NewEd25519Verifier 从 kid -> 公钥映射构造验签器。
func NewEd25519Verifier(publicKeys map[string]ed25519.PublicKey) (*Ed25519Verifier, error) {
	if len(publicKeys) == 0 {
		return nil, fmt.Errorf("%w: at least one ed25519 public key is required", ErrInvalidKey)
	}
	copied := make(map[string]ed25519.PublicKey, len(publicKeys))
	for kid, pub := range publicKeys {
		if err := ValidateKeyID(kid); err != nil {
			return nil, err
		}
		if len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: ed25519 public key %q must be %d bytes, got %d", ErrInvalidKey, kid, ed25519.PublicKeySize, len(pub))
		}
		keyCopy := make(ed25519.PublicKey, ed25519.PublicKeySize)
		copy(keyCopy, pub)
		copied[strings.TrimSpace(kid)] = keyCopy
	}
	return &Ed25519Verifier{publicKeys: copied}, nil
}

// NewEd25519VerifierFromSpec 从 "kid1:pub1,kid2:pub2" 配置构造验签器。
func NewEd25519VerifierFromSpec(spec string) (*Ed25519Verifier, error) {
	rawMap, err := ParseKeyMap(spec)
	if err != nil {
		return nil, err
	}
	keys := make(map[string]ed25519.PublicKey, len(rawMap))
	for kid, encoded := range rawMap {
		pub, err := ParseEd25519PublicKey(encoded)
		if err != nil {
			return nil, fmt.Errorf("ed25519 public key %q: %w", kid, err)
		}
		keys[kid] = pub
	}
	return NewEd25519Verifier(keys)
}

// Verify 按 keyID 查找公钥并校验 Ed25519 签名。
func (v *Ed25519Verifier) Verify(ctx context.Context, keyID string, message, signature []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	pub, ok := v.publicKeys[strings.TrimSpace(keyID)]
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnknownKeyID, keyID)
	}
	if len(signature) != ed25519.SignatureSize {
		return ErrInvalidSignature
	}
	if !ed25519.Verify(pub, message, signature) {
		return ErrInvalidSignature
	}
	return nil
}
