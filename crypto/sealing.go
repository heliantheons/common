package cryptoutil

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

const (
	// AlgX25519AES256GCM X25519 ECDH + HKDF-SHA256 + AES-256-GCM 混合加密密封算法标识
	AlgX25519AES256GCM = "x25519-hkdf-sha256-aes256gcm"

	x25519KeySize = 32
)

var (
	// ErrUnsupportedAlgorithm 密文信封算法不受支持
	ErrUnsupportedAlgorithm = errors.New("crypto: unsupported algorithm")
	// ErrDecryptFailed 密文解封或认证失败
	ErrDecryptFailed = errors.New("crypto: decrypt failed")
)

// SealedBox 自描述非对称密封信封，兼容本地私钥及未来 KMS 解封与密钥轮换。
type SealedBox struct {
	Algorithm  string `json:"alg"`
	KeyID      string `json:"kid"`
	Ephemeral  string `json:"epk"`
	Ciphertext string `json:"ciphertext"`
}

// Validate 校验信封基础字段完整性。
func (b SealedBox) Validate() error {
	if strings.TrimSpace(b.Algorithm) == "" {
		return fmt.Errorf("%w: algorithm is required", ErrUnsupportedAlgorithm)
	}
	if err := ValidateKeyID(b.KeyID); err != nil {
		return err
	}
	if strings.TrimSpace(b.Ephemeral) == "" {
		return fmt.Errorf("%w: ephemeral key is required", ErrDecryptFailed)
	}
	if strings.TrimSpace(b.Ciphertext) == "" {
		return fmt.Errorf("%w: ciphertext is required", ErrDecryptFailed)
	}
	return nil
}

// Sealer 使用接收方公钥对敏感数据做认证密封，可由本地公钥或未来 KMS 实现。
type Sealer interface {
	KeyID() string
	Algorithm() string
	Seal(ctx context.Context, plaintext, aad []byte) (SealedBox, error)
}

// Opener 解封 SealedBox 并验证附加认证数据，可由本地私钥集合或未来 KMS 实现。
type Opener interface {
	Open(ctx context.Context, box SealedBox, aad []byte) ([]byte, error)
}

// GenerateX25519KeyPair 生成一对新的 X25519 密钥交换密钥对。
func GenerateX25519KeyPair() (*ecdh.PublicKey, *ecdh.PrivateKey, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: generate x25519 key pair: %w", err)
	}
	return priv.PublicKey(), priv, nil
}

// ParseX25519PublicKey 解析编码的 32 字节 X25519 公钥。
func ParseX25519PublicKey(encoded string) (*ecdh.PublicKey, error) {
	raw, err := DecodeKey(encoded)
	if err != nil {
		return nil, err
	}
	if len(raw) != x25519KeySize {
		return nil, fmt.Errorf("%w: x25519 public key must be %d bytes, got %d", ErrInvalidKey, x25519KeySize, len(raw))
	}
	pub, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: parse x25519 public key: %w", ErrInvalidKey, err)
	}
	return pub, nil
}

// ParseX25519PrivateKey 解析编码的 32 字节 X25519 私钥。
func ParseX25519PrivateKey(encoded string) (*ecdh.PrivateKey, error) {
	raw, err := DecodeKey(encoded)
	if err != nil {
		return nil, err
	}
	if len(raw) != x25519KeySize {
		return nil, fmt.Errorf("%w: x25519 private key must be %d bytes, got %d", ErrInvalidKey, x25519KeySize, len(raw))
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: parse x25519 private key: %w", ErrInvalidKey, err)
	}
	return priv, nil
}

// X25519Option 配置 X25519 密封器与解封器的可选参数。
type X25519Option func(*x25519Options)

type x25519Options struct {
	domain string
}

// WithDomain 设置 HKDF 密钥派生的自定义域隔离标签（可选）。
// 未设置时仅绑定算法与 kid；设置后密封方与解封方必须传入相同值。
func WithDomain(domain string) X25519Option {
	return func(o *x25519Options) {
		o.domain = strings.TrimSpace(domain)
	}
}

// X25519Sealer 基于 X25519 + HKDF-SHA256 + AES-256-GCM 的本地密封器。
type X25519Sealer struct {
	keyID        string
	recipientPub *ecdh.PublicKey
	domain       string
}

// NewX25519Sealer 使用接收方 kid 与 X25519 公钥构造密封器。
func NewX25519Sealer(keyID string, recipientPub *ecdh.PublicKey, opts ...X25519Option) (*X25519Sealer, error) {
	if err := ValidateKeyID(keyID); err != nil {
		return nil, err
	}
	if recipientPub == nil || recipientPub.Curve() != ecdh.X25519() {
		return nil, fmt.Errorf("%w: x25519 public key is required", ErrInvalidKey)
	}
	pubCopy, err := ecdh.X25519().NewPublicKey(recipientPub.Bytes())
	if err != nil {
		return nil, fmt.Errorf("%w: copy x25519 public key: %w", ErrInvalidKey, err)
	}
	cfg := resolveX25519Options(opts)
	return &X25519Sealer{
		keyID:        strings.TrimSpace(keyID),
		recipientPub: pubCopy,
		domain:       cfg.domain,
	}, nil
}

// NewX25519SealerFromSpec 从 "kid:base64url_pub" 配置构造密封器。
func NewX25519SealerFromSpec(spec string, opts ...X25519Option) (*X25519Sealer, error) {
	kid, encoded, err := ParseKeySpec(spec)
	if err != nil {
		return nil, err
	}
	pub, err := ParseX25519PublicKey(encoded)
	if err != nil {
		return nil, fmt.Errorf("x25519 public key %q: %w", kid, err)
	}
	return NewX25519Sealer(kid, pub, opts...)
}

// KeyID 返回接收方密钥标识。
func (s *X25519Sealer) KeyID() string {
	return s.keyID
}

// Algorithm 返回密封算法标识。
func (*X25519Sealer) Algorithm() string {
	return AlgX25519AES256GCM
}

// Seal 使用一次性 X25519 密钥交换派生 AES-256-GCM 密钥并认证密封明文。
func (s *X25519Sealer) Seal(ctx context.Context, plaintext, aad []byte) (SealedBox, error) {
	if err := ctx.Err(); err != nil {
		return SealedBox{}, err
	}
	ephemeralPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return SealedBox{}, fmt.Errorf("crypto: generate ephemeral x25519 key: %w", err)
	}
	sharedSecret, err := ephemeralPriv.ECDH(s.recipientPub)
	if err != nil {
		return SealedBox{}, fmt.Errorf("crypto: x25519 ecdh: %w", err)
	}
	epkBytes := ephemeralPriv.PublicKey().Bytes()
	dataKey, err := deriveSealedBoxKey(sharedSecret, epkBytes, s.recipientPub.Bytes(), s.domain, AlgX25519AES256GCM, s.keyID)
	if err != nil {
		return SealedBox{}, err
	}
	gcm, err := newAES256GCM(dataKey)
	if err != nil {
		return SealedBox{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return SealedBox{}, fmt.Errorf("crypto: generate nonce: %w", err)
	}
	fullAAD := canonicalSealedAAD(AlgX25519AES256GCM, s.keyID, epkBytes, aad)
	sealed := gcm.Seal(nonce, nonce, plaintext, fullAAD)
	return SealedBox{
		Algorithm:  AlgX25519AES256GCM,
		KeyID:      s.keyID,
		Ephemeral:  EncodeKey(epkBytes),
		Ciphertext: EncodeKey(sealed),
	}, nil
}

// X25519Opener 支持多 kid 私钥集合的本地解封器（便于密钥轮换）。
type X25519Opener struct {
	privateKeys map[string]*ecdh.PrivateKey
	domain      string
}

// NewX25519Opener 从 kid -> X25519 私钥映射构造解封器。
func NewX25519Opener(privateKeys map[string]*ecdh.PrivateKey, opts ...X25519Option) (*X25519Opener, error) {
	if len(privateKeys) == 0 {
		return nil, fmt.Errorf("%w: at least one x25519 private key is required", ErrInvalidKey)
	}
	copied := make(map[string]*ecdh.PrivateKey, len(privateKeys))
	for kid, priv := range privateKeys {
		if err := ValidateKeyID(kid); err != nil {
			return nil, err
		}
		if priv == nil || priv.Curve() != ecdh.X25519() {
			return nil, fmt.Errorf("%w: x25519 private key %q is required", ErrInvalidKey, kid)
		}
		privCopy, err := ecdh.X25519().NewPrivateKey(priv.Bytes())
		if err != nil {
			return nil, fmt.Errorf("%w: copy x25519 private key %q: %w", ErrInvalidKey, kid, err)
		}
		copied[strings.TrimSpace(kid)] = privCopy
	}
	cfg := resolveX25519Options(opts)
	return &X25519Opener{
		privateKeys: copied,
		domain:      cfg.domain,
	}, nil
}

// NewX25519OpenerFromSpec 从 "kid1:priv1,kid2:priv2" 配置构造解封器。
func NewX25519OpenerFromSpec(spec string, opts ...X25519Option) (*X25519Opener, error) {
	rawMap, err := ParseKeyMap(spec)
	if err != nil {
		return nil, err
	}
	keys := make(map[string]*ecdh.PrivateKey, len(rawMap))
	for kid, encoded := range rawMap {
		priv, err := ParseX25519PrivateKey(encoded)
		if err != nil {
			return nil, fmt.Errorf("x25519 private key %q: %w", kid, err)
		}
		keys[kid] = priv
	}
	return NewX25519Opener(keys, opts...)
}

// Open 解封 SealedBox 并验证信封元数据与调用方 AAD。
func (o *X25519Opener) Open(ctx context.Context, box SealedBox, aad []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := box.Validate(); err != nil {
		return nil, err
	}
	if box.Algorithm != AlgX25519AES256GCM {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedAlgorithm, box.Algorithm)
	}
	priv, ok := o.privateKeys[strings.TrimSpace(box.KeyID)]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnknownKeyID, box.KeyID)
	}
	epk, err := ParseX25519PublicKey(box.Ephemeral)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ephemeral key", ErrDecryptFailed)
	}
	rawCipher, err := DecodeKey(box.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("%w: decode ciphertext", ErrDecryptFailed)
	}
	sharedSecret, err := priv.ECDH(epk)
	if err != nil {
		return nil, fmt.Errorf("%w: ecdh failed", ErrDecryptFailed)
	}
	dataKey, err := deriveSealedBoxKey(sharedSecret, epk.Bytes(), priv.PublicKey().Bytes(), o.domain, box.Algorithm, box.KeyID)
	if err != nil {
		return nil, err
	}
	gcm, err := newAES256GCM(dataKey)
	if err != nil {
		return nil, err
	}
	nonceSize := gcm.NonceSize()
	if len(rawCipher) < nonceSize+gcm.Overhead() {
		return nil, fmt.Errorf("%w: ciphertext too short", ErrDecryptFailed)
	}
	fullAAD := canonicalSealedAAD(box.Algorithm, box.KeyID, epk.Bytes(), aad)
	plaintext, err := gcm.Open(nil, rawCipher[:nonceSize], rawCipher[nonceSize:], fullAAD)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return plaintext, nil
}

func deriveSealedBoxKey(sharedSecret, epkBytes, recipientPubBytes []byte, domain, alg, keyID string) ([]byte, error) {
	salt := make([]byte, 0, len(epkBytes)+len(recipientPubBytes))
	salt = append(salt, epkBytes...)
	salt = append(salt, recipientPubBytes...)
	info := alg + ":" + keyID
	if domain != "" {
		info = domain + ":" + info
	}
	return hkdf.Key(sha256.New, sharedSecret, salt, info, 32)
}

func newAES256GCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: create aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto: create gcm: %w", err)
	}
	return gcm, nil
}

func canonicalSealedAAD(alg, keyID string, epkBytes, callerAAD []byte) []byte {
	total := 4*4 + len(alg) + len(keyID) + len(epkBytes) + len(callerAAD)
	buf := make([]byte, 0, total)
	buf = appendLenPrefixed(buf, []byte(alg))
	buf = appendLenPrefixed(buf, []byte(keyID))
	buf = appendLenPrefixed(buf, epkBytes)
	buf = appendLenPrefixed(buf, callerAAD)
	return buf
}

func appendLenPrefixed(dst, item []byte) []byte {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(item)))
	dst = append(dst, lenBuf[:]...)
	return append(dst, item...)
}

func resolveX25519Options(opts []X25519Option) x25519Options {
	var resolved x25519Options
	for _, opt := range opts {
		if opt != nil {
			opt(&resolved)
		}
	}
	return resolved
}
