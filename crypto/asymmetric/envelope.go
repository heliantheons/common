package asymmetric

import (
	"context"
	"crypto/hpke"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

var (
	// ErrUnsupportedAlgorithm 信封算法不受支持或不在允许白名单中
	ErrUnsupportedAlgorithm = errors.New("crypto: unsupported algorithm")
	// ErrDecryptFailed 信封解封或认证失败
	ErrDecryptFailed = errors.New("crypto: decrypt failed")
)

// Envelope 自描述非对称加密信封（RFC 9180 HPKE），兼容本地私钥、多算法演进及未来 KMS。
type Envelope struct {
	KEM        uint16 `json:"kem"`
	KDF        uint16 `json:"kdf"`
	AEAD       uint16 `json:"aead"`
	KeyID      string `json:"kid"`
	Enc        string `json:"enc"`
	Ciphertext string `json:"ciphertext"`
}

// Validate 校验信封基础字段完整性。
func (e Envelope) Validate() error {
	if e.KEM == 0 || e.KDF == 0 || e.AEAD == 0 {
		return fmt.Errorf("%w: kem, kdf, and aead identifiers are required", ErrUnsupportedAlgorithm)
	}
	if err := ValidateKeyID(e.KeyID); err != nil {
		return err
	}
	if strings.TrimSpace(e.Enc) == "" {
		return fmt.Errorf("%w: enc is required", ErrDecryptFailed)
	}
	if strings.TrimSpace(e.Ciphertext) == "" {
		return fmt.Errorf("%w: ciphertext is required", ErrDecryptFailed)
	}
	return nil
}

// Sealer 使用接收方公钥对敏感数据做认证密封，可由本地 HPKE 公钥或未来 KMS 实现。
type Sealer interface {
	KeyID() string
	Seal(ctx context.Context, plaintext, aad []byte) (Envelope, error)
}

// Opener 解封 Envelope 并验证附加认证数据，可由本地 HPKE 私钥集合或未来 KMS 实现。
type Opener interface {
	Open(ctx context.Context, env Envelope, aad []byte) ([]byte, error)
}

// HPKEOption 配置 HPKESealer 与 HPKEOpener 的密码套件与上下文参数。
type HPKEOption func(*hpkeOptions)

type hpkeOptions struct {
	kdf          hpke.KDF
	aead         hpke.AEAD
	info         []byte
	allowedKDFs  map[uint16]struct{}
	allowedAEADs map[uint16]struct{}
}

// WithKDF 设置 HPKE 密钥派生算法（默认 HKDF-SHA256）。
// 传入 HPKEOpener 且未显式调用 WithAllowedKDFs 时，自动仅允许该 KDF。
func WithKDF(kdf hpke.KDF) HPKEOption {
	return func(o *hpkeOptions) {
		o.kdf = kdf
	}
}

// WithAEAD 设置 HPKE 对称认证加密算法（默认 AES-256-GCM）。
// 传入 HPKEOpener 且未显式调用 WithAllowedAEADs 时，自动仅允许该 AEAD。
func WithAEAD(aead hpke.AEAD) HPKEOption {
	return func(o *hpkeOptions) {
		o.aead = aead
	}
}

// WithInfo 设置 HPKE 上下文公开信息（用于域隔离，默认空；密封与解封双方必须一致）。
func WithInfo(info []byte) HPKEOption {
	return func(o *hpkeOptions) {
		if len(info) == 0 {
			o.info = nil
			return
		}
		o.info = append([]byte(nil), info...)
	}
}

// WithAllowedKDFs 显式限制 HPKEOpener 允许解封的 KDF 白名单（便于算法轮换与防降级）。
func WithAllowedKDFs(kdfs ...hpke.KDF) HPKEOption {
	return func(o *hpkeOptions) {
		allowed := make(map[uint16]struct{}, len(kdfs))
		for _, k := range kdfs {
			if k != nil {
				allowed[k.ID()] = struct{}{}
			}
		}
		o.allowedKDFs = allowed
	}
}

// WithAllowedAEADs 显式限制 HPKEOpener 允许解封的 AEAD 白名单（便于算法轮换与防降级）。
func WithAllowedAEADs(aeads ...hpke.AEAD) HPKEOption {
	return func(o *hpkeOptions) {
		allowed := make(map[uint16]struct{}, len(aeads))
		for _, a := range aeads {
			if a != nil && a.ID() != hpke.ExportOnly().ID() {
				allowed[a.ID()] = struct{}{}
			}
		}
		o.allowedAEADs = allowed
	}
}

// GenerateHPKEKeyPair 按指定 KEM 生成一对新的 HPKE 密钥对（例如 hpke.DHKEM(ecdh.X25519())）。
func GenerateHPKEKeyPair(kem hpke.KEM) (hpke.PublicKey, hpke.PrivateKey, error) {
	if kem == nil {
		return nil, nil, fmt.Errorf("%w: kem is required", ErrInvalidKey)
	}
	priv, err := kem.GenerateKey()
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: generate hpke key pair: %w", err)
	}
	return priv.PublicKey(), priv, nil
}

// ParseHPKEPublicKey 按指定 KEM 解码 base64 编码的 HPKE 公钥。
func ParseHPKEPublicKey(kem hpke.KEM, encoded string) (hpke.PublicKey, error) {
	if kem == nil {
		return nil, fmt.Errorf("%w: kem is required", ErrInvalidKey)
	}
	raw, err := DecodeKey(encoded)
	if err != nil {
		return nil, err
	}
	pub, err := kem.NewPublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: parse hpke public key: %w", ErrInvalidKey, err)
	}
	return pub, nil
}

// ParseHPKEPrivateKey 按指定 KEM 解码 base64 编码的 HPKE 私钥。
func ParseHPKEPrivateKey(kem hpke.KEM, encoded string) (hpke.PrivateKey, error) {
	if kem == nil {
		return nil, fmt.Errorf("%w: kem is required", ErrInvalidKey)
	}
	raw, err := DecodeKey(encoded)
	if err != nil {
		return nil, err
	}
	priv, err := kem.NewPrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: parse hpke private key: %w", ErrInvalidKey, err)
	}
	return priv, nil
}

// HPKESealer 基于 Go 标准库 crypto/hpke（RFC 9180）的本地非对称密封器。
type HPKESealer struct {
	keyID        string
	recipientPub hpke.PublicKey
	kdf          hpke.KDF
	aead         hpke.AEAD
	info         []byte
}

// NewHPKESealer 使用接收方 kid 与 HPKE 公钥构造密封器。
// 可通过 WithKDF / WithAEAD / WithInfo 自定义套件与域隔离信息（默认 HKDF-SHA256 + AES-256-GCM + 空 info）。
func NewHPKESealer(keyID string, recipientPub hpke.PublicKey, opts ...HPKEOption) (*HPKESealer, error) {
	if err := ValidateKeyID(keyID); err != nil {
		return nil, err
	}
	if recipientPub == nil || recipientPub.KEM() == nil {
		return nil, fmt.Errorf("%w: hpke public key is required", ErrInvalidKey)
	}
	cfg := resolveHPKEOptions(opts)
	kdf := cfg.kdf
	if kdf == nil {
		kdf = hpke.HKDFSHA256()
	}
	aead := cfg.aead
	if aead == nil {
		aead = hpke.AES256GCM()
	}
	if aead.ID() == hpke.ExportOnly().ID() {
		return nil, fmt.Errorf("%w: export-only AEAD cannot seal payloads", ErrUnsupportedAlgorithm)
	}
	return &HPKESealer{
		keyID:        strings.TrimSpace(keyID),
		recipientPub: recipientPub,
		kdf:          kdf,
		aead:         aead,
		info:         cfg.info,
	}, nil
}

// NewHPKESealerFromSpec 从 "kid:base64url_pub" 配置与指定 KEM 构造 HPKE 密封器。
func NewHPKESealerFromSpec(kem hpke.KEM, spec string, opts ...HPKEOption) (*HPKESealer, error) {
	kid, encoded, err := ParseKeySpec(spec)
	if err != nil {
		return nil, err
	}
	pub, err := ParseHPKEPublicKey(kem, encoded)
	if err != nil {
		return nil, fmt.Errorf("hpke public key %q: %w", kid, err)
	}
	return NewHPKESealer(kid, pub, opts...)
}

// KeyID 返回接收方密钥标识。
func (s *HPKESealer) KeyID() string {
	return s.keyID
}

// KEM 返回当前密封器使用的 KEM。
func (s *HPKESealer) KEM() hpke.KEM {
	return s.recipientPub.KEM()
}

// KDF 返回当前密封器使用的 KDF。
func (s *HPKESealer) KDF() hpke.KDF {
	return s.kdf
}

// AEAD 返回当前密封器使用的 AEAD。
func (s *HPKESealer) AEAD() hpke.AEAD {
	return s.aead
}

// Seal 使用 RFC 9180 HPKE 对明文做认证密封，并将信封头与调用方 AAD 一同认证绑定。
func (s *HPKESealer) Seal(ctx context.Context, plaintext, aad []byte) (Envelope, error) {
	if err := ctx.Err(); err != nil {
		return Envelope{}, err
	}
	enc, sender, err := hpke.NewSender(s.recipientPub, s.kdf, s.aead, s.info)
	if err != nil {
		return Envelope{}, fmt.Errorf("crypto: create hpke sender: %w", err)
	}
	kemID := s.recipientPub.KEM().ID()
	kdfID := s.kdf.ID()
	aeadID := s.aead.ID()
	fullAAD := canonicalEnvelopeAAD(kemID, kdfID, aeadID, s.keyID, enc, aad)
	ciphertext, err := sender.Seal(fullAAD, plaintext)
	if err != nil {
		return Envelope{}, fmt.Errorf("crypto: hpke seal: %w", err)
	}
	return Envelope{
		KEM:        kemID,
		KDF:        kdfID,
		AEAD:       aeadID,
		KeyID:      s.keyID,
		Enc:        EncodeKey(enc),
		Ciphertext: EncodeKey(ciphertext),
	}, nil
}

// HPKEOpener 支持多 kid 私钥集合与多算法白名单的本地 HPKE 解封器（便于密钥与套件平滑轮换）。
type HPKEOpener struct {
	privateKeys  map[string]hpke.PrivateKey
	info         []byte
	allowedKDFs  map[uint16]struct{}
	allowedAEADs map[uint16]struct{}
}

// NewHPKEOpener 从 kid -> HPKE 私钥映射构造解封器。
// 未指定允许列表时，默认接受全部 RFC 9180 标准 KDF 与非 ExportOnly 的 AEAD，并按信封字段自动分发。
func NewHPKEOpener(privateKeys map[string]hpke.PrivateKey, opts ...HPKEOption) (*HPKEOpener, error) {
	if len(privateKeys) == 0 {
		return nil, fmt.Errorf("%w: at least one hpke private key is required", ErrInvalidKey)
	}
	copied := make(map[string]hpke.PrivateKey, len(privateKeys))
	for kid, priv := range privateKeys {
		if err := ValidateKeyID(kid); err != nil {
			return nil, err
		}
		if priv == nil || priv.KEM() == nil {
			return nil, fmt.Errorf("%w: hpke private key %q is required", ErrInvalidKey, kid)
		}
		copied[strings.TrimSpace(kid)] = priv
	}

	cfg := resolveHPKEOptions(opts)
	allowedKDFs, allowedAEADs, err := resolveAllowedSuites(cfg)
	if err != nil {
		return nil, err
	}
	return &HPKEOpener{
		privateKeys:  copied,
		info:         cfg.info,
		allowedKDFs:  allowedKDFs,
		allowedAEADs: allowedAEADs,
	}, nil
}

// NewHPKEOpenerFromSpec 从 "kid1:priv1,kid2:priv2" 配置与指定 KEM 构造 HPKE 解封器。
func NewHPKEOpenerFromSpec(kem hpke.KEM, spec string, opts ...HPKEOption) (*HPKEOpener, error) {
	rawMap, err := ParseKeyMap(spec)
	if err != nil {
		return nil, err
	}
	keys := make(map[string]hpke.PrivateKey, len(rawMap))
	for kid, encoded := range rawMap {
		priv, err := ParseHPKEPrivateKey(kem, encoded)
		if err != nil {
			return nil, fmt.Errorf("hpke private key %q: %w", kid, err)
		}
		keys[kid] = priv
	}
	return NewHPKEOpener(keys, opts...)
}

// Open 解封 Envelope 并验证算法白名单、信封头完整性与调用方 AAD。
func (o *HPKEOpener) Open(ctx context.Context, env Envelope, aad []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := env.Validate(); err != nil {
		return nil, err
	}
	priv, ok := o.privateKeys[strings.TrimSpace(env.KeyID)]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnknownKeyID, env.KeyID)
	}
	if env.KEM != priv.KEM().ID() {
		return nil, fmt.Errorf("%w: kem %d does not match key %q", ErrUnsupportedAlgorithm, env.KEM, env.KeyID)
	}
	kdf, aead, err := o.resolveSuite(env)
	if err != nil {
		return nil, err
	}
	encBytes, err := DecodeKey(env.Enc)
	if err != nil {
		return nil, fmt.Errorf("%w: decode enc", ErrDecryptFailed)
	}
	cipherBytes, err := DecodeKey(env.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("%w: decode ciphertext", ErrDecryptFailed)
	}
	recipient, err := hpke.NewRecipient(encBytes, priv, kdf, aead, o.info)
	if err != nil {
		return nil, fmt.Errorf("%w: create hpke recipient", ErrDecryptFailed)
	}
	fullAAD := canonicalEnvelopeAAD(env.KEM, env.KDF, env.AEAD, env.KeyID, encBytes, aad)
	plaintext, err := recipient.Open(fullAAD, cipherBytes)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return plaintext, nil
}

func (o *HPKEOpener) resolveSuite(env Envelope) (hpke.KDF, hpke.AEAD, error) {
	if _, ok := o.allowedKDFs[env.KDF]; !ok {
		return nil, nil, fmt.Errorf("%w: kdf %d is not allowed", ErrUnsupportedAlgorithm, env.KDF)
	}
	if _, ok := o.allowedAEADs[env.AEAD]; !ok {
		return nil, nil, fmt.Errorf("%w: aead %d is not allowed", ErrUnsupportedAlgorithm, env.AEAD)
	}
	kdf, err := hpke.NewKDF(env.KDF)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: kdf %d", ErrUnsupportedAlgorithm, env.KDF)
	}
	aead, err := hpke.NewAEAD(env.AEAD)
	if err != nil || aead.ID() == hpke.ExportOnly().ID() {
		return nil, nil, fmt.Errorf("%w: aead %d", ErrUnsupportedAlgorithm, env.AEAD)
	}
	return kdf, aead, nil
}

func resolveAllowedSuites(cfg hpkeOptions) (map[uint16]struct{}, map[uint16]struct{}, error) {
	allowedKDFs := cfg.allowedKDFs
	if allowedKDFs == nil {
		if cfg.kdf != nil {
			allowedKDFs = map[uint16]struct{}{cfg.kdf.ID(): {}}
		} else {
			allowedKDFs = defaultAllowedKDFs()
		}
	}
	if len(allowedKDFs) == 0 {
		return nil, nil, fmt.Errorf("%w: at least one allowed KDF is required", ErrUnsupportedAlgorithm)
	}

	allowedAEADs := cfg.allowedAEADs
	if allowedAEADs == nil {
		if cfg.aead != nil {
			if cfg.aead.ID() == hpke.ExportOnly().ID() {
				return nil, nil, fmt.Errorf("%w: export-only AEAD cannot open payloads", ErrUnsupportedAlgorithm)
			}
			allowedAEADs = map[uint16]struct{}{cfg.aead.ID(): {}}
		} else {
			allowedAEADs = defaultAllowedAEADs()
		}
	}
	if len(allowedAEADs) == 0 {
		return nil, nil, fmt.Errorf("%w: at least one allowed AEAD is required", ErrUnsupportedAlgorithm)
	}
	return allowedKDFs, allowedAEADs, nil
}

func resolveHPKEOptions(opts []HPKEOption) hpkeOptions {
	var resolved hpkeOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&resolved)
		}
	}
	return resolved
}

func defaultAllowedKDFs() map[uint16]struct{} {
	return map[uint16]struct{}{
		hpke.HKDFSHA256().ID(): {},
		hpke.HKDFSHA384().ID(): {},
		hpke.HKDFSHA512().ID(): {},
		hpke.SHAKE128().ID():   {},
		hpke.SHAKE256().ID():   {},
	}
}

func defaultAllowedAEADs() map[uint16]struct{} {
	return map[uint16]struct{}{
		hpke.AES128GCM().ID():        {},
		hpke.AES256GCM().ID():        {},
		hpke.ChaCha20Poly1305().ID(): {},
	}
}

func canonicalEnvelopeAAD(kemID, kdfID, aeadID uint16, keyID string, encBytes, callerAAD []byte) []byte {
	total := 6 + 3*4 + len(keyID) + len(encBytes) + len(callerAAD)
	buf := make([]byte, 0, total)
	buf = binary.BigEndian.AppendUint16(buf, kemID)
	buf = binary.BigEndian.AppendUint16(buf, kdfID)
	buf = binary.BigEndian.AppendUint16(buf, aeadID)
	buf = appendLenPrefixed(buf, []byte(keyID))
	buf = appendLenPrefixed(buf, encBytes)
	buf = appendLenPrefixed(buf, callerAAD)
	return buf
}

func appendLenPrefixed(dst, item []byte) []byte {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(item)))
	dst = append(dst, lenBuf[:]...)
	return append(dst, item...)
}
