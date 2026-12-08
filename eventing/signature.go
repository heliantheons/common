package eventing

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	cryptoutil "github.com/heliantheons/common/crypto"
)

const (
	// HeaderKeyID Keryx 出站签名密钥标识请求头
	HeaderKeyID = "X-Keryx-Key-Id"
	// HeaderTimestamp Keryx 出站签名 Unix 秒级时间戳请求头
	HeaderTimestamp = "X-Keryx-Timestamp"
	// HeaderSignature Keryx 出站签名（base64url 无填充）请求头
	HeaderSignature = "X-Keryx-Signature"

	// DefaultMaxClockSkew 消费端允许的最大时钟偏移窗口
	DefaultMaxClockSkew = 5 * time.Minute
	// DefaultMaxDeliveryBytes 消费端验签中间件允许读取的最大请求体字节数
	DefaultMaxDeliveryBytes int64 = 256 * 1024

	deliverySignaturePrefix = "keryx-delivery-v1"
)

var (
	// ErrMissingSignature 缺少必需的 Keryx 签名请求头
	ErrMissingSignature = errors.New("eventing: missing keryx signature headers")
	// ErrInvalidTimestamp 时间戳请求头格式非法
	ErrInvalidTimestamp = errors.New("eventing: invalid keryx timestamp")
	// ErrSignatureExpired 请求时间戳超出允许的时钟偏移窗口
	ErrSignatureExpired = errors.New("eventing: keryx signature timestamp outside allowed window")
	// ErrInvalidSignature 请求签名无效或已被篡改
	ErrInvalidSignature = errors.New("eventing: invalid keryx signature")
	// ErrBodyTooLarge 请求体超出允许的最大字节数
	ErrBodyTooLarge = errors.New("eventing: request body exceeds size limit")
)

// VerifyOptions 配置 Keryx 出站投递请求验签选项。
type VerifyOptions struct {
	MaxSkew      time.Duration
	MaxBodyBytes int64
	ExpectedHost string
	Now          func() time.Time
}

// SignRequest 使用指定 Signer 对出站事件投递 HTTP 请求进行规范签名，并写入签名头。
func SignRequest(ctx context.Context, signer cryptoutil.Signer, req *http.Request, body []byte, now time.Time) error {
	if signer == nil {
		return errors.New("eventing: signer is required")
	}
	if req == nil || req.URL == nil {
		return errors.New("eventing: http request and URL are required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ts := strconv.FormatInt(now.UTC().Unix(), 10)
	host := requestHost(req, "")
	msg := canonicalDeliveryMessage(req.Method, host, req.URL.RequestURI(), ts, body)
	sig, err := signer.Sign(ctx, msg)
	if err != nil {
		return fmt.Errorf("eventing: sign delivery request: %w", err)
	}
	req.Header.Set(HeaderKeyID, signer.KeyID())
	req.Header.Set(HeaderTimestamp, ts)
	req.Header.Set(HeaderSignature, cryptoutil.EncodeKey(sig))
	return nil
}

// VerifyRequest 校验 Keryx 投递请求的签名与时间戳防重放窗口。
func VerifyRequest(ctx context.Context, verifier cryptoutil.Verifier, req *http.Request, body []byte, opts VerifyOptions) error {
	if verifier == nil {
		return errors.New("eventing: verifier is required")
	}
	if req == nil || req.URL == nil {
		return errors.New("eventing: http request and URL are required")
	}
	keyID := strings.TrimSpace(req.Header.Get(HeaderKeyID))
	rawTS := strings.TrimSpace(req.Header.Get(HeaderTimestamp))
	rawSig := strings.TrimSpace(req.Header.Get(HeaderSignature))
	if keyID == "" || rawTS == "" || rawSig == "" {
		return ErrMissingSignature
	}

	tsUnix, err := strconv.ParseInt(rawTS, 10, 64)
	if err != nil {
		return ErrInvalidTimestamp
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	maxSkew := opts.MaxSkew
	if maxSkew <= 0 {
		maxSkew = DefaultMaxClockSkew
	}
	delta := nowFn().UTC().Sub(time.Unix(tsUnix, 0).UTC())
	if delta < 0 {
		delta = -delta
	}
	if delta > maxSkew {
		return ErrSignatureExpired
	}

	sigBytes, err := cryptoutil.DecodeKey(rawSig)
	if err != nil {
		return ErrInvalidSignature
	}
	host := requestHost(req, opts.ExpectedHost)
	msg := canonicalDeliveryMessage(req.Method, host, req.URL.RequestURI(), rawTS, body)
	if err := verifier.Verify(ctx, keyID, msg, sigBytes); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSignature, err)
	}
	return nil
}

// VerifyHTTPMiddleware 返回校验 Keryx 出站签名的标准 net/http 中间件。
// 验签通过后将请求体完整回填至 r.Body 供下游解析 CloudEvent。
func VerifyHTTPMiddleware(verifier cryptoutil.Verifier, opts VerifyOptions, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := readBoundedBody(r, opts.MaxBodyBytes)
		if err != nil {
			if errors.Is(err, ErrBodyTooLarge) {
				http.Error(w, "event payload exceeds size limit", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "failed to read request body", http.StatusBadRequest)
			return
		}
		if err := VerifyRequest(r.Context(), verifier, r, body, opts); err != nil {
			http.Error(w, "unauthorized event delivery", http.StatusUnauthorized)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		next.ServeHTTP(w, r)
	})
}

// VerifyGinMiddleware 返回挂载在业务服务 /events 路由组上的 Keryx 出站验签 Gin 中间件。
// 验签通过后将请求体完整回填至 c.Request.Body 供下游读取 CloudEvent。
func VerifyGinMiddleware(verifier cryptoutil.Verifier, opts VerifyOptions) gin.HandlerFunc {
	return func(c *gin.Context) {
		body, err := readBoundedBody(c.Request, opts.MaxBodyBytes)
		if err != nil {
			if errors.Is(err, ErrBodyTooLarge) {
				c.AbortWithStatusJSON(http.StatusRequestEntityTooLarge, gin.H{
					"error": gin.H{
						"code":    "EVENT_PAYLOAD_TOO_LARGE",
						"message": "事件请求体超过大小限制",
					},
				})
				return
			}
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{
				"error": gin.H{
					"code":    "INVALID_EVENT_BODY",
					"message": "读取事件请求体失败",
				},
			})
			return
		}
		if err := VerifyRequest(c.Request.Context(), verifier, c.Request, body, opts); err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error": gin.H{
					"code":    "INVALID_EVENT_SIGNATURE",
					"message": "事件签名校验失败",
				},
			})
			return
		}
		c.Request.Body = io.NopCloser(bytes.NewReader(body))
		c.Request.ContentLength = int64(len(body))
		c.Next()
	}
}

func readBoundedBody(r *http.Request, limit int64) ([]byte, error) {
	if limit <= 0 {
		limit = DefaultMaxDeliveryBytes
	}
	if r == nil || r.Body == nil {
		return nil, nil
	}
	limited := io.LimitReader(r.Body, limit+1)
	body, err := io.ReadAll(limited)
	closeErr := r.Body.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if int64(len(body)) > limit {
		return nil, ErrBodyTooLarge
	}
	return body, nil
}

func requestHost(req *http.Request, override string) string {
	raw := strings.TrimSpace(override)
	if raw == "" {
		raw = strings.TrimSpace(req.Host)
	}
	if raw == "" && req.URL != nil {
		raw = strings.TrimSpace(req.URL.Host)
	}
	isTLS := req.TLS != nil || (req.URL != nil && strings.EqualFold(req.URL.Scheme, "https"))
	return canonicalHost(raw, isTLS)
}

func canonicalHost(raw string, isTLS bool) string {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(trimmed)
	if err != nil {
		return strings.TrimSuffix(trimmed, ".")
	}
	host = strings.TrimSuffix(host, ".")
	if port == "" || (!isTLS && port == "80") || (isTLS && port == "443") {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, port)
}

func canonicalDeliveryMessage(method, host, requestURI, timestamp string, body []byte) []byte {
	sum := sha256.Sum256(body)
	var b strings.Builder
	b.WriteString(deliverySignaturePrefix)
	b.WriteByte('\n')
	b.WriteString(strings.ToUpper(strings.TrimSpace(method)))
	b.WriteByte('\n')
	b.WriteString(host)
	b.WriteByte('\n')
	b.WriteString(requestURI)
	b.WriteByte('\n')
	b.WriteString(timestamp)
	b.WriteByte('\n')
	b.WriteString(hex.EncodeToString(sum[:]))
	return []byte(b.String())
}
