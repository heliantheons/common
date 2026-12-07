package eventing

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	cloudevents "github.com/cloudevents/sdk-go/v2"
	cehttp "github.com/cloudevents/sdk-go/v2/protocol/http"
	"github.com/google/uuid"

	"github.com/heliantheons/common/async"
	baseconfig "github.com/heliantheons/common/config"
)

const (
	dialTimeout   = 5 * time.Second
	dialKeepAlive = 30 * time.Second
)

// Publisher CloudEvents 发布器接口
type Publisher interface {
	// Publish 同步向事件入口发送事件，直到收到 2xx ACK 响应。
	Publish(ctx context.Context, event Event) error
	// PublishAsync 异步向事件入口发送事件，不阻塞调用方。
	PublishAsync(ctx context.Context, event Event)
}

// TokenProvider 动态获取发送事件所需的 Bearer 访问令牌（例如 Aegis SAT）。
type TokenProvider func(ctx context.Context) (string, error)

// Option 客户端可选配置
type Option func(*clientOptions)

type clientOptions struct {
	httpClient    *http.Client
	pool          *async.Pool
	onError       func(Event, error)
	tokenProvider TokenProvider
}

// WithHTTPClient 注入自定义 HTTP 客户端（用于测试或自定义 TLS/Transport）。
func WithHTTPClient(client *http.Client) Option {
	return func(o *clientOptions) {
		o.httpClient = client
	}
}

// WithPool 注入协程池以复用异步发布 worker。
func WithPool(pool *async.Pool) Option {
	return func(o *clientOptions) {
		o.pool = pool
	}
}

// WithErrorHandler 注入异步发布失败回调（如记录日志或上报指标）。
func WithErrorHandler(fn func(Event, error)) Option {
	return func(o *clientOptions) {
		o.onError = fn
	}
}

// WithTokenProvider 注入 Bearer 访问令牌提供器，每次请求自动附带 Authorization 头。
func WithTokenProvider(fn TokenProvider) Option {
	return func(o *clientOptions) {
		o.tokenProvider = fn
	}
}

// NoopPublisher 空发布器（未配置事件入口时使用）
type NoopPublisher struct{}

// NewNoopPublisher 创建空发布器。
func NewNoopPublisher() *NoopPublisher {
	return &NoopPublisher{}
}

// Publish 空实现，直接返回 nil。
func (*NoopPublisher) Publish(context.Context, Event) error {
	return nil
}

// PublishAsync 空实现，不做任何操作。
func (*NoopPublisher) PublishAsync(context.Context, Event) {}

// Client 基于官方 CloudEvents Go SDK v2 的事件发布客户端
type Client struct {
	source   string
	timeout  time.Duration
	ceClient cloudevents.Client
	pool     *async.Pool
	onError  func(Event, error)
}

// New 根据 Config 创建事件发布客户端（要求配置有效的 Endpoint）。
func New(cfg Config, opts ...Option) (*Client, error) {
	if err := cfg.ValidateRequired(); err != nil {
		return nil, err
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}

	var o clientOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}

	var httpClient *http.Client
	if o.httpClient != nil {
		copied := *o.httpClient
		httpClient = &copied
	} else {
		var err error
		httpClient, err = defaultHTTPClient(timeout)
		if err != nil {
			return nil, err
		}
	}
	if o.tokenProvider != nil {
		base := httpClient.Transport
		if base == nil {
			base = http.DefaultTransport
		}
		httpClient.Transport = &bearerRoundTripper{
			base:     base,
			provider: o.tokenProvider,
		}
	}
	protocol, err := cehttp.New(
		cehttp.WithTarget(strings.TrimSpace(cfg.Endpoint)),
		cehttp.WithClient(*httpClient),
	)
	if err != nil {
		return nil, fmt.Errorf("eventing: create cloudevents HTTP protocol: %w", err)
	}
	ceClient, err := cloudevents.NewClient(protocol)
	if err != nil {
		return nil, fmt.Errorf("eventing: create cloudevents client: %w", err)
	}

	return &Client{
		source:   strings.TrimSpace(cfg.Source),
		timeout:  timeout,
		ceClient: ceClient,
		pool:     o.pool,
		onError:  o.onError,
	}, nil
}

// NewFromConfig 从 common/config.Cfg 的 [eventing] 配置段创建发布器。
// 当 eventing.endpoint 为空时返回 NoopPublisher，不影响主链路运行。
func NewFromConfig(c *baseconfig.Cfg, defaultSource string, opts ...Option) (Publisher, error) {
	cfg := LoadConfig(c, defaultSource)
	if !cfg.Enabled() {
		return NewNoopPublisher(), nil
	}
	return New(cfg, opts...)
}

// Publish 同步将事件以 CloudEvents v1.0 结构化模式发送至目标入口。
func (c *Client) Publish(ctx context.Context, event Event) error {
	normalized, err := c.normalizeEvent(event)
	if err != nil {
		return err
	}
	return c.send(ctx, normalized)
}

// PublishAsync 异步发送事件，使用 context.WithoutCancel 避免随上游 HTTP 请求结束被取消。
func (c *Client) PublishAsync(ctx context.Context, event Event) {
	normalized, err := c.normalizeEvent(event)
	if err != nil {
		if c.onError != nil {
			c.onError(event, err)
		}
		return
	}

	baseCtx := context.WithoutCancel(ctx)
	run := func() {
		pubCtx, cancel := context.WithTimeout(baseCtx, c.timeout)
		defer cancel()
		if pubErr := c.send(pubCtx, normalized); pubErr != nil && c.onError != nil {
			c.onError(normalized, pubErr)
		}
	}

	if c.pool != nil {
		c.pool.Go(run)
		return
	}
	go run()
}

func (c *Client) normalizeEvent(event Event) (Event, error) {
	if event.Context == nil {
		return Event{}, errors.New("eventing: event type is required")
	}
	ev := event.Clone()
	if strings.TrimSpace(ev.SpecVersion()) == "" {
		ev.SetSpecVersion(SpecVersionV1)
	}
	eventType := strings.TrimSpace(ev.Type())
	if eventType == "" {
		return Event{}, errors.New("eventing: event type is required")
	}
	ev.SetType(eventType)

	source := strings.TrimSpace(ev.Source())
	if source == "" {
		source = c.source
	}
	if source == "" {
		return Event{}, errors.New("eventing: event source is required")
	}
	ev.SetSource(source)

	if strings.TrimSpace(ev.ID()) == "" {
		ev.SetID(uuid.NewString())
	}
	if ev.Time().IsZero() {
		ev.SetTime(time.Now().UTC())
	}
	if err := ev.Validate(); err != nil {
		return Event{}, fmt.Errorf("eventing: invalid cloud event: %w", err)
	}
	return ev, nil
}

func (c *Client) send(ctx context.Context, event Event) error {
	result := c.ceClient.Send(cloudevents.WithEncodingStructured(ctx), event)
	if !cloudevents.IsACK(result) {
		return fmt.Errorf("eventing: send cloud event: %w", result)
	}
	return nil
}

func defaultHTTPClient(timeout time.Duration) (*http.Client, error) {
	baseTransport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, errors.New("eventing: default HTTP transport has an unexpected type")
	}
	transport := baseTransport.Clone()
	transport.DialContext = (&net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: dialKeepAlive,
	}).DialContext
	transport.ResponseHeaderTimeout = timeout
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("eventing: redirects are not allowed")
		},
	}, nil
}

type bearerRoundTripper struct {
	base     http.RoundTripper
	provider TokenProvider
}

func (t *bearerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	token, err := t.provider(req.Context())
	if err != nil {
		return nil, fmt.Errorf("eventing: acquire auth token: %w", err)
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, errors.New("eventing: auth token is empty")
	}
	cloned := req.Clone(req.Context())
	cloned.Header.Set("Authorization", "Bearer "+token)
	return t.base.RoundTrip(cloned)
}
