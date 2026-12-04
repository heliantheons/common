package eventing

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/heliantheon/common/async"
	baseconfig "github.com/heliantheon/common/config"
)

const (
	maxResponseBytes = 8 * 1024
	dialTimeout      = 5 * time.Second
	dialKeepAlive    = 30 * time.Second
)

// Publisher CloudEvents 发布器接口
type Publisher interface {
	// Publish 同步向事件入口发送事件，直到收到 2xx 响应。
	Publish(ctx context.Context, event Event) error
	// PublishAsync 异步向事件入口发送事件，不阻塞调用方。
	PublishAsync(ctx context.Context, event Event)
}

// Option 客户端可选配置
type Option func(*clientOptions)

type clientOptions struct {
	httpClient *http.Client
	pool       *async.Pool
	onError    func(Event, error)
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

// Client CloudEvents v1.0 HTTP 事件发布客户端
type Client struct {
	endpoint   string
	source     string
	timeout    time.Duration
	httpClient *http.Client
	pool       *async.Pool
	onError    func(Event, error)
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

	httpClient := o.httpClient
	if httpClient == nil {
		var err error
		httpClient, err = defaultHTTPClient(timeout)
		if err != nil {
			return nil, err
		}
	}

	return &Client{
		endpoint:   strings.TrimSpace(cfg.Endpoint),
		source:     strings.TrimSpace(cfg.Source),
		timeout:    timeout,
		httpClient: httpClient,
		pool:       o.pool,
		onError:    o.onError,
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
	return c.post(ctx, normalized)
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
		if pubErr := c.post(pubCtx, normalized); pubErr != nil && c.onError != nil {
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
	event.Type = strings.TrimSpace(event.Type)
	if event.Type == "" {
		return Event{}, errors.New("eventing: event type is required")
	}
	event.Source = strings.TrimSpace(event.Source)
	if event.Source == "" {
		event.Source = c.source
	}
	if event.Source == "" {
		return Event{}, errors.New("eventing: event source is required")
	}
	if strings.TrimSpace(event.SpecVersion) == "" {
		event.SpecVersion = SpecVersionV1
	}
	if strings.TrimSpace(event.ID) == "" {
		event.ID = uuid.NewString()
	}
	if strings.TrimSpace(event.Time) == "" {
		event.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if strings.TrimSpace(event.DataContentType) == "" {
		event.DataContentType = ContentTypeJSON
	}
	return event, nil
}

func (c *Client) post(ctx context.Context, event Event) error {
	payload, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("eventing: marshal cloud event: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("eventing: build request: %w", err)
	}
	req.Header.Set("Content-Type", ContentTypeCloudEvents)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("eventing: post cloud event: %w", err)
	}
	defer func() {
		resp.Body.Close()
	}()

	if _, drainErr := io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes)); drainErr != nil {
		return fmt.Errorf("eventing: read response: %w", drainErr)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("eventing: endpoint returned HTTP %d", resp.StatusCode)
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
