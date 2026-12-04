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
	// Publish 同步向 Knative Broker 发送事件，直到收到 2xx 响应。
	Publish(ctx context.Context, event Event) error
	// PublishAsync 异步向 Knative Broker 发送事件，不阻塞调用方。
	PublishAsync(ctx context.Context, event Event)
}

// Option 发布器可选配置
type Option func(*publisherOptions)

type publisherOptions struct {
	httpClient *http.Client
	pool       *async.Pool
	onError    func(Event, error)
}

// WithHTTPClient 注入自定义 HTTP 客户端（用于测试或自定义 TLS/Transport）。
func WithHTTPClient(client *http.Client) Option {
	return func(o *publisherOptions) {
		o.httpClient = client
	}
}

// WithPool 注入协程池以复用异步发布 worker。
func WithPool(pool *async.Pool) Option {
	return func(o *publisherOptions) {
		o.pool = pool
	}
}

// WithErrorHandler 注入异步发布失败回调（如记录日志或上报指标）。
func WithErrorHandler(fn func(Event, error)) Option {
	return func(o *publisherOptions) {
		o.onError = fn
	}
}

// NoopPublisher 空发布器（未配置 Knative Broker 时使用）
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

// HTTPPublisher 基于 HTTP 的 Knative Eventing Broker 发布器
type HTTPPublisher struct {
	brokerURL  string
	source     string
	timeout    time.Duration
	httpClient *http.Client
	pool       *async.Pool
	onError    func(Event, error)
}

// NewPublisher 根据 Config 创建 Knative Broker 发布器（要求配置有效的 BrokerURL）。
func NewPublisher(cfg Config, opts ...Option) (*HTTPPublisher, error) {
	if err := cfg.ValidateRequired(); err != nil {
		return nil, err
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}

	var o publisherOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}

	client := o.httpClient
	if client == nil {
		var err error
		client, err = defaultHTTPClient(timeout)
		if err != nil {
			return nil, err
		}
	}

	return &HTTPPublisher{
		brokerURL:  strings.TrimSpace(cfg.BrokerURL),
		source:     strings.TrimSpace(cfg.Source),
		timeout:    timeout,
		httpClient: client,
		pool:       o.pool,
		onError:    o.onError,
	}, nil
}

// NewFromConfig 从 common/config.Cfg 的 [eventing] 配置段创建发布器。
// 当 eventing.broker-url 为空时返回 NoopPublisher，不影响主链路运行。
func NewFromConfig(c *baseconfig.Cfg, defaultSource string, opts ...Option) (Publisher, error) {
	cfg := LoadConfig(c, defaultSource)
	if !cfg.Enabled() {
		return NewNoopPublisher(), nil
	}
	return NewPublisher(cfg, opts...)
}

// Publish 同步将事件以 CloudEvents v1.0 结构化模式投递至 Knative Broker。
func (p *HTTPPublisher) Publish(ctx context.Context, event Event) error {
	normalized, err := p.normalizeEvent(event)
	if err != nil {
		return err
	}
	return p.post(ctx, normalized)
}

// PublishAsync 异步投递事件，使用 context.WithoutCancel 避免随上游 HTTP 请求结束被取消。
func (p *HTTPPublisher) PublishAsync(ctx context.Context, event Event) {
	normalized, err := p.normalizeEvent(event)
	if err != nil {
		if p.onError != nil {
			p.onError(event, err)
		}
		return
	}

	baseCtx := context.WithoutCancel(ctx)
	run := func() {
		pubCtx, cancel := context.WithTimeout(baseCtx, p.timeout)
		defer cancel()
		if pubErr := p.post(pubCtx, normalized); pubErr != nil && p.onError != nil {
			p.onError(normalized, pubErr)
		}
	}

	if p.pool != nil {
		p.pool.Go(run)
		return
	}
	go run()
}

func (p *HTTPPublisher) normalizeEvent(event Event) (Event, error) {
	event.Type = strings.TrimSpace(event.Type)
	if event.Type == "" {
		return Event{}, errors.New("eventing: event type is required")
	}
	event.Source = strings.TrimSpace(event.Source)
	if event.Source == "" {
		event.Source = p.source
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

func (p *HTTPPublisher) post(ctx context.Context, event Event) error {
	payload, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("eventing: marshal cloud event: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.brokerURL, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("eventing: build broker request: %w", err)
	}
	req.Header.Set("Content-Type", ContentTypeCloudEvents)

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("eventing: post cloud event: %w", err)
	}
	defer func() {
		resp.Body.Close()
	}()

	if _, drainErr := io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes)); drainErr != nil {
		return fmt.Errorf("eventing: read broker response: %w", drainErr)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("eventing: broker returned HTTP %d", resp.StatusCode)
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
