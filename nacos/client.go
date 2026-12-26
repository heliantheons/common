// Package nacos wraps the official Nacos Go SDK v2 for pulling and live-watching
// service configuration from a cluster-internal r-nacos / Nacos 2.x server.
package nacos

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nacos-group/nacos-sdk-go/v2/clients"
	"github.com/nacos-group/nacos-sdk-go/v2/clients/config_client"
	"github.com/nacos-group/nacos-sdk-go/v2/common/constant"
	"github.com/nacos-group/nacos-sdk-go/v2/vo"
)

const (
	// DefaultGroup is the canonical Nacos configuration group.
	DefaultGroup = "DEFAULT_GROUP"
	// DefaultFormat is the default configuration serialization format.
	DefaultFormat = "toml"
	// DefaultHTTPPort is the standard Nacos HTTP OpenAPI port.
	DefaultHTTPPort uint64 = 8848
	// DefaultGRPCPortOffset is the standard Nacos 2.x gRPC offset from the HTTP port.
	DefaultGRPCPortOffset uint64 = 1000
	// DefaultTimeout is the default Nacos SDK request timeout.
	DefaultTimeout = 5 * time.Second
)

// Config configures a Nacos 2.x / r-nacos configuration client.
type Config struct {
	// ServerAddr is a comma-separated list of Nacos server addresses
	// (e.g. "rnacos.rnacos.svc.cluster.local:8848" or "http://rnacos.rnacos.svc.cluster.local:8848").
	ServerAddr string
	// GRPCPort optionally overrides the default HTTP+1000 gRPC port.
	GRPCPort uint64
	// NamespaceID identifies the target namespace ("public" and "" map to the default namespace).
	NamespaceID string
	// Group is the default Nacos config group (defaults to DEFAULT_GROUP).
	Group string
	// DataID is the default Nacos config data ID (e.g. "chaos.toml").
	DataID string
	// Format is the config format ("toml", "yaml", "json"); inferred from DataID when empty.
	Format string
	// Username and Password authenticate against Nacos OpenAPI when auth is enabled.
	Username string
	Password string
	// Timeout controls SDK request timeouts (defaults to 5s).
	Timeout time.Duration
	// CacheDir and LogDir default under os.TempDir() so read-only container filesystems work out of the box.
	CacheDir string
	LogDir   string
	// LogLevel sets the Nacos SDK log level (defaults to "warn").
	LogLevel string
	// LoadCacheAtStart enables reading local disk snapshots on startup (disabled by default for ephemeral pods).
	LoadCacheAtStart bool
}

type watchTarget struct {
	dataID string
	group  string
}

// Client wraps an official Nacos v2 config_client.IConfigClient with safe defaults,
// structured logging, and context-aware listener cleanup.
type Client struct {
	sdk     config_client.IConfigClient
	cfg     Config
	logger  *slog.Logger
	mu      sync.Mutex
	watches []watchTarget
	closed  bool
}

// New constructs a Client backed by the official github.com/nacos-group/nacos-sdk-go/v2 SDK.
func New(cfg Config, logger *slog.Logger) (*Client, error) {
	normalized, serverConfigs, clientConfig, err := buildSDKParams(cfg)
	if err != nil {
		return nil, err
	}

	sdkClient, err := clients.NewConfigClient(vo.NacosClientParam{
		ClientConfig:  &clientConfig,
		ServerConfigs: serverConfigs,
	})
	if err != nil {
		return nil, fmt.Errorf("nacos: create config client: %w", err)
	}

	return newWithSDKClient(normalized, sdkClient, logger), nil
}

// Format returns the normalized configuration format for the client's default DataID.
func (c *Client) Format() string {
	return c.cfg.Format
}

// DataID returns the configured default DataID.
func (c *Client) DataID() string {
	return c.cfg.DataID
}

// Group returns the configured default Group.
func (c *Client) Group() string {
	return c.cfg.Group
}

// GetConfig fetches the current configuration payload from Nacos.
// Empty dataID or group falls back to the client defaults.
func (c *Client) GetConfig(dataID, group string) (string, error) {
	did, grp, err := c.resolveKey(dataID, group)
	if err != nil {
		return "", err
	}
	content, err := c.sdk.GetConfig(vo.ConfigParam{
		DataId: did,
		Group:  grp,
	})
	if err != nil {
		return "", fmt.Errorf("nacos: get config %s/%s: %w", grp, did, err)
	}
	return content, nil
}

// Watch subscribes to live configuration updates via Nacos 2.x gRPC push.
// The subscription is automatically canceled when ctx ends or Close is called.
func (c *Client) Watch(ctx context.Context, dataID, group string, onChange func(content string)) error {
	if onChange == nil {
		return errors.New("nacos: onChange callback is required")
	}
	did, grp, err := c.resolveKey(dataID, group)
	if err != nil {
		return err
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return errors.New("nacos: client is closed")
	}
	c.mu.Unlock()

	err = c.sdk.ListenConfig(vo.ConfigParam{
		DataId: did,
		Group:  grp,
		OnChange: func(namespace, changedGroup, changedDataID, data string) {
			c.logger.Info("nacos config update received",
				"namespace_id", namespace,
				"group", changedGroup,
				"data_id", changedDataID,
				"content_bytes", len(data),
			)
			onChange(data)
		},
	})
	if err != nil {
		return fmt.Errorf("nacos: listen config %s/%s: %w", grp, did, err)
	}

	target := watchTarget{dataID: did, group: grp}
	c.mu.Lock()
	c.watches = append(c.watches, target)
	c.mu.Unlock()

	if ctx != nil && ctx.Done() != nil {
		go func() {
			<-ctx.Done()
			c.cancelWatch(target)
		}()
	}
	return nil
}

// Bind performs an initial fetch of the default DataID/Group, applies any non-empty
// payload through apply, and starts watching for live updates.
func (c *Client) Bind(ctx context.Context, apply func(format string, content []byte) error) error {
	if apply == nil {
		return errors.New("nacos: apply callback is required")
	}

	var initialErr error
	content, err := c.GetConfig("", "")
	if err != nil {
		initialErr = err
		c.logger.Warn("nacos initial config fetch failed",
			"namespace_id", c.cfg.NamespaceID,
			"group", c.cfg.Group,
			"data_id", c.cfg.DataID,
			"error", err,
		)
	} else if strings.TrimSpace(content) != "" {
		if applyErr := apply(c.cfg.Format, []byte(content)); applyErr != nil {
			return fmt.Errorf("nacos: apply initial config %s/%s: %w", c.cfg.Group, c.cfg.DataID, applyErr)
		}
		c.logger.Info("nacos initial config loaded",
			"namespace_id", c.cfg.NamespaceID,
			"group", c.cfg.Group,
			"data_id", c.cfg.DataID,
			"format", c.cfg.Format,
			"content_bytes", len(content),
		)
	} else {
		c.logger.Info("nacos config is currently empty, waiting for updates",
			"namespace_id", c.cfg.NamespaceID,
			"group", c.cfg.Group,
			"data_id", c.cfg.DataID,
		)
	}

	if watchErr := c.Watch(ctx, "", "", func(updated string) {
		if strings.TrimSpace(updated) == "" {
			return
		}
		if applyErr := apply(c.cfg.Format, []byte(updated)); applyErr != nil {
			c.logger.Error("nacos config hot-reload failed",
				"namespace_id", c.cfg.NamespaceID,
				"group", c.cfg.Group,
				"data_id", c.cfg.DataID,
				"error", applyErr,
			)
		}
	}); watchErr != nil {
		return errors.Join(initialErr, watchErr)
	}

	return initialErr
}

// Close cancels all active listeners and closes the underlying Nacos SDK client.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	targets := append([]watchTarget(nil), c.watches...)
	c.watches = nil
	c.mu.Unlock()

	var errs []error
	for _, target := range targets {
		if err := c.sdk.CancelListenConfig(vo.ConfigParam{
			DataId: target.dataID,
			Group:  target.group,
		}); err != nil {
			errs = append(errs, err)
		}
	}
	c.sdk.CloseClient()
	return errors.Join(errs...)
}

func newWithSDKClient(cfg Config, sdkClient config_client.IConfigClient, logger *slog.Logger) *Client {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &Client{
		sdk:    sdkClient,
		cfg:    cfg,
		logger: logger,
	}
}

func (c *Client) resolveKey(dataID, group string) (string, string, error) {
	did := strings.TrimSpace(dataID)
	if did == "" {
		did = c.cfg.DataID
	}
	if did == "" {
		return "", "", errors.New("nacos: data_id is required")
	}
	grp := strings.TrimSpace(group)
	if grp == "" {
		grp = c.cfg.Group
	}
	if grp == "" {
		grp = DefaultGroup
	}
	return did, grp, nil
}

func (c *Client) cancelWatch(target watchTarget) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	filtered := c.watches[:0]
	found := false
	for _, item := range c.watches {
		if !found && item == target {
			found = true
			continue
		}
		filtered = append(filtered, item)
	}
	c.watches = filtered
	c.mu.Unlock()

	if !found {
		return
	}
	if err := c.sdk.CancelListenConfig(vo.ConfigParam{
		DataId: target.dataID,
		Group:  target.group,
	}); err != nil {
		c.logger.Warn("nacos cancel listen config failed",
			"group", target.group,
			"data_id", target.dataID,
			"error", err,
		)
	}
}

func buildSDKParams(cfg Config) (Config, []constant.ServerConfig, constant.ClientConfig, error) {
	serverConfigs, err := parseServerConfigs(cfg.ServerAddr, cfg.GRPCPort)
	if err != nil {
		return Config{}, nil, constant.ClientConfig{}, err
	}

	normalized := cfg
	normalized.NamespaceID = normalizeNamespaceID(cfg.NamespaceID)
	if strings.TrimSpace(normalized.Group) == "" {
		normalized.Group = DefaultGroup
	} else {
		normalized.Group = strings.TrimSpace(normalized.Group)
	}
	normalized.DataID = strings.TrimSpace(normalized.DataID)
	normalized.Format = resolveFormat(normalized.Format, normalized.DataID)
	normalized.Username = strings.TrimSpace(normalized.Username)
	if normalized.Timeout <= 0 {
		normalized.Timeout = DefaultTimeout
	}

	baseTmp := filepath.Join(os.TempDir(), "helios-nacos")
	if strings.TrimSpace(normalized.CacheDir) == "" {
		normalized.CacheDir = filepath.Join(baseTmp, "cache")
	}
	if strings.TrimSpace(normalized.LogDir) == "" {
		normalized.LogDir = filepath.Join(baseTmp, "log")
	}
	if strings.TrimSpace(normalized.LogLevel) == "" {
		normalized.LogLevel = "warn"
	}

	timeoutMs := uint64(normalized.Timeout.Milliseconds())
	if timeoutMs == 0 {
		timeoutMs = uint64(DefaultTimeout.Milliseconds())
	}

	clientOpts := []constant.ClientOption{
		constant.WithNamespaceId(normalized.NamespaceID),
		constant.WithTimeoutMs(timeoutMs),
		constant.WithNotLoadCacheAtStart(!normalized.LoadCacheAtStart),
		constant.WithCacheDir(normalized.CacheDir),
		constant.WithLogDir(normalized.LogDir),
		constant.WithLogLevel(normalized.LogLevel),
	}
	if normalized.Username != "" {
		clientOpts = append(clientOpts,
			constant.WithUsername(normalized.Username),
			constant.WithPassword(normalized.Password),
		)
	}

	clientConfig := *constant.NewClientConfig(clientOpts...)
	return normalized, serverConfigs, clientConfig, nil
}

func parseServerConfigs(raw string, grpcPortOverride uint64) ([]constant.ServerConfig, error) {
	parts := strings.Split(raw, ",")
	configs := make([]constant.ServerConfig, 0, len(parts))
	for _, part := range parts {
		entry := strings.TrimSpace(part)
		if entry == "" {
			continue
		}
		sc, err := parseSingleServer(entry, grpcPortOverride)
		if err != nil {
			return nil, err
		}
		configs = append(configs, sc)
	}
	if len(configs) == 0 {
		return nil, errors.New("nacos: server_addr is required")
	}
	return configs, nil
}

func parseSingleServer(entry string, grpcPortOverride uint64) (constant.ServerConfig, error) {
	scheme := "http"
	hostPort := entry
	if strings.Contains(entry, "://") {
		parsed, err := url.Parse(entry)
		if err != nil || parsed.Host == "" {
			return constant.ServerConfig{}, fmt.Errorf("nacos: invalid server address %q", entry)
		}
		if parsed.Scheme != "http" && parsed.Scheme != "https" {
			return constant.ServerConfig{}, fmt.Errorf("nacos: unsupported scheme in %q", entry)
		}
		scheme = parsed.Scheme
		hostPort = parsed.Host
	}

	host := hostPort
	port := DefaultHTTPPort
	if strings.Contains(hostPort, ":") {
		h, pStr, err := net.SplitHostPort(hostPort)
		if err != nil || strings.TrimSpace(h) == "" {
			return constant.ServerConfig{}, fmt.Errorf("nacos: invalid host:port %q", entry)
		}
		p, err := strconv.ParseUint(pStr, 10, 16)
		if err != nil || p == 0 {
			return constant.ServerConfig{}, fmt.Errorf("nacos: invalid port in %q", entry)
		}
		host = h
		port = p
	}
	if strings.TrimSpace(host) == "" {
		return constant.ServerConfig{}, fmt.Errorf("nacos: empty host in %q", entry)
	}

	grpcPort := grpcPortOverride
	if grpcPort == 0 {
		grpcPort = port + DefaultGRPCPortOffset
	}
	return *constant.NewServerConfig(
		host,
		port,
		constant.WithScheme(scheme),
		constant.WithGrpcPort(grpcPort),
	), nil
}

func normalizeNamespaceID(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "public" {
		return ""
	}
	return trimmed
}

func resolveFormat(explicit, dataID string) string {
	switch strings.ToLower(strings.TrimSpace(explicit)) {
	case "toml":
		return "toml"
	case "yaml", "yml":
		return "yaml"
	case "json":
		return "json"
	}

	switch strings.ToLower(filepath.Ext(dataID)) {
	case ".yaml", ".yml":
		return "yaml"
	case ".json":
		return "json"
	default:
		return DefaultFormat
	}
}
