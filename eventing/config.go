// Package eventing 提供面向标准 CloudEvents v1.0 的轻量级事件发布能力。
package eventing

import (
	"errors"
	"net/url"
	"strings"
	"time"

	baseconfig "github.com/heliantheons/common/config"
)

const (
	// DefaultTimeout 默认事件发布超时时间
	DefaultTimeout = 5 * time.Second

	configKeyEndpoint = "eventing.endpoint"
	configKeySource   = "eventing.source"
	configKeyTimeout  = "eventing.timeout"
)

// Config 事件发布配置（对应 [eventing] 配置段）
type Config struct {
	Endpoint string
	Source   string
	Timeout  time.Duration
}

// LoadConfig 从 common/config.Cfg 读取 [eventing] 配置段。
// 当 eventing.source 未设置时使用 defaultSource；eventing.timeout 未设置时使用 DefaultTimeout。
func LoadConfig(c *baseconfig.Cfg, defaultSource string) Config {
	cfg := Config{
		Source:  strings.TrimSpace(defaultSource),
		Timeout: DefaultTimeout,
	}
	if c == nil {
		return cfg
	}

	cfg.Endpoint = strings.TrimSpace(c.GetString(configKeyEndpoint))
	if src := strings.TrimSpace(c.GetString(configKeySource)); src != "" {
		cfg.Source = src
	}
	if timeout := c.GetDuration(configKeyTimeout); timeout > 0 {
		cfg.Timeout = timeout
	}
	return cfg
}

// Enabled 返回是否已配置事件入口地址。
func (c Config) Enabled() bool {
	return strings.TrimSpace(c.Endpoint) != ""
}

// Validate 校验事件发布配置；未配置 Endpoint 时视为未启用并返回 nil。
func (c Config) Validate() error {
	if !c.Enabled() {
		return nil
	}
	if err := ValidateEndpoint(c.Endpoint); err != nil {
		return err
	}
	if c.Timeout < 0 {
		return errors.New("eventing: timeout must not be negative")
	}
	return nil
}

// ValidateRequired 强制要求配置有效的 Endpoint。
func (c Config) ValidateRequired() error {
	if !c.Enabled() {
		return errors.New("eventing: endpoint is required")
	}
	return c.Validate()
}

// ValidateEndpoint 校验事件发布目标地址合法性。
func ValidateEndpoint(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("eventing: endpoint is required")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return errors.New("eventing: endpoint must be a valid http/https URL")
	}
	if parsed.User != nil || parsed.Fragment != "" {
		return errors.New("eventing: endpoint must not contain credentials or fragment")
	}
	return nil
}
