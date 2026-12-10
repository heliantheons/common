// Package accessctl 提供基于 throttle 的访问控制管理器。
//
//   - 频率限流（ProbeRate）：检查并记录请求频率。
//   - 失败限流（ProbeFailure、Strike、Reset）：检查、记录与重置认证失败。
package accessctl

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/heliantheons/common/throttle"
)

// ACAction 访问控制决策
type ACAction int

const (
	ACAllowed     ACAction = iota // 放行
	ACRateLimited                 // 触发限流
)

// Policy 访问控制策略
// ProbeRate 使用 Key + Limits；ProbeFailure 和 Strike 使用 Key + Window + Threshold。
type Policy struct {
	Key       string         // 维度 key
	Limits    map[string]int // 频率限流：窗口 → 上限，如 {"1m": 1, "24h": 10}
	Window    time.Duration  // 验证计数：统计窗口
	Threshold int            // 验证计数：达到此次数触发限流（0 = 始终限流）
}

// NewPolicy 创建 Policy 并设置维度 key
func NewPolicy(key string) *Policy {
	return &Policy{Key: key}
}

// RateLimits 设置频率限流窗口（用于 ProbeRate）
func (p *Policy) RateLimits(limits map[string]int) *Policy {
	p.Limits = limits
	return p
}

// FailWindow 设置验证计数统计窗口（用于 Strike）
func (p *Policy) FailWindow(window time.Duration) *Policy {
	p.Window = window
	return p
}

// ThrottleAt 设置触发限流的验证失败次数阈值（0 = 始终限流）
func (p *Policy) ThrottleAt(threshold int) *Policy {
	p.Threshold = threshold
	return p
}

// Manager 统一执行限流策略；任何底层错误都交给调用方处理。
type Manager struct {
	throttler *throttle.Throttler
}

// NewManager 创建访问控制管理器。throttler 是必需依赖。
func NewManager(throttler *throttle.Throttler) *Manager {
	if throttler == nil {
		panic("accessctl: throttler is required")
	}
	return &Manager{throttler: throttler}
}

// ProbeRate 检查并记录请求频率。无策略时不限制；多个策略必须全部通过。
// 仅在 err 为 nil 时，retryAfter 为 0 表示放行，大于 0 表示确定超限。
// 每个维度独立写入；后续维度写失败时，已写入的计数不会回滚。
func (m *Manager) ProbeRate(ctx context.Context, policies ...*Policy) (retryAfter int, err error) {
	for _, p := range policies {
		if p == nil || p.Key == "" || len(p.Limits) == 0 {
			return 0, errors.New("accessctl: rate policy requires a key and limits")
		}
	}
	if len(policies) > 1 {
		for _, p := range policies {
			result, err := m.throttler.Peek(ctx, p.Key, p.Limits)
			if err != nil {
				return 0, fmt.Errorf("check request rate: %w", err)
			}
			if !result.Allowed {
				return max(1, result.RetryAfter), nil
			}
		}
	}
	for _, p := range policies {
		result, err := m.throttler.Allow(ctx, p.Key, p.Limits)
		if err != nil {
			return 0, fmt.Errorf("record request rate: %w", err)
		}
		if !result.Allowed {
			return max(1, result.RetryAfter), nil
		}
	}
	return 0, nil
}

// ProbeFailure 检查已有失败计数，不增加计数。返回语义与 ProbeRate 一致。
func (m *Manager) ProbeFailure(ctx context.Context, policy *Policy) (retryAfter int, err error) {
	if err := validateFailurePolicy(policy); err != nil {
		return 0, err
	}
	if policy.Threshold == 0 {
		return max(1, int(policy.Window.Seconds())), nil
	}
	result, err := m.throttler.Peek(ctx, policy.Key, map[string]int{policy.Window.String(): policy.Threshold})
	if err != nil {
		return 0, fmt.Errorf("check failure limit: %w", err)
	}
	if !result.Allowed {
		return max(1, result.RetryAfter), nil
	}
	return 0, nil
}

// Strike 记录一次验证失败；达到阈值时返回 ACRateLimited 和精确等待秒数。
// 返回错误时，调用方不得使用 action 或 retryAfter。
func (m *Manager) Strike(ctx context.Context, policy *Policy) (action ACAction, retryAfter int, err error) {
	if err := validateFailurePolicy(policy); err != nil {
		return 0, 0, err
	}
	if policy.Threshold == 0 {
		return ACRateLimited, max(1, int(policy.Window.Seconds())), nil
	}
	result, err := m.throttler.RecordLimit(ctx, policy.Key, policy.Window, policy.Threshold)
	if err != nil {
		return 0, 0, fmt.Errorf("record failure: %w", err)
	}
	if !result.Allowed {
		return ACRateLimited, max(1, result.RetryAfter), nil
	}
	return ACAllowed, 0, nil
}

// Reset 清理指定维度的限流或失败计数（如验证成功后重置失败锁定）。
func (m *Manager) Reset(ctx context.Context, key string) error {
	if key == "" {
		return errors.New("accessctl: reset requires a non-empty key")
	}
	if err := m.throttler.Reset(ctx, key); err != nil {
		return fmt.Errorf("reset access control state: %w", err)
	}
	return nil
}

func validateFailurePolicy(policy *Policy) error {
	if policy == nil || policy.Key == "" || policy.Window <= 0 || policy.Threshold < 0 {
		return errors.New("accessctl: failure policy requires a key, positive window, and non-negative threshold")
	}
	return nil
}
