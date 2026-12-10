// Package accessctl 提供基于 throttle 的多级访问控制管理器。
//
//   - 频率限流（ProbeRate）：多维度检查并记录请求频率，超限返回 ACRateLimited。
//   - 风险评估（Probe、Strike、Reset）：基于滑动窗口计数进行三级决策（ACAllowed → ACCaptcha → ACRateLimited）。
package accessctl

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/heliantheons/common/throttle"
)

// ACAction 访问控制决策级别。
type ACAction int

const (
	ACAllowed     ACAction = iota // 放行
	ACCaptcha                     // 达到警戒阈值，要求完成人机验证
	ACRateLimited                 // 达到硬限流/锁定阈值或频率超限，直接拒绝
)

// Disabled 表示对应阈值未启用（0 表示始终触发，大于 0 表示达到该次数后触发）。
const Disabled = -1

// Decision 一次访问控制评估的结果（仅在 err == nil 时有效）。
type Decision struct {
	Action     ACAction
	RetryAfter int // Action == ACRateLimited 时的精确剩余等待秒数
}

// Policy 访问控制策略。
//   - ProbeRate 使用 Key + Limits；
//   - Probe / Strike 使用 Key + Window + Captcha / Throttle（经 NewPolicy 默认置为 Disabled）。
type Policy struct {
	Key      string         // 维度 key
	Limits   map[string]int // 频率限流：窗口 → 上限，如 {"1m": 10, "1h": 60}
	Window   time.Duration  // 失败计数统计窗口
	Captcha  int            // 触发 ACCaptcha 的次数阈值（0=始终触发，Disabled=不启用）
	Throttle int            // 触发 ACRateLimited 的次数阈值（0=始终触发，Disabled=不启用）
}

// NewPolicy 创建 Policy 并设置维度 key，默认不启用 Captcha 与 Throttle 阈值。
func NewPolicy(key string) *Policy {
	return &Policy{
		Key:      key,
		Captcha:  Disabled,
		Throttle: Disabled,
	}
}

// RateLimits 设置频率限流窗口（用于 ProbeRate）。
func (p *Policy) RateLimits(limits map[string]int) *Policy {
	p.Limits = limits
	return p
}

// FailWindow 设置失败计数统计窗口（用于 Probe / Strike）。
func (p *Policy) FailWindow(window time.Duration) *Policy {
	p.Window = window
	return p
}

// CaptchaAt 设置触发 ACCaptcha 的失败次数阈值（0=始终触发，Disabled=不启用）。
func (p *Policy) CaptchaAt(threshold int) *Policy {
	p.Captcha = threshold
	return p
}

// ThrottleAt 设置触发 ACRateLimited 的失败次数阈值（0=始终触发，Disabled=不启用）。
func (p *Policy) ThrottleAt(threshold int) *Policy {
	p.Throttle = threshold
	return p
}

// Manager 统一执行访问控制策略；任何底层错误都交给调用方处理，不做 fail-open。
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

// ProbeRate 检查并记录请求频率。无策略时返回 ACAllowed；多个策略必须全部通过。
// 多维度先全 Peek 再 Allow，避免后续维度被拒时误扣前面维度的计数。
// 仅在 err 为 nil 时，Decision 有效。
func (m *Manager) ProbeRate(ctx context.Context, policies ...*Policy) (Decision, error) {
	for _, p := range policies {
		if p == nil || p.Key == "" || len(p.Limits) == 0 {
			return Decision{}, errors.New("accessctl: rate policy requires a key and limits")
		}
	}
	if len(policies) > 1 {
		for _, p := range policies {
			result, err := m.throttler.Peek(ctx, p.Key, p.Limits)
			if err != nil {
				return Decision{}, fmt.Errorf("check request rate: %w", err)
			}
			if !result.Allowed {
				return Decision{Action: ACRateLimited, RetryAfter: max(1, result.RetryAfter)}, nil
			}
		}
	}
	for _, p := range policies {
		result, err := m.throttler.Allow(ctx, p.Key, p.Limits)
		if err != nil {
			return Decision{}, fmt.Errorf("record request rate: %w", err)
		}
		if !result.Allowed {
			return Decision{Action: ACRateLimited, RetryAfter: max(1, result.RetryAfter)}, nil
		}
	}
	return Decision{Action: ACAllowed}, nil
}

// Probe 只读评估当前失败计数对应的风控级别（不增加计数）。
// 决策优先级：ACRateLimited > ACCaptcha > ACAllowed。
func (m *Manager) Probe(ctx context.Context, policy *Policy) (Decision, error) {
	if err := validateFailurePolicy(policy); err != nil {
		return Decision{}, err
	}
	if policy.Throttle == 0 {
		return Decision{Action: ACRateLimited, RetryAfter: max(1, int(policy.Window.Seconds()))}, nil
	}
	if policy.Throttle == Disabled && policy.Captcha == 0 {
		return Decision{Action: ACCaptcha}, nil
	}
	state, err := m.throttler.Inspect(ctx, policy.Key, policy.Window, policy.Throttle)
	if err != nil {
		return Decision{}, fmt.Errorf("probe failure state: %w", err)
	}
	return decideFailure(policy, state), nil
}

// Strike 记录一次验证失败并评估最新风控级别。
// 决策优先级：ACRateLimited > ACCaptcha > ACAllowed；返回错误时调用方不得使用 Decision。
func (m *Manager) Strike(ctx context.Context, policy *Policy) (Decision, error) {
	if err := validateFailurePolicy(policy); err != nil {
		return Decision{}, err
	}
	if policy.Throttle == 0 {
		return Decision{Action: ACRateLimited, RetryAfter: max(1, int(policy.Window.Seconds()))}, nil
	}
	state, err := m.throttler.RecordWindow(ctx, policy.Key, policy.Window, policy.Throttle)
	if err != nil {
		return Decision{}, fmt.Errorf("record failure: %w", err)
	}
	return decideFailure(policy, state), nil
}

// Reset 清理指定维度的限流或失败计数（如验证成功后重置）。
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
	if policy == nil || policy.Key == "" || policy.Window <= 0 {
		return errors.New("accessctl: failure policy requires a key and positive window")
	}
	if policy.Captcha < Disabled || policy.Throttle < Disabled {
		return errors.New("accessctl: thresholds must be Disabled (-1) or non-negative")
	}
	if policy.Captcha == Disabled && policy.Throttle == Disabled {
		return errors.New("accessctl: failure policy requires at least one enabled threshold")
	}
	return nil
}

func decideFailure(policy *Policy, state *throttle.WindowState) Decision {
	if policy.Throttle >= 0 && state.Count >= int64(policy.Throttle) {
		retryAfter := state.RetryAfter
		if retryAfter <= 0 {
			retryAfter = max(1, int(policy.Window.Seconds()))
		}
		return Decision{Action: ACRateLimited, RetryAfter: retryAfter}
	}
	if policy.Captcha >= 0 && state.Count >= int64(policy.Captcha) {
		return Decision{Action: ACCaptcha}
	}
	return Decision{Action: ACAllowed}
}
