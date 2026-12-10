// Package accessctl 提供基于 throttle 的位标志访问控制管理器。
//
//   - ACAction 采用位掩码（1, 2, 4, 8...），同一评估可聚合多个并列命中的动作。
//   - 频率限流（ProbeRate）：多维度检查并记录请求频率，超限聚合 ACRateLimited。
//   - 窗口规则评估（Probe、Strike、Reset）：基于滑动窗口计数按规则聚合 ACAction。
package accessctl

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/heliantheons/common/throttle"
)

// ACAction 访问控制决策位标志（支持按位 | 聚合多个并发命中的控制动作）。
type ACAction uint32

// ACAllowed 表示放行（无任何控制动作位）。
const ACAllowed ACAction = 0

const (
	ACRateLimited ACAction = 1 << iota // 1: 触发通用限流/锁定（伴随精确 RetryAfter）
	ACCustom                           // 2: 业务自定义动作起始位（业务方按 ACCustom<<0, ACCustom<<1... 扩展）
)

// Has 报告当前聚合动作是否包含 flag 中的全部位（flag 为 0 时返回 false）。
func (a ACAction) Has(flag ACAction) bool {
	return flag != 0 && a&flag == flag
}

// Any 报告当前聚合动作是否命中 flags 中的任意一位。
func (a ACAction) Any(flags ACAction) bool {
	return a&flags != 0
}

// With 按位追加控制动作。
func (a ACAction) With(flags ACAction) ACAction {
	return a | flags
}

// Decision 一次访问控制评估的聚合结果（仅在 err == nil 时有效）。
type Decision struct {
	Action     ACAction // 聚合命中的所有控制动作位（0 表示放行）
	RetryAfter int      // Action 包含 ACRateLimited 时的精确剩余等待秒数
}

// Has 报告决策动作是否包含指定位标志。
func (d Decision) Has(flag ACAction) bool {
	return d.Action.Has(flag)
}

// Merge 按位合并两次评估决策，并保留较大的 RetryAfter。
func (d Decision) Merge(other Decision) Decision {
	return Decision{
		Action:     d.Action | other.Action,
		RetryAfter: max(d.RetryAfter, other.RetryAfter),
	}
}

// Rule 描述单条窗口计数触发规则：计数达到 Threshold 时按位聚合 Action。
// Threshold == 0 表示始终命中。
type Rule struct {
	Threshold int
	Action    ACAction
}

// Policy 访问控制策略。
//   - ProbeRate 使用 Key + Limits；
//   - Probe / Strike 使用 Key + Window + Rules（可配置多条阈值规则并按位聚合）。
type Policy struct {
	Key    string         // 维度 key
	Limits map[string]int // 频率限流：窗口 → 上限，如 {"1m": 10, "1h": 60}
	Window time.Duration  // 计数统计窗口
	Rules  []Rule         // 达到阈值时按位聚合的动作规则列表
}

// NewPolicy 创建 Policy 并设置维度 key。
func NewPolicy(key string) *Policy {
	return &Policy{Key: key}
}

// RateLimits 设置频率限流窗口（用于 ProbeRate）。
func (p *Policy) RateLimits(limits map[string]int) *Policy {
	p.Limits = limits
	return p
}

// FailWindow 设置计数统计窗口（用于 Probe / Strike）。
func (p *Policy) FailWindow(window time.Duration) *Policy {
	p.Window = window
	return p
}

// On 追加一条触发规则：窗口内计数达到 threshold 时按位聚合 action（threshold=0 表示始终命中）。
func (p *Policy) On(threshold int, action ACAction) *Policy {
	p.Rules = append(p.Rules, Rule{Threshold: threshold, Action: action})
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

// Probe 只读评估当前窗口计数命中的所有控制动作（不增加计数）。
func (m *Manager) Probe(ctx context.Context, policy *Policy) (Decision, error) {
	if err := validateRulePolicy(policy); err != nil {
		return Decision{}, err
	}
	if !hasPositiveThreshold(policy.Rules) {
		return evaluateRules(policy, &throttle.WindowState{}), nil
	}
	state, err := m.throttler.Inspect(ctx, policy.Key, policy.Window, rateLimitThreshold(policy.Rules))
	if err != nil {
		return Decision{}, fmt.Errorf("probe access control state: %w", err)
	}
	return evaluateRules(policy, state), nil
}

// Strike 记录一次事件（如验证失败）并评估命中的所有控制动作。
// 返回错误时调用方不得使用 Decision。
func (m *Manager) Strike(ctx context.Context, policy *Policy) (Decision, error) {
	if err := validateRulePolicy(policy); err != nil {
		return Decision{}, err
	}
	if !hasPositiveThreshold(policy.Rules) {
		return evaluateRules(policy, &throttle.WindowState{}), nil
	}
	state, err := m.throttler.RecordWindow(ctx, policy.Key, policy.Window, rateLimitThreshold(policy.Rules))
	if err != nil {
		return Decision{}, fmt.Errorf("record access control strike: %w", err)
	}
	return evaluateRules(policy, state), nil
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

func validateRulePolicy(policy *Policy) error {
	if policy == nil || policy.Key == "" || policy.Window <= 0 || len(policy.Rules) == 0 {
		return errors.New("accessctl: policy requires a key, positive window, and at least one rule")
	}
	for _, r := range policy.Rules {
		if r.Threshold < 0 || r.Action == ACAllowed {
			return errors.New("accessctl: rule requires a non-negative threshold and non-zero action")
		}
	}
	return nil
}

func hasPositiveThreshold(rules []Rule) bool {
	for _, r := range rules {
		if r.Threshold > 0 {
			return true
		}
	}
	return false
}

// rateLimitThreshold 返回规则中触发 ACRateLimited 的最小正阈值（若无则返回 0）。
func rateLimitThreshold(rules []Rule) int {
	minLimit := 0
	for _, r := range rules {
		if r.Action.Has(ACRateLimited) && r.Threshold > 0 {
			if minLimit == 0 || r.Threshold < minLimit {
				minLimit = r.Threshold
			}
		}
	}
	return minLimit
}

func evaluateRules(policy *Policy, state *throttle.WindowState) Decision {
	var action ACAction
	for _, r := range policy.Rules {
		if state.Count >= int64(r.Threshold) {
			action |= r.Action
		}
	}
	decision := Decision{Action: action}
	if action.Has(ACRateLimited) {
		retryAfter := state.RetryAfter
		if retryAfter <= 0 {
			retryAfter = max(1, int(policy.Window.Seconds()))
		}
		decision.RetryAfter = retryAfter
	}
	return decision
}
