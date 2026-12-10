// Package accessctl 提供基于 throttle 的泛型位标志访问控制管理器。
//
// 业务方自行定义无符号整数位掩码类型（如 1, 2, 4, 8...），通过 NewManager 绑定限流位；
// common/accessctl 不内置任何业务专属动作，只负责窗口统计、频率限流与按位聚合决策。
package accessctl

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/heliantheons/common/throttle"
)

// Action 约束业务自定义的位标志类型（0 表示放行，各位按 1<<iota 定义并支持按位 | 聚合）。
type Action interface {
	~uint8 | ~uint16 | ~uint32 | ~uint64 | ~uint
}

// Decision 一次访问控制评估的聚合结果（仅在 err == nil 时有效）。
type Decision[A Action] struct {
	Action     A   // 命中的所有控制动作按位 | 聚合（0 表示放行）
	RetryAfter int // Action 包含限流位时的精确剩余等待秒数
}

// Allowed 报告当前决策是否未命中任何控制动作。
func (d Decision[A]) Allowed() bool {
	return d.Action == 0
}

// Has 报告当前聚合动作是否包含 flag 中的全部位（flag 为 0 时返回 false）。
func (d Decision[A]) Has(flag A) bool {
	return flag != 0 && d.Action&flag == flag
}

// Any 报告当前聚合动作是否命中 flags 中的任意一位。
func (d Decision[A]) Any(flags A) bool {
	return d.Action&flags != 0
}

// Merge 按位合并两次评估决策，并保留较大的 RetryAfter。
func (d Decision[A]) Merge(other Decision[A]) Decision[A] {
	return Decision[A]{
		Action:     d.Action | other.Action,
		RetryAfter: max(d.RetryAfter, other.RetryAfter),
	}
}

// Rule 描述单条窗口计数触发规则：计数达到 Threshold 时按位聚合 Action。
// Threshold == 0 表示始终命中。
type Rule[A Action] struct {
	Threshold int
	Action    A
}

// Policy 访问控制策略。
//   - ProbeRate 使用 Key + Limits；
//   - Probe / Strike 使用 Key + Window + Rules（可配置多条阈值规则并按位聚合）。
type Policy[A Action] struct {
	Key    string         // 维度 key
	Limits map[string]int // 频率限流：窗口 → 上限，如 {"1m": 10, "1h": 60}
	Window time.Duration  // 计数统计窗口
	Rules  []Rule[A]      // 达到阈值时按位聚合的动作规则列表
}

// NewPolicy 创建 Policy 并设置维度 key。
func NewPolicy[A Action](key string) *Policy[A] {
	return &Policy[A]{Key: key}
}

// RateLimits 设置频率限流窗口（用于 ProbeRate）。
func (p *Policy[A]) RateLimits(limits map[string]int) *Policy[A] {
	p.Limits = limits
	return p
}

// FailWindow 设置计数统计窗口（用于 Probe / Strike）。
func (p *Policy[A]) FailWindow(window time.Duration) *Policy[A] {
	p.Window = window
	return p
}

// On 追加一条触发规则：窗口内计数达到 threshold 时按位聚合 action（threshold=0 表示始终命中）。
func (p *Policy[A]) On(threshold int, action A) *Policy[A] {
	p.Rules = append(p.Rules, Rule[A]{Threshold: threshold, Action: action})
	return p
}

// Manager 统一执行访问控制策略；任何底层错误都交给调用方处理，不做 fail-open。
type Manager[A Action] struct {
	throttler   *throttle.Throttler
	rateLimited A
}

// NewManager 创建访问控制管理器。throttler 与非零的 rateLimited 位标志为必需参数。
func NewManager[A Action](throttler *throttle.Throttler, rateLimited A) *Manager[A] {
	if throttler == nil {
		panic("accessctl: throttler is required")
	}
	if rateLimited == 0 {
		panic("accessctl: rateLimited action flag must be non-zero")
	}
	return &Manager[A]{
		throttler:   throttler,
		rateLimited: rateLimited,
	}
}

// Policy 创建与当前 Manager 动作类型一致的策略对象（免手写泛型类型参数）。
func (*Manager[A]) Policy(key string) *Policy[A] {
	return NewPolicy[A](key)
}

// ProbeRate 检查并记录请求频率。无策略时返回放行；多个策略必须全部通过。
// 多维度先全 Peek 再 Allow，避免后续维度被拒时误扣前面维度的计数。
// 仅在 err 为 nil 时，Decision 有效。
func (m *Manager[A]) ProbeRate(ctx context.Context, policies ...*Policy[A]) (Decision[A], error) {
	for _, p := range policies {
		if p == nil || p.Key == "" || len(p.Limits) == 0 {
			return Decision[A]{}, errors.New("accessctl: rate policy requires a key and limits")
		}
	}
	if len(policies) > 1 {
		for _, p := range policies {
			result, err := m.throttler.Peek(ctx, p.Key, p.Limits)
			if err != nil {
				return Decision[A]{}, fmt.Errorf("check request rate: %w", err)
			}
			if !result.Allowed {
				return Decision[A]{Action: m.rateLimited, RetryAfter: max(1, result.RetryAfter)}, nil
			}
		}
	}
	for _, p := range policies {
		result, err := m.throttler.Allow(ctx, p.Key, p.Limits)
		if err != nil {
			return Decision[A]{}, fmt.Errorf("record request rate: %w", err)
		}
		if !result.Allowed {
			return Decision[A]{Action: m.rateLimited, RetryAfter: max(1, result.RetryAfter)}, nil
		}
	}
	return Decision[A]{}, nil
}

// Probe 只读评估当前窗口计数命中的所有控制动作（不增加计数）。
func (m *Manager[A]) Probe(ctx context.Context, policy *Policy[A]) (Decision[A], error) {
	if err := validateRulePolicy(policy); err != nil {
		return Decision[A]{}, err
	}
	if !hasPositiveThreshold(policy.Rules) {
		return m.evaluateRules(policy, &throttle.WindowState{}), nil
	}
	state, err := m.throttler.Inspect(ctx, policy.Key, policy.Window, m.rateLimitThreshold(policy.Rules))
	if err != nil {
		return Decision[A]{}, fmt.Errorf("probe access control state: %w", err)
	}
	return m.evaluateRules(policy, state), nil
}

// Strike 记录一次事件（如验证失败）并评估命中的所有控制动作。
// 返回错误时调用方不得使用 Decision。
func (m *Manager[A]) Strike(ctx context.Context, policy *Policy[A]) (Decision[A], error) {
	if err := validateRulePolicy(policy); err != nil {
		return Decision[A]{}, err
	}
	if !hasPositiveThreshold(policy.Rules) {
		return m.evaluateRules(policy, &throttle.WindowState{}), nil
	}
	state, err := m.throttler.RecordWindow(ctx, policy.Key, policy.Window, m.rateLimitThreshold(policy.Rules))
	if err != nil {
		return Decision[A]{}, fmt.Errorf("record access control strike: %w", err)
	}
	return m.evaluateRules(policy, state), nil
}

// Reset 清理指定维度的限流或失败计数（如验证成功后重置）。
func (m *Manager[A]) Reset(ctx context.Context, key string) error {
	if key == "" {
		return errors.New("accessctl: reset requires a non-empty key")
	}
	if err := m.throttler.Reset(ctx, key); err != nil {
		return fmt.Errorf("reset access control state: %w", err)
	}
	return nil
}

// rateLimitThreshold 返回规则中命中限流位的最小正阈值（若无则返回 0）。
func (m *Manager[A]) rateLimitThreshold(rules []Rule[A]) int {
	minLimit := 0
	for _, r := range rules {
		if r.Action&m.rateLimited == m.rateLimited && r.Threshold > 0 {
			if minLimit == 0 || r.Threshold < minLimit {
				minLimit = r.Threshold
			}
		}
	}
	return minLimit
}

func (m *Manager[A]) evaluateRules(policy *Policy[A], state *throttle.WindowState) Decision[A] {
	var action A
	for _, r := range policy.Rules {
		if state.Count >= int64(r.Threshold) {
			action |= r.Action
		}
	}
	decision := Decision[A]{Action: action}
	if decision.Has(m.rateLimited) {
		retryAfter := state.RetryAfter
		if retryAfter <= 0 {
			retryAfter = max(1, int(policy.Window.Seconds()))
		}
		decision.RetryAfter = retryAfter
	}
	return decision
}

func validateRulePolicy[A Action](policy *Policy[A]) error {
	if policy == nil || policy.Key == "" || policy.Window <= 0 || len(policy.Rules) == 0 {
		return errors.New("accessctl: policy requires a key, positive window, and at least one rule")
	}
	for _, r := range policy.Rules {
		if r.Threshold < 0 || r.Action == 0 {
			return errors.New("accessctl: rule requires a non-negative threshold and non-zero action")
		}
	}
	return nil
}

func hasPositiveThreshold[A Action](rules []Rule[A]) bool {
	for _, r := range rules {
		if r.Threshold > 0 {
			return true
		}
	}
	return false
}
