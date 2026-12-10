// Package throttle 提供基于 Redis Sorted Set 的滑动窗口节流器。
//
// 核心思路：每个限流维度使用一个 Sorted Set，所有时间窗口共享同一个 key。
// member 为唯一标识（时间戳+随机后缀），score 为事件发生时间（毫秒）。
// 多窗口检查通过一次 Lua 脚本完成：先清理最大窗口外的过期记录，
// 再对每个窗口用 ZCOUNT 统计范围内的记录数。
package throttle

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/heliantheons/common/errs"
	"github.com/heliantheons/common/helpers"
	"github.com/heliantheons/common/redis"
)

// peekScript 多窗口只读检查（不写入）
//
// KEYS[1] = 限流 key
// ARGV[1] = 当前时间（毫秒）
// ARGV[2] = 窗口数量 N
// ARGV[3..3+N-1]   = 各窗口的 window_start（毫秒），按窗口从大到小排列
// ARGV[3+N..3+2N-1] = 各窗口的 limit
//
// 返回: {allowed(0/1), rejected_window_index(-1=全通过), oldest_score}
const peekScript = `
local key = KEYS[1]
local now = tonumber(ARGV[1])
local n = tonumber(ARGV[2])

local window_starts = {}
local limits = {}
for i = 1, n do
    window_starts[i] = tonumber(ARGV[2 + i])
    limits[i] = tonumber(ARGV[2 + n + i])
end

-- 清理最大窗口外的过期记录
redis.call('ZREMRANGEBYSCORE', key, '-inf', window_starts[1])

-- 逐窗口检查（只读）
for i = 1, n do
    local count = redis.call('ZCOUNT', key, window_starts[i], '+inf')
    if count >= limits[i] then
        local oldest = redis.call('ZRANGEBYSCORE', key, window_starts[i], '+inf', 'WITHSCORES', 'LIMIT', 0, 1)
        local oldest_score = 0
        if #oldest >= 2 then
            oldest_score = tonumber(oldest[2])
        end
        return {0, i, oldest_score}
    end
end

return {1, -1, 0}
`

// allowScript 多窗口检查并写入（原子操作）
//
// KEYS[1] = 限流 key
// ARGV[1] = 当前时间（毫秒）
// ARGV[2] = member（唯一标识）
// ARGV[3] = 窗口数量 N
// ARGV[4..4+N-1]   = 各窗口的 window_start（毫秒），按窗口从大到小排列
// ARGV[4+N..4+2N-1] = 各窗口的 limit
// ARGV[4+2N] = TTL（秒），取最大窗口 + 1
//
// 返回: {allowed(0/1), rejected_window_index(-1=全通过), oldest_score}
const allowScript = `
local key = KEYS[1]
local now = tonumber(ARGV[1])
local member = ARGV[2]
local n = tonumber(ARGV[3])

local window_starts = {}
local limits = {}
for i = 1, n do
    window_starts[i] = tonumber(ARGV[3 + i])
    limits[i] = tonumber(ARGV[3 + n + i])
end
local ttl = tonumber(ARGV[4 + 2 * n])

-- 清理最大窗口外的过期记录
redis.call('ZREMRANGEBYSCORE', key, '-inf', window_starts[1])

-- 逐窗口检查
for i = 1, n do
    local count = redis.call('ZCOUNT', key, window_starts[i], '+inf')
    if count >= limits[i] then
        local oldest = redis.call('ZRANGEBYSCORE', key, window_starts[i], '+inf', 'WITHSCORES', 'LIMIT', 0, 1)
        local oldest_score = 0
        if #oldest >= 2 then
            oldest_score = tonumber(oldest[2])
        end
        return {0, i, oldest_score}
    end
end

-- 全部通过，写入记录
redis.call('ZADD', key, now, member)
redis.call('EXPIRE', key, ttl)
return {1, -1, 0}
`

// countScript 只读统计指定窗口内的记录数（不写入）
const countScript = `
local key = KEYS[1]
local window_start = tonumber(ARGV[1])

redis.call('ZREMRANGEBYSCORE', key, '-inf', window_start)
return redis.call('ZCARD', key)
`

// recordScript 仅记录一次事件并返回指定窗口内计数
const recordScript = `
local key = KEYS[1]
local window_start = tonumber(ARGV[1])
local now = tonumber(ARGV[2])
local member = ARGV[3]
local ttl = tonumber(ARGV[4])

redis.call('ZREMRANGEBYSCORE', key, '-inf', window_start)
redis.call('ZADD', key, now, member)
redis.call('EXPIRE', key, ttl)
return redis.call('ZCARD', key)
`

// recordLimitScript 记录一次事件并按阈值判断是否达到上限。
// 达到阈值时返回第 (count - threshold) 条记录的时间戳（即滑出窗口后使计数低于阈值的精确时间点）。
//
// 返回: {allowed(0/1), rejected_window_index(-1=未达阈值, 1=已达阈值), release_score}
const recordLimitScript = `
local key = KEYS[1]
local window_start = tonumber(ARGV[1])
local now = tonumber(ARGV[2])
local member = ARGV[3]
local threshold = tonumber(ARGV[4])
local ttl = tonumber(ARGV[5])

redis.call('ZREMRANGEBYSCORE', key, '-inf', window_start)
redis.call('ZADD', key, now, member)
redis.call('EXPIRE', key, ttl)
local count = redis.call('ZCARD', key)
if count >= threshold then
    local idx = count - threshold
    local entry = redis.call('ZRANGE', key, idx, idx, 'WITHSCORES')
    local release_score = now
    if #entry >= 2 then
        release_score = tonumber(entry[2])
    end
    return {0, 1, release_score}
end
return {1, -1, 0}
`

// Throttler 基于 Redis Sorted Set 的滑动窗口节流器
type Throttler struct {
	redis redis.Client
}

// NewThrottler 创建节流器
func NewThrottler(redis redis.Client) *Throttler {
	if redis == nil {
		panic("throttle: redis client is required")
	}
	return &Throttler{redis: redis}
}

// Result 节流检查结果
type Result struct {
	Allowed    bool
	RetryAfter int // 被限流时，距离可重试的秒数
}

// windowLimit 内部结构：解析后的窗口配置
type windowLimit struct {
	window time.Duration
	limit  int
}

// Peek 多窗口只读检查（不写入记录）
// 用于多维度场景：先 Peek 所有维度确认全部通过后，再对每个维度调用 Allow 写入。
// 避免维度 A 通过并写入、维度 B 被拒时，维度 A 多计了一条无效记录。
func (t *Throttler) Peek(ctx context.Context, key string, limits map[string]int) (*Result, error) {
	if len(limits) == 0 {
		return &Result{Allowed: true}, nil
	}

	windows, err := parseAndSortWindows(limits)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	nowMs := now.UnixMilli()

	n := len(windows)
	args := make([]any, 0, 2+2*n)
	args = append(args, nowMs, n)

	for _, w := range windows {
		windowStartMs := now.Add(-w.window).UnixMilli()
		args = append(args, windowStartMs)
	}
	for _, w := range windows {
		args = append(args, w.limit)
	}

	result, err := t.redis.Eval(ctx, peekScript, []string{key}, args...)
	if err != nil {
		return nil, errs.Internal(fmt.Errorf("throttle peek: %w", err))
	}
	return parseRateResult(result, windows, nowMs)
}

// Allow 多窗口检查并写入（如 {"1m": 1, "1h": 10, "24h": 20}）
// 单个 key，单次 Lua 调用，检查所有窗口。通过则写入一条记录，被拒则不写入。
// 注意：单维度使用时直接调用即可；多维度场景请先 Peek 全部维度，再逐维度 Allow。
func (t *Throttler) Allow(ctx context.Context, key string, limits map[string]int) (*Result, error) {
	if len(limits) == 0 {
		return &Result{Allowed: true}, nil
	}

	// 解析并按窗口从大到小排列（大窗口的 window_start 最小）
	windows, err := parseAndSortWindows(limits)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	nowMs := now.UnixMilli()
	member := fmt.Sprintf("%d:%s", nowMs, helpers.GenerateID(8))

	// 构建 Lua ARGV
	n := len(windows)
	args := make([]any, 0, 3+2*n+1)
	args = append(args, nowMs, member, n)

	for _, w := range windows {
		windowStartMs := now.Add(-w.window).UnixMilli()
		args = append(args, windowStartMs)
	}
	for _, w := range windows {
		args = append(args, w.limit)
	}

	// TTL = 最大窗口 + 1s
	maxWindow := windows[0].window
	ttlSec := int64(maxWindow.Seconds()) + 1
	args = append(args, ttlSec)

	result, err := t.redis.Eval(ctx, allowScript, []string{key}, args...)
	if err != nil {
		return nil, errs.Internal(fmt.Errorf("throttle allow: %w", err))
	}
	return parseRateResult(result, windows, nowMs)
}

// Count 只读统计指定窗口内的记录数（不写入）
func (t *Throttler) Count(ctx context.Context, key string, window time.Duration) (int64, error) {
	windowStartMs := time.Now().Add(-window).UnixMilli()

	result, err := t.redis.Eval(ctx, countScript,
		[]string{key},
		windowStartMs,
	)
	if err != nil {
		return 0, errs.Internal(fmt.Errorf("throttle count: %w", err))
	}
	return parseCount(result, 0)
}

// Record 记录一次事件，返回指定窗口内的总次数
func (t *Throttler) Record(ctx context.Context, key string, window time.Duration) (int64, error) {
	now := time.Now()
	nowMs := now.UnixMilli()
	windowStartMs := now.Add(-window).UnixMilli()
	member := fmt.Sprintf("%d:%s", nowMs, helpers.GenerateID(8))
	ttlSec := int64(window.Seconds()) + 1

	result, err := t.redis.Eval(ctx, recordScript,
		[]string{key},
		windowStartMs, nowMs, member, ttlSec,
	)
	if err != nil {
		return 0, errs.Internal(fmt.Errorf("throttle record: %w", err))
	}
	return parseCount(result, 1)
}

// RecordLimit 记录一次事件并按阈值判断是否已触达上限。
// 与 Allow 不同，本方法始终记录本次事件；达到阈值时 Allowed 为 false，RetryAfter 为精确剩余秒数。
func (t *Throttler) RecordLimit(ctx context.Context, key string, window time.Duration, threshold int) (*Result, error) {
	if key == "" || window <= 0 || threshold <= 0 {
		return nil, errors.New("throttle record limit requires a key, positive window, and positive threshold")
	}
	now := time.Now()
	nowMs := now.UnixMilli()
	windowStartMs := now.Add(-window).UnixMilli()
	member := fmt.Sprintf("%d:%s", nowMs, helpers.GenerateID(8))
	ttlSec := int64(window.Seconds()) + 1

	result, err := t.redis.Eval(ctx, recordLimitScript,
		[]string{key},
		windowStartMs, nowMs, member, threshold, ttlSec,
	)
	if err != nil {
		return nil, errs.Internal(fmt.Errorf("throttle record limit: %w", err))
	}
	return parseRateResult(result, []windowLimit{{window: window, limit: threshold}}, nowMs)
}

// Reset 删除指定限流 key 的所有记录。
func (t *Throttler) Reset(ctx context.Context, key string) error {
	if key == "" {
		return errors.New("throttle reset requires a non-empty key")
	}
	if err := t.redis.Del(ctx, key); err != nil {
		return errs.Internal(fmt.Errorf("throttle reset: %w", err))
	}
	return nil
}

// ==================== 辅助函数 ====================

// parseAndSortWindows 解析限流配置并按窗口从大到小排序
func parseAndSortWindows(limits map[string]int) ([]windowLimit, error) {
	windows := make([]windowLimit, 0, len(limits))
	for raw, limit := range limits {
		d, err := parseDuration(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid window %q: %w", raw, err)
		}
		if d <= 0 || limit < 0 {
			return nil, fmt.Errorf("throttle window %q requires a positive duration and non-negative limit", raw)
		}
		windows = append(windows, windowLimit{window: d, limit: limit})
	}
	sort.Slice(windows, func(i, j int) bool {
		return windows[i].window > windows[j].window
	})
	return windows, nil
}

// parseDuration 解析限流窗口字符串（支持 "1m", "1h", "24h", "1d" 等）
func parseDuration(s string) (time.Duration, error) {
	if d, err := time.ParseDuration(s); err == nil {
		return d, nil
	}
	if len(s) > 1 && s[len(s)-1] == 'd' {
		if d, err := time.ParseDuration(s[:len(s)-1] + "h"); err == nil {
			return d * 24, nil
		}
	}
	return 0, fmt.Errorf("unsupported duration format: %s", s)
}

// parseRateResult 校验 Lua 返回的决策，避免把不完整的响应当成成功或限流。
func parseRateResult(raw any, windows []windowLimit, nowMs int64) (*Result, error) {
	values, ok := raw.([]any)
	if !ok || len(values) != 3 {
		return nil, fmt.Errorf("unexpected throttle rate reply shape: %T", raw)
	}
	allowed, okAllowed := values[0].(int64)
	index, okIndex := values[1].(int64)
	oldest, okOldest := values[2].(int64)
	if !okAllowed || !okIndex || !okOldest {
		return nil, fmt.Errorf("unexpected throttle rate reply fields: %T, %T, %T", values[0], values[1], values[2])
	}
	if allowed == 1 && index == -1 && oldest == 0 {
		return &Result{Allowed: true}, nil
	}
	if allowed != 0 || index < 1 || index > int64(len(windows)) || oldest < 0 {
		return nil, errors.New("invalid throttle rate decision")
	}
	windowMs := windows[index-1].window.Milliseconds()
	if oldest == 0 { // 零额度策略无最早记录，按窗口给出重试等待时间。
		oldest = nowMs
	}
	return &Result{RetryAfter: int(max(1, (windowMs-(nowMs-oldest)+999)/1000))}, nil
}

func parseCount(raw any, minCount int64) (int64, error) {
	count, ok := raw.(int64)
	if !ok || count < minCount {
		return 0, fmt.Errorf("invalid throttle count reply: %T", raw)
	}
	return count, nil
}
