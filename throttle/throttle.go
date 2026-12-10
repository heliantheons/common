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

// inspectWindowScript 只读清理过期记录，统计当前窗口计数；若达到阈值，返回使计数回落至阈值以下的最早释放时间戳。
//
// KEYS[1] = 限流 key
// ARGV[1] = window_start（毫秒）
// ARGV[2] = limit（<= 0 表示不检查释放时间）
//
// 返回: {count, release_score}
const inspectWindowScript = `
local key = KEYS[1]
local window_start = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])

redis.call('ZREMRANGEBYSCORE', key, '-inf', window_start)
local count = redis.call('ZCARD', key)
local release_score = 0
if limit > 0 and count >= limit then
    local idx = count - limit
    local entry = redis.call('ZRANGE', key, idx, idx, 'WITHSCORES')
    if #entry >= 2 then
        release_score = tonumber(entry[2])
    end
end
return {count, release_score}
`

// recordWindowScript 原子清理过期记录、写入本次事件并返回当前窗口计数与释放时间戳。
//
// KEYS[1] = 限流 key
// ARGV[1] = window_start（毫秒）
// ARGV[2] = now（毫秒）
// ARGV[3] = member（唯一标识）
// ARGV[4] = limit（<= 0 表示不检查释放时间）
// ARGV[5] = TTL（秒）
//
// 返回: {count, release_score}
const recordWindowScript = `
local key = KEYS[1]
local window_start = tonumber(ARGV[1])
local now = tonumber(ARGV[2])
local member = ARGV[3]
local limit = tonumber(ARGV[4])
local ttl = tonumber(ARGV[5])

redis.call('ZREMRANGEBYSCORE', key, '-inf', window_start)
redis.call('ZADD', key, now, member)
redis.call('EXPIRE', key, ttl)
local count = redis.call('ZCARD', key)
local release_score = 0
if limit > 0 and count >= limit then
    local idx = count - limit
    local entry = redis.call('ZRANGE', key, idx, idx, 'WITHSCORES')
    if #entry >= 2 then
        release_score = tonumber(entry[2])
    else
        release_score = now
    end
end
return {count, release_score}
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

// WindowState 单窗口计数与解锁剩余时间状态。
type WindowState struct {
	Count      int64 // 当前窗口内记录数
	RetryAfter int   // 当 limit > 0 且 Count >= limit 时，距回落至 limit 以下的精确剩余秒数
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

// Inspect 只读统计指定窗口内的事件总数；若 limit > 0 且达到上限，同时计算精确剩余等待秒数。
func (t *Throttler) Inspect(ctx context.Context, key string, window time.Duration, limit int) (*WindowState, error) {
	if key == "" || window <= 0 {
		return nil, errors.New("throttle inspect requires a key and positive window")
	}
	now := time.Now()
	nowMs := now.UnixMilli()
	windowStartMs := now.Add(-window).UnixMilli()

	result, err := t.redis.Eval(ctx, inspectWindowScript,
		[]string{key},
		windowStartMs, limit,
	)
	if err != nil {
		return nil, errs.Internal(fmt.Errorf("throttle inspect: %w", err))
	}
	return parseWindowState(result, window, limit, nowMs, 0)
}

// RecordWindow 记录一次事件并返回当前窗口计数；若 limit > 0 且达到上限，同时计算精确剩余等待秒数。
func (t *Throttler) RecordWindow(ctx context.Context, key string, window time.Duration, limit int) (*WindowState, error) {
	if key == "" || window <= 0 {
		return nil, errors.New("throttle record window requires a key and positive window")
	}
	now := time.Now()
	nowMs := now.UnixMilli()
	windowStartMs := now.Add(-window).UnixMilli()
	member := fmt.Sprintf("%d:%s", nowMs, helpers.GenerateID(8))
	ttlSec := int64(window.Seconds()) + 1

	result, err := t.redis.Eval(ctx, recordWindowScript,
		[]string{key},
		windowStartMs, nowMs, member, limit, ttlSec,
	)
	if err != nil {
		return nil, errs.Internal(fmt.Errorf("throttle record window: %w", err))
	}
	return parseWindowState(result, window, limit, nowMs, 1)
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

func parseWindowState(raw any, window time.Duration, limit int, nowMs, minCount int64) (*WindowState, error) {
	values, ok := raw.([]any)
	if !ok || len(values) != 2 {
		return nil, fmt.Errorf("unexpected throttle window reply shape: %T", raw)
	}
	count, okCount := values[0].(int64)
	releaseMs, okRelease := values[1].(int64)
	if !okCount || !okRelease || count < minCount || releaseMs < 0 {
		return nil, fmt.Errorf("invalid throttle window reply: %v", values)
	}
	state := &WindowState{Count: count}
	if limit > 0 && count >= int64(limit) {
		if releaseMs == 0 {
			releaseMs = nowMs
		}
		state.RetryAfter = int(max(1, (window.Milliseconds()-(nowMs-releaseMs)+999)/1000))
	}
	return state, nil
}
