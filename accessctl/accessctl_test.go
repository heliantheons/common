package accessctl_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/heliantheons/common/accessctl"
	"github.com/heliantheons/common/errs"
	"github.com/heliantheons/common/redis"
	"github.com/heliantheons/common/throttle"
)

var errStore = errors.New("redis unavailable")

type storeReply struct {
	value any
	err   error
}

type scriptedStore struct {
	redis.Client
	t        *testing.T
	replies  []storeReply
	calls    int
	delKeys  []string
	delError error
}

func (s *scriptedStore) Eval(context.Context, string, []string, ...any) (any, error) {
	s.t.Helper()
	if s.calls >= len(s.replies) {
		s.t.Fatal("unexpected additional Redis operation")
	}
	reply := s.replies[s.calls]
	s.calls++
	return reply.value, reply.err
}

func (s *scriptedStore) Del(_ context.Context, keys ...string) error {
	s.delKeys = append(s.delKeys, keys...)
	return s.delError
}

func TestProbeRateStopsOnStoreErrors(t *testing.T) {
	t.Parallel()
	accept := storeReply{value: []any{int64(1), int64(-1), int64(0)}}
	deny := storeReply{value: []any{int64(0), int64(1), int64(0)}}
	failure := storeReply{err: errStore}
	for _, tt := range []struct {
		name    string
		replies []storeReply
		denied  bool
		failed  bool
	}{
		{"all dimensions allowed", []storeReply{accept, accept, accept, accept}, false, false},
		{"dimension already limited", []storeReply{accept, deny}, true, false},
		{"limit reached between check and write", []storeReply{accept, accept, deny}, true, false},
		{"first check fails", []storeReply{failure}, false, true},
		{"second check fails", []storeReply{accept, failure}, false, true},
		{"first write fails", []storeReply{accept, accept, failure}, false, true},
		{"second write fails", []storeReply{accept, accept, accept, failure}, false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			store := &scriptedStore{t: t, replies: tt.replies}
			manager := accessctl.NewManager(throttle.NewThrottler(store))
			account := accessctl.NewPolicy("account").RateLimits(map[string]int{"1m": 4})
			ip := accessctl.NewPolicy("ip").RateLimits(map[string]int{"1m": 10})
			wait, err := manager.ProbeRate(t.Context(), account, ip)
			if (wait > 0) != tt.denied || errs.IsKind(err, errs.KindInternal) != tt.failed || errors.Is(err, errStore) != tt.failed {
				t.Fatalf("ProbeRate = (%d, %v), want denied=%v, store error=%v", wait, err, tt.denied, tt.failed)
			}
			if !tt.failed && err != nil {
				t.Fatal(err)
			}
			if store.calls != len(tt.replies) {
				t.Fatalf("Redis calls = %d, want %d", store.calls, len(tt.replies))
			}
		})
	}
}

func TestFailureProbeAndStrikePropagateStoreErrors(t *testing.T) {
	t.Parallel()
	store := &scriptedStore{t: t, replies: []storeReply{{err: errStore}, {err: errStore}}}
	manager := accessctl.NewManager(throttle.NewThrottler(store))
	policy := accessctl.NewPolicy("failure").FailWindow(time.Minute).ThrottleAt(2)
	if wait, err := manager.ProbeFailure(t.Context(), policy); wait != 0 || !errs.IsKind(err, errs.KindInternal) || !errors.Is(err, errStore) {
		t.Fatalf("ProbeFailure = (%d, %v), want store error", wait, err)
	}
	if _, wait, err := manager.Strike(t.Context(), policy); wait != 0 || !errs.IsKind(err, errs.KindInternal) || !errors.Is(err, errStore) {
		t.Fatalf("Strike = (action, %d, %v), want store error", wait, err)
	}
}

func TestFailureThresholdDoesNotRequireStoreWhenSetToZero(t *testing.T) {
	t.Parallel()
	manager := accessctl.NewManager(throttle.NewThrottler(&scriptedStore{t: t}))
	policy := accessctl.NewPolicy("failure").FailWindow(time.Minute).ThrottleAt(0)
	if wait, err := manager.ProbeFailure(t.Context(), policy); wait != 60 || err != nil {
		t.Fatalf("ProbeFailure = (%d, %v), want (60, nil)", wait, err)
	}
	if action, wait, err := manager.Strike(t.Context(), policy); action != accessctl.ACRateLimited || wait != 60 || err != nil {
		t.Fatalf("Strike = (%v, %d, %v), want (ACRateLimited, 60, nil)", action, wait, err)
	}
}

func TestMalformedRedisRepliesAreNotDecisions(t *testing.T) {
	t.Parallel()
	store := &scriptedStore{t: t, replies: []storeReply{
		{value: []any{int64(1), "bad index", nil}},
		{value: []any{int64(0), int64(-1), int64(0)}},
		{value: "non-numeric count"},
	}}
	manager := accessctl.NewManager(throttle.NewThrottler(store))
	policy := accessctl.NewPolicy("test").RateLimits(map[string]int{"1m": 2}).FailWindow(time.Minute).ThrottleAt(2)
	if _, err := manager.ProbeRate(t.Context(), policy); err == nil {
		t.Fatal("ProbeRate accepted a malformed Redis reply")
	}
	if _, err := manager.ProbeFailure(t.Context(), policy); err == nil {
		t.Fatal("ProbeFailure accepted a malformed Redis reply")
	}
	if _, _, err := manager.Strike(t.Context(), policy); err == nil {
		t.Fatal("Strike accepted a malformed Redis reply")
	}
}

func TestStrikeComputesRemainingRetryAfterFromWindow(t *testing.T) {
	t.Parallel()
	releaseMs := time.Now().Add(-40 * time.Second).UnixMilli()
	store := &scriptedStore{
		t: t,
		replies: []storeReply{
			{value: []any{int64(1), int64(-1), int64(0)}},
			{value: []any{int64(0), int64(1), releaseMs}},
		},
	}
	manager := accessctl.NewManager(throttle.NewThrottler(store))
	policy := accessctl.NewPolicy("failure").FailWindow(time.Minute).ThrottleAt(2)

	if action, wait, err := manager.Strike(t.Context(), policy); err != nil || action != accessctl.ACAllowed || wait != 0 {
		t.Fatalf("below-threshold Strike = (%v, %d, %v), want (ACAllowed, 0, nil)", action, wait, err)
	}
	action, wait, err := manager.Strike(t.Context(), policy)
	if err != nil || action != accessctl.ACRateLimited || wait < 19 || wait > 21 {
		t.Fatalf("threshold Strike = (%v, %d, %v), want (ACRateLimited, ~20s, nil)", action, wait, err)
	}
}

func TestResetDeletesKeyAndPropagatesStoreErrors(t *testing.T) {
	t.Parallel()
	store := &scriptedStore{t: t}
	manager := accessctl.NewManager(throttle.NewThrottler(store))

	if err := manager.Reset(t.Context(), ""); err == nil {
		t.Fatal("Reset(empty) error = nil, want validation error")
	}
	if err := manager.Reset(t.Context(), "rl:login:abc"); err != nil {
		t.Fatalf("Reset() error = %v", err)
	}
	if len(store.delKeys) != 1 || store.delKeys[0] != "rl:login:abc" {
		t.Fatalf("Del keys = %v, want [rl:login:abc]", store.delKeys)
	}

	failing := &scriptedStore{t: t, delError: errStore}
	failingManager := accessctl.NewManager(throttle.NewThrottler(failing))
	if err := failingManager.Reset(t.Context(), "rl:login:abc"); !errs.IsKind(err, errs.KindInternal) || !errors.Is(err, errStore) {
		t.Fatalf("Reset(store error) = %v, want internal error wrapping errStore", err)
	}
}
