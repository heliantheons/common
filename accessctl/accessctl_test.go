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

const (
	actionChallenge accessctl.ACAction = accessctl.ACCustom << 0 // 2: 示例业务自定义动作
	actionAudit     accessctl.ACAction = accessctl.ACCustom << 1 // 4: 示例业务自定义动作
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

func TestACActionBitmaskAndDecisionMerge(t *testing.T) {
	t.Parallel()

	if accessctl.ACAllowed != 0 || accessctl.ACRateLimited != 1 || accessctl.ACCustom != 2 || actionChallenge != 2 || actionAudit != 4 {
		t.Fatalf("bit values = (%d, %d, %d, %d, %d), want (0, 1, 2, 2, 4)",
			accessctl.ACAllowed, accessctl.ACRateLimited, accessctl.ACCustom, actionChallenge, actionAudit)
	}
	combined := accessctl.ACAllowed.With(actionChallenge).With(actionAudit)
	if !combined.Has(actionChallenge) || !combined.Has(actionAudit) || combined.Has(accessctl.ACRateLimited) || combined.Has(accessctl.ACAllowed) {
		t.Fatalf("combined.Has unexpected: %b", combined)
	}
	if !combined.Any(accessctl.ACRateLimited|actionAudit) || combined.Any(accessctl.ACRateLimited) {
		t.Fatalf("combined.Any unexpected: %b", combined)
	}

	merged := (accessctl.Decision{Action: actionChallenge}).Merge(accessctl.Decision{
		Action:     accessctl.ACRateLimited,
		RetryAfter: 45,
	})
	if merged.Action != actionChallenge|accessctl.ACRateLimited || !merged.Has(actionChallenge) || !merged.Has(accessctl.ACRateLimited) || merged.RetryAfter != 45 {
		t.Fatalf("merged = %+v", merged)
	}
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
			decision, err := manager.ProbeRate(t.Context(), account, ip)
			denied := decision.Has(accessctl.ACRateLimited) && decision.RetryAfter > 0
			if denied != tt.denied || errs.IsKind(err, errs.KindInternal) != tt.failed || errors.Is(err, errStore) != tt.failed {
				t.Fatalf("ProbeRate = (%+v, %v), want denied=%v, store error=%v", decision, err, tt.denied, tt.failed)
			}
			if !tt.failed && err != nil {
				t.Fatal(err)
			}
			if !tt.denied && !tt.failed && decision.Action != accessctl.ACAllowed {
				t.Fatalf("ProbeRate action = %v, want ACAllowed", decision.Action)
			}
			if store.calls != len(tt.replies) {
				t.Fatalf("Redis calls = %d, want %d", store.calls, len(tt.replies))
			}
		})
	}
}

func TestProbeAndStrikeAggregateBitmaskActions(t *testing.T) {
	t.Parallel()
	releaseMs := time.Now().Add(-40 * time.Second).UnixMilli()
	policy := accessctl.NewPolicy("ac:login:fail:abc").
		FailWindow(time.Minute).
		On(3, actionChallenge).
		On(4, actionAudit).
		On(5, accessctl.ACRateLimited)

	t.Run("probe read-only bitmask aggregation", func(t *testing.T) {
		t.Parallel()
		store := &scriptedStore{
			t: t,
			replies: []storeReply{
				{value: []any{int64(2), int64(0)}},
				{value: []any{int64(3), int64(0)}},
				{value: []any{int64(4), int64(0)}},
				{value: []any{int64(5), releaseMs}},
			},
		}
		manager := accessctl.NewManager(throttle.NewThrottler(store))

		if d, err := manager.Probe(t.Context(), policy); err != nil || d.Action != accessctl.ACAllowed || d.RetryAfter != 0 {
			t.Fatalf("count=2 Probe = (%+v, %v), want ACAllowed", d, err)
		}
		if d, err := manager.Probe(t.Context(), policy); err != nil || d.Action != actionChallenge || d.RetryAfter != 0 {
			t.Fatalf("count=3 Probe = (%+v, %v), want actionChallenge", d, err)
		}
		if d, err := manager.Probe(t.Context(), policy); err != nil || d.Action != actionChallenge|actionAudit || d.RetryAfter != 0 {
			t.Fatalf("count=4 Probe = (%+v, %v), want actionChallenge|actionAudit", d, err)
		}
		d, err := manager.Probe(t.Context(), policy)
		want := actionChallenge | actionAudit | accessctl.ACRateLimited
		if err != nil || d.Action != want || d.RetryAfter < 19 || d.RetryAfter > 21 {
			t.Fatalf("count=5 Probe = (%+v, %v), want action=%b retryAfter=~20s", d, err, want)
		}
	})

	t.Run("strike write bitmask aggregation", func(t *testing.T) {
		t.Parallel()
		store := &scriptedStore{
			t: t,
			replies: []storeReply{
				{value: []any{int64(2), int64(0)}},
				{value: []any{int64(3), int64(0)}},
				{value: []any{int64(5), releaseMs}},
			},
		}
		manager := accessctl.NewManager(throttle.NewThrottler(store))

		if d, err := manager.Strike(t.Context(), policy); err != nil || d.Action != accessctl.ACAllowed || d.RetryAfter != 0 {
			t.Fatalf("count=2 Strike = (%+v, %v), want ACAllowed", d, err)
		}
		if d, err := manager.Strike(t.Context(), policy); err != nil || d.Action != actionChallenge || d.RetryAfter != 0 {
			t.Fatalf("count=3 Strike = (%+v, %v), want actionChallenge", d, err)
		}
		d, err := manager.Strike(t.Context(), policy)
		want := actionChallenge | actionAudit | accessctl.ACRateLimited
		if err != nil || d.Action != want || d.RetryAfter < 19 || d.RetryAfter > 21 {
			t.Fatalf("count=5 Strike = (%+v, %v), want action=%b retryAfter=~20s", d, err, want)
		}
	})
}

func TestZeroThresholdRules(t *testing.T) {
	t.Parallel()

	t.Run("all-zero rules short-circuit without store", func(t *testing.T) {
		t.Parallel()
		manager := accessctl.NewManager(throttle.NewThrottler(&scriptedStore{t: t}))
		policy := accessctl.NewPolicy("failure").FailWindow(time.Minute).
			On(0, actionChallenge).
			On(0, accessctl.ACRateLimited)
		want := actionChallenge | accessctl.ACRateLimited
		if d, err := manager.Probe(t.Context(), policy); err != nil || d.Action != want || d.RetryAfter != 60 {
			t.Fatalf("Probe = (%+v, %v), want action=%b retryAfter=60", d, err, want)
		}
		if d, err := manager.Strike(t.Context(), policy); err != nil || d.Action != want || d.RetryAfter != 60 {
			t.Fatalf("Strike = (%+v, %v), want action=%b retryAfter=60", d, err, want)
		}
	})

	t.Run("zero custom action combined with positive lock aggregates both at lock", func(t *testing.T) {
		t.Parallel()
		store := &scriptedStore{
			t: t,
			replies: []storeReply{
				{value: []any{int64(0), int64(0)}},
				{value: []any{int64(5), time.Now().Add(-10 * time.Second).UnixMilli()}},
			},
		}
		manager := accessctl.NewManager(throttle.NewThrottler(store))
		policy := accessctl.NewPolicy("email").FailWindow(time.Minute).
			On(0, actionChallenge).
			On(5, accessctl.ACRateLimited)
		if d, err := manager.Probe(t.Context(), policy); err != nil || d.Action != actionChallenge {
			t.Fatalf("count=0 Probe = (%+v, %v), want actionChallenge", d, err)
		}
		if d, err := manager.Probe(t.Context(), policy); err != nil || d.Action != actionChallenge|accessctl.ACRateLimited || d.RetryAfter <= 0 {
			t.Fatalf("count=5 Probe = (%+v, %v), want actionChallenge|ACRateLimited", d, err)
		}
	})
}

func TestRulePolicyValidation(t *testing.T) {
	t.Parallel()
	manager := accessctl.NewManager(throttle.NewThrottler(&scriptedStore{t: t}))
	invalid := []*accessctl.Policy{
		nil,
		accessctl.NewPolicy("").FailWindow(time.Minute).On(3, accessctl.ACRateLimited),
		accessctl.NewPolicy("k").On(3, accessctl.ACRateLimited),
		accessctl.NewPolicy("k").FailWindow(time.Minute),
		accessctl.NewPolicy("k").FailWindow(time.Minute).On(-1, actionChallenge),
		accessctl.NewPolicy("k").FailWindow(time.Minute).On(3, accessctl.ACAllowed),
	}
	for _, p := range invalid {
		if _, err := manager.Probe(t.Context(), p); err == nil {
			t.Fatalf("Probe(%+v) error = nil, want validation error", p)
		}
		if _, err := manager.Strike(t.Context(), p); err == nil {
			t.Fatalf("Strike(%+v) error = nil, want validation error", p)
		}
	}
}

func TestProbeAndStrikePropagateStoreErrors(t *testing.T) {
	t.Parallel()
	store := &scriptedStore{t: t, replies: []storeReply{{err: errStore}, {err: errStore}}}
	manager := accessctl.NewManager(throttle.NewThrottler(store))
	policy := accessctl.NewPolicy("failure").FailWindow(time.Minute).
		On(2, actionChallenge).
		On(5, accessctl.ACRateLimited)
	if d, err := manager.Probe(t.Context(), policy); d.Action != accessctl.ACAllowed || !errs.IsKind(err, errs.KindInternal) || !errors.Is(err, errStore) {
		t.Fatalf("Probe = (%+v, %v), want store error", d, err)
	}
	if d, err := manager.Strike(t.Context(), policy); d.Action != accessctl.ACAllowed || !errs.IsKind(err, errs.KindInternal) || !errors.Is(err, errStore) {
		t.Fatalf("Strike = (%+v, %v), want store error", d, err)
	}
}

func TestMalformedRedisRepliesAreNotDecisions(t *testing.T) {
	t.Parallel()
	store := &scriptedStore{t: t, replies: []storeReply{
		{value: []any{int64(1), "bad index", nil}},
		{value: []any{int64(0)}},
		{value: "non-numeric count"},
	}}
	manager := accessctl.NewManager(throttle.NewThrottler(store))
	policy := accessctl.NewPolicy("test").
		RateLimits(map[string]int{"1m": 2}).
		FailWindow(time.Minute).
		On(2, accessctl.ACRateLimited)
	if _, err := manager.ProbeRate(t.Context(), policy); err == nil {
		t.Fatal("ProbeRate accepted a malformed Redis reply")
	}
	if _, err := manager.Probe(t.Context(), policy); err == nil {
		t.Fatal("Probe accepted a malformed Redis reply")
	}
	if _, err := manager.Strike(t.Context(), policy); err == nil {
		t.Fatal("Strike accepted a malformed Redis reply")
	}
}

func TestResetDeletesKeyAndPropagatesStoreErrors(t *testing.T) {
	t.Parallel()
	store := &scriptedStore{t: t}
	manager := accessctl.NewManager(throttle.NewThrottler(store))

	if err := manager.Reset(t.Context(), ""); err == nil {
		t.Fatal("Reset(empty) error = nil, want validation error")
	}
	if err := manager.Reset(t.Context(), "ac:login:fail:abc"); err != nil {
		t.Fatalf("Reset() error = %v", err)
	}
	if len(store.delKeys) != 1 || store.delKeys[0] != "ac:login:fail:abc" {
		t.Fatalf("Del keys = %v, want [ac:login:fail:abc]", store.delKeys)
	}

	failing := &scriptedStore{t: t, delError: errStore}
	failingManager := accessctl.NewManager(throttle.NewThrottler(failing))
	if err := failingManager.Reset(t.Context(), "ac:login:fail:abc"); !errs.IsKind(err, errs.KindInternal) || !errors.Is(err, errStore) {
		t.Fatalf("Reset(store error) = %v, want internal error wrapping errStore", err)
	}
}
