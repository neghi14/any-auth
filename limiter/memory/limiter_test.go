package memory_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/neghi14/any-auth"
	"github.com/neghi14/any-auth/limiter/memory"
)

func TestAllowPolicyBudget(t *testing.T) {
	l := memory.New()
	limit := auth.Limit{Requests: 2, Window: time.Minute}
	for i, want := range []bool{true, true, false} {
		got, err := l.AllowPolicy(context.Background(), "key", limit)
		if err != nil || got != want {
			t.Fatalf("call %d: got (%v,%v), want (%v,nil)", i, got, err, want)
		}
	}
}

func TestWindowReset(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l := memory.New(memory.WithClock(func() time.Time { return now }))
	limit := auth.Limit{Requests: 1, Window: time.Minute}

	if ok, _ := l.AllowPolicy(context.Background(), "key", limit); !ok {
		t.Fatal("first request should be allowed")
	}
	if ok, _ := l.AllowPolicy(context.Background(), "key", limit); ok {
		t.Fatal("request inside the window should be rejected")
	}

	now = now.Add(limit.Window - time.Nanosecond)
	if ok, _ := l.AllowPolicy(context.Background(), "key", limit); ok {
		t.Fatal("window has not elapsed yet")
	}

	now = now.Add(time.Nanosecond)
	if ok, _ := l.AllowPolicy(context.Background(), "key", limit); !ok {
		t.Fatal("request after the window should be allowed")
	}
}

func TestSeparateKeysIndependent(t *testing.T) {
	l := memory.New()
	limit := auth.Limit{Requests: 1, Window: time.Minute}
	if ok, _ := l.AllowPolicy(context.Background(), "a", limit); !ok {
		t.Fatal("first request for a should be allowed")
	}
	if ok, _ := l.AllowPolicy(context.Background(), "a", limit); ok {
		t.Fatal("second request for a should be rejected")
	}
	if ok, _ := l.AllowPolicy(context.Background(), "b", limit); !ok {
		t.Fatal("key b should have its own budget")
	}
}

func TestConcurrentNeverExceedsBudget(t *testing.T) {
	const (
		budget = 25
		total  = 200
	)
	l := memory.New()
	limit := auth.Limit{Requests: budget, Window: time.Minute}

	var allowed atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			ok, err := l.AllowPolicy(context.Background(), "key", limit)
			if err != nil {
				t.Errorf("AllowPolicy: %v", err)
			}
			if ok {
				allowed.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := allowed.Load(); got != budget {
		t.Fatalf("allowed %d requests, want exactly %d", got, budget)
	}
}

func TestInvalidLimit(t *testing.T) {
	l := memory.New()
	for _, limit := range []auth.Limit{
		{Requests: 0, Window: time.Minute},
		{Requests: -1, Window: time.Minute},
		{Requests: 1, Window: 0},
		{Requests: 1, Window: -time.Second},
	} {
		ok, err := l.AllowPolicy(context.Background(), "key", limit)
		if ok || !errors.Is(err, memory.ErrInvalidLimit) {
			t.Fatalf("limit %+v: got (%v,%v), want (false,ErrInvalidLimit)", limit, ok, err)
		}
	}
}

func TestCanceledContext(t *testing.T) {
	l := memory.New()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	ok, err := l.AllowPolicy(ctx, "key", auth.Limit{Requests: 1, Window: time.Minute})
	if ok || !errors.Is(err, context.Canceled) {
		t.Fatalf("got (%v,%v), want (false,context.Canceled)", ok, err)
	}
}

func TestPrune(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l := memory.New(memory.WithClock(func() time.Time { return now }))
	limit := auth.Limit{Requests: 1, Window: time.Minute}
	if _, err := l.AllowPolicy(context.Background(), "key", limit); err != nil {
		t.Fatal(err)
	}
	if removed := l.Prune(now); removed != 0 {
		t.Fatalf("pruned an unexpired bucket: %d", removed)
	}
	if removed := l.Prune(now.Add(limit.Window)); removed != 1 {
		t.Fatalf("pruned %d buckets, want 1", removed)
	}
}
