// Package memory provides a process-local, in-memory implementation of
// auth.PolicyLimiter using fixed windows. It is not distributed: state lives
// in a single process and is lost on restart. Use a shared backend when
// limits must hold across processes.
package memory

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/neghi14/any-auth"
)

// ErrInvalidLimit is returned when a Limit has non-positive Requests or Window.
var ErrInvalidLimit = errors.New("limiter: invalid limit")

var _ auth.PolicyLimiter = (*Limiter)(nil)

// bucketID keys state by both the caller key and the requested budget, so the
// same key under different limits is tracked independently.
type bucketID struct {
	key      string
	requests int
	window   time.Duration
}

type window struct {
	start time.Time
	count int
}

// Limiter is a concurrency-safe fixed-window limiter. Its state is local to
// the process that created it.
type Limiter struct {
	mu      sync.Mutex
	now     func() time.Time
	entries map[bucketID]*window
}

// Option customizes a Limiter.
type Option func(*Limiter)

// WithClock overrides the clock used to advance windows. It is primarily
// useful for testing without sleeping.
func WithClock(now func() time.Time) Option {
	return func(l *Limiter) { l.now = now }
}

// New returns an empty limiter using time.Now as its clock.
func New(opts ...Option) *Limiter {
	l := &Limiter{now: time.Now, entries: make(map[bucketID]*window)}
	for _, opt := range opts {
		if opt != nil {
			opt(l)
		}
	}
	return l
}

// AllowPolicy atomically records one request for key under limit. The window
// starts at the first request and resets once limit.Window elapses. A
// canceled context returns ctx.Err(); an invalid limit returns ErrInvalidLimit.
func (l *Limiter) AllowPolicy(ctx context.Context, key string, limit auth.Limit) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if limit.Requests <= 0 || limit.Window <= 0 {
		return false, fmt.Errorf("%w: requests=%d window=%s", ErrInvalidLimit, limit.Requests, limit.Window)
	}

	now := l.now()
	id := bucketID{key: key, requests: limit.Requests, window: limit.Window}

	l.mu.Lock()
	defer l.mu.Unlock()

	w := l.entries[id]
	if w == nil || !now.Before(w.start.Add(limit.Window)) {
		l.entries[id] = &window{start: now, count: 1}
		return true, nil
	}
	if w.count >= limit.Requests {
		return false, nil
	}
	w.count++
	return true, nil
}

// Prune removes buckets whose windows have elapsed at now, bounding memory
// when keys are one-off. It returns the number of buckets removed.
func (l *Limiter) Prune(now time.Time) int {
	l.mu.Lock()
	defer l.mu.Unlock()

	removed := 0
	for id, w := range l.entries {
		if !now.Before(w.start.Add(id.window)) {
			delete(l.entries, id)
			removed++
		}
	}
	return removed
}
