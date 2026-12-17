# Rate limiting

Rate limiting is **optional**. The auth core throttles sensitive operations
through one of two interfaces. Identifiers are hashed with `auth.LimitKey`
before reaching the limiter, so raw emails/phones are not exposed to the
backend. A nil limiter allows everything.

## Legacy `Limiter` — optional

`auth.Limiter` is `Allow(ctx, key) (bool, error)`. Install it with
`WithLimiter`; it applies to every supported operation using a derived key.

```go
package ratelimiting

import (
	"context"
	"sync"

	auth "github.com/neghi14/any-auth"
)

type localLimiter struct {
	mu     sync.Mutex
	counts map[string]int
}

func (l *localLimiter) Allow(_ context.Context, key string) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.counts[key]++
	return l.counts[key] <= 5, nil
}

func withLegacyLimiter() auth.Option {
	return auth.WithLimiter(&localLimiter{counts: map[string]int{}})
}
```

## Per-operation budgets with `PolicyLimiter` — optional

`auth.PolicyLimiter` is `AllowPolicy(ctx, key, auth.Limit) (bool, error)`.
Install it with `WithPolicyLimiter` and give individual operations a budget with
`WithRateLimit(op, auth.Limit{Requests, Window})`. Important: a policy limiter
takes precedence over the legacy limiter and **only enforces operations with an
explicit budget**; operations without a budget are not limited by it (there is
no fallback to `WithLimiter`).

```go
package ratelimiting

import (
	"time"

	auth "github.com/neghi14/any-auth"
	"github.com/neghi14/any-auth/limiter/memory"
	"github.com/neghi14/any-auth/store/memstore"
)

func newLimitedAuth() (*auth.Auth, error) {
	return auth.New(
		memstore.New(),
		auth.WithIdentifier(auth.Email),
		auth.WithPolicyLimiter(memory.New()),
		auth.WithRateLimit(auth.OperationPasswordLogin, auth.Limit{Requests: 5, Window: time.Minute}),
		auth.WithRateLimit(auth.OperationOTPIssue, auth.Limit{Requests: 3, Window: 5 * time.Minute}),
		auth.WithRateLimit(auth.OperationOTPVerify, auth.Limit{Requests: 5, Window: 5 * time.Minute}),
		auth.WithRateLimit(auth.OperationRegistration, auth.Limit{Requests: 3, Window: time.Hour}),
	)
}

func key() string {
	// Non-reversible key safe to hand to a shared limiter backend.
	return auth.LimitKey(auth.OperationPasswordLogin, "user@example.com")
}
```

`limiter/memory` implements `PolicyLimiter` with process-local fixed windows;
call `Prune(now)` periodically to bound memory. It is **not distributed**: each
process keeps its own counters and state is lost on restart.

## Distributed requirement

For a multi-instance deployment, implement `PolicyLimiter` against a shared,
atomic backend (for example Redis `INCR` with expiry, or a database row). The
interface requires that `AllowPolicy` apply each `(key, limit)` atomically so
concurrent requests across processes cannot exceed the budget. A shared
implementation is a deployment requirement; the library does not ship one.
`memory.New()` is suitable only for single-process development and tests.
