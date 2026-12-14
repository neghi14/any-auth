package auth

import "context"

// Limiter throttles sensitive authentication attempts. Implementations are
// supplied by the application (in-memory, database, or another backend).
type Limiter interface {
	Allow(ctx context.Context, key string) (bool, error)
}

// Allow applies a limiter when one is configured. A nil limiter allows all.
func Allow(ctx context.Context, limiter Limiter, key string) error {
	if limiter == nil {
		return nil
	}
	ok, err := limiter.Allow(ctx, key)
	if err != nil {
		return err
	}
	if !ok {
		return ErrRateLimited
	}
	return nil
}
