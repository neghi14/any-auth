package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"time"
)

// Limiter throttles sensitive authentication attempts. Implementations are
// supplied by the application (in-memory, database, or another backend).
type Limiter interface {
	Allow(ctx context.Context, key string) (bool, error)
}

// Limit is a request budget over a fixed window.
type Limit struct {
	Requests int
	Window   time.Duration
}

// PolicyLimiter is an optional, backend-neutral limiter that receives the
// requested budget. Implementations must apply each key/limit atomically and
// may be shared across processes.
type PolicyLimiter interface {
	AllowPolicy(ctx context.Context, key string, limit Limit) (bool, error)
}

// Operation identifies an independently rate-limited authentication action.
type Operation string

const (
	OperationPasswordLogin  Operation = "password_login"
	OperationOTPIssue       Operation = "otp_issue"
	OperationOTPVerify      Operation = "otp_verify"
	OperationMagicLinkIssue Operation = "magiclink_issue"
	OperationPasswordReset  Operation = "password_reset"
	OperationTOTPVerify     Operation = "totp_verify"
	OperationOAuthStart     Operation = "oauth_start"
	OperationOAuthComplete  Operation = "oauth_complete"
	OperationRegistration   Operation = "registration"
	OperationVerification   Operation = "verification"
	OperationStepUp         Operation = "step_up"
)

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

// AllowPolicy applies a policy limiter when one is configured.
func AllowPolicy(ctx context.Context, limiter PolicyLimiter, key string, limit Limit) error {
	if limiter == nil {
		return nil
	}
	ok, err := limiter.AllowPolicy(ctx, key, limit)
	if err != nil {
		return err
	}
	if !ok {
		return ErrRateLimited
	}
	return nil
}

// LimitKey derives a non-reversible key so identifier values are not exposed
// to the limiter backend.
func LimitKey(operation Operation, subject string) string {
	sum := sha256.Sum256([]byte(string(operation) + "\x00" + subject))
	return string(operation) + ":" + hex.EncodeToString(sum[:16])
}
