package auth

import (
	"errors"
	"fmt"
	"time"
)

type Option func(*Auth) error

func WithIdentifier(kind Kind) Option {
	return func(a *Auth) error {
		if !kind.Valid() {
			return ErrInvalidKind
		}
		a.kind = kind
		return nil
	}
}

func WithPhoneRegion(region string) Option {
	return func(a *Auth) error {
		a.phoneRegion = region
		return nil
	}
}

func WithCredential(credential Credential) Option {
	return func(a *Auth) error {
		if credential == nil {
			return errors.New("auth: credential is required")
		}
		method := credential.Method()
		if method == "" {
			return errors.New("auth: credential method is required")
		}
		if _, exists := a.credentials[method]; exists {
			return fmt.Errorf("auth: credential %q is already registered", method)
		}
		a.credentials[method] = credential
		return nil
	}
}

func WithVerification(verification Verification) Option {
	return func(a *Auth) error {
		if verification == nil {
			return errors.New("auth: verification is required")
		}
		method := verification.Method()
		if method == "" {
			return errors.New("auth: verification method is required")
		}
		if _, exists := a.verifications[method]; exists {
			return fmt.Errorf("auth: verification %q is already registered", method)
		}
		a.verifications[method] = verification
		return nil
	}
}

func WithOAuth(provider OAuth) Option {
	return func(a *Auth) error {
		if provider == nil {
			return errors.New("auth: oauth provider is required")
		}
		name := provider.Provider()
		if name == "" {
			return errors.New("auth: oauth provider name is required")
		}
		if _, exists := a.oauth[name]; exists {
			return fmt.Errorf("auth: oauth provider %q is already registered", name)
		}
		a.oauth[name] = provider
		return nil
	}
}

func WithSessionTTL(ttl time.Duration) Option {
	return func(a *Auth) error {
		if ttl <= 0 {
			return errors.New("auth: session ttl must be positive")
		}
		a.sessionTTL = ttl
		return nil
	}
}

func WithMaxVerificationAttempts(attempts int) Option {
	return func(a *Auth) error {
		if attempts <= 0 {
			return errors.New("auth: verification attempts must be positive")
		}
		a.maxVerificationAttempts = attempts
		return nil
	}
}

func WithLimiter(limiter Limiter) Option {
	return func(a *Auth) error {
		a.limiter = limiter
		return nil
	}
}

func WithOAuthStateKey(key []byte) Option {
	return func(a *Auth) error {
		if len(key) < 32 {
			return errors.New("auth: oauth state key must be at least 32 bytes")
		}
		a.oauthStateKey = append([]byte(nil), key...)
		return nil
	}
}

func WithClock(now func() time.Time) Option {
	return func(a *Auth) error {
		if now == nil {
			return errors.New("auth: clock is required")
		}
		a.now = now
		return nil
	}
}

// WithAudienceRequired binds sessions to an application-defined audience and
// requires that audience on every audience-aware session API.
func WithAudienceRequired() Option {
	return func(a *Auth) error {
		a.audienceRequired = true
		return nil
	}
}

// WithIdleTimeout slides the idle expiry of active sessions after validation.
func WithIdleTimeout(d time.Duration) Option {
	return func(a *Auth) error {
		if d <= 0 {
			return errors.New("auth: idle timeout must be positive")
		}
		a.idleTimeout = d
		return nil
	}
}

// WithSessionRenewal enables extending a session's access expiry up to a hard
// absolute lifetime measured from issuance.
func WithSessionRenewal(ttl, maxLifetime time.Duration) Option {
	return func(a *Auth) error {
		if ttl <= 0 || maxLifetime <= 0 || maxLifetime < ttl {
			return errors.New("auth: invalid session renewal lifetimes")
		}
		a.sessionRenewalTTL = ttl
		a.sessionRenewalMaxLifetime = maxLifetime
		return nil
	}
}

// WithRefreshTokens enables refresh-token rotation sessions.
func WithRefreshTokens(policy RefreshPolicy) Option {
	return func(a *Auth) error {
		if policy.TokenTTL <= 0 || policy.MaxLifetime <= 0 || policy.MaxLifetime < policy.TokenTTL {
			return errors.New("auth: invalid refresh policy")
		}
		a.refreshPolicy = &policy
		return nil
	}
}

// WithPolicyLimiter installs a limiter that receives a per-operation budget.
func WithPolicyLimiter(limiter PolicyLimiter) Option {
	return func(a *Auth) error {
		a.policyLimiter = limiter
		return nil
	}
}

// WithRateLimit configures the budget applied to one operation by a policy
// limiter. Operations without a budget are not enforced by that limiter.
func WithRateLimit(op Operation, limit Limit) Option {
	return func(a *Auth) error {
		if limit.Requests <= 0 || limit.Window <= 0 {
			return errors.New("auth: rate limit must be positive")
		}
		if a.rateLimits == nil {
			a.rateLimits = make(map[Operation]Limit)
		}
		a.rateLimits[op] = limit
		return nil
	}
}

// WithOAuthLinkingPolicy controls federated signup and explicit linking.
func WithOAuthLinkingPolicy(policy OAuthLinkingPolicy) Option {
	return func(a *Auth) error {
		a.oauthPolicy = policy
		return nil
	}
}
