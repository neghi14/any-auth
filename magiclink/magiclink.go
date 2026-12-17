// Package magiclink implements single-use email links as a verification.
package magiclink

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"

	"github.com/neghi14/any-auth"
)

var _ auth.VerificationPolicyProvider = (*Verification)(nil)

type Notify func(ctx context.Context, target auth.Target, challenge auth.ChallengeKey, token string) error

type Option func(*Verification) error

func WithTTL(ttl time.Duration) Option {
	return func(v *Verification) error {
		if ttl <= 0 {
			return errors.New("magiclink: ttl must be positive")
		}
		v.ttl = ttl
		return nil
	}
}

func WithNotify(notify Notify) Option {
	return func(v *Verification) error {
		if notify == nil {
			return errors.New("magiclink: notify is required")
		}
		v.notify = notify
		return nil
	}
}

func WithClock(now func() time.Time) Option {
	return func(v *Verification) error {
		if now == nil {
			return errors.New("magiclink: clock is required")
		}
		v.now = now
		return nil
	}
}

type Verification struct {
	ttl    time.Duration
	notify Notify
	now    func() time.Time
}

func New(opts ...Option) (*Verification, error) {
	v := &Verification{ttl: 15 * time.Minute, now: time.Now}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(v); err != nil {
			return nil, err
		}
	}
	if v.notify == nil {
		return nil, errors.New("magiclink: notify is required")
	}
	return v, nil
}

func (v *Verification) Method() auth.Method {
	return auth.MethodMagicLink
}

func (v *Verification) Purposes() []auth.Purpose {
	return []auth.Purpose{auth.PurposeLogin, auth.PurposeVerifyIdentifier, auth.PurposeResetPassword}
}

// VerificationPolicy reports the issuance and attempt policy to the core.
func (v *Verification) VerificationPolicy() auth.VerificationPolicy {
	return auth.VerificationPolicy{Supersede: true}
}

func (v *Verification) Start(_ context.Context, target auth.Target, _ auth.Purpose) (auth.VerificationRecord, auth.Delivery, error) {
	if target.Kind != auth.Email {
		return auth.VerificationRecord{}, nil, errors.New("magiclink: only email identifiers are supported")
	}
	raw, err := auth.NewToken()
	if err != nil {
		return auth.VerificationRecord{}, nil, fmt.Errorf("magiclink: generate token: %w", err)
	}
	verification := auth.VerificationRecord{
		SecretHash: auth.HashToken(raw),
		ExpiresAt:  v.now().UTC().Add(v.ttl),
	}
	delivery := auth.Delivery(func(ctx context.Context, challenge auth.ChallengeKey) error {
		return v.notify(ctx, target, challenge, raw)
	})
	return verification, delivery, nil
}

func (v *Verification) Verify(_ context.Context, verification auth.VerificationRecord, proof string) (bool, error) {
	want := auth.HashToken(proof)
	return subtle.ConstantTimeCompare([]byte(want), []byte(verification.SecretHash)) == 1, nil
}
