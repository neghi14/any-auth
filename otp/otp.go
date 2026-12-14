// Package otp implements email or SMS one-time codes as a verification.
package otp

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/neghi14/any-auth"
)

type Notify func(ctx context.Context, target auth.Target, challenge auth.ChallengeKey, code string) error

type Option func(*Verification) error

func WithTTL(ttl time.Duration) Option {
	return func(v *Verification) error {
		if ttl <= 0 {
			return errors.New("otp: ttl must be positive")
		}
		v.ttl = ttl
		return nil
	}
}

func WithLength(length int) Option {
	return func(v *Verification) error {
		if length < 4 || length > 10 {
			return errors.New("otp: length must be between 4 and 10")
		}
		v.length = length
		return nil
	}
}

func WithNotify(notify Notify) Option {
	return func(v *Verification) error {
		if notify == nil {
			return errors.New("otp: notify is required")
		}
		v.notify = notify
		return nil
	}
}

func WithClock(now func() time.Time) Option {
	return func(v *Verification) error {
		if now == nil {
			return errors.New("otp: clock is required")
		}
		v.now = now
		return nil
	}
}

type Verification struct {
	ttl    time.Duration
	length int
	notify Notify
	now    func() time.Time
}

func New(opts ...Option) (*Verification, error) {
	v := &Verification{ttl: 5 * time.Minute, length: 6, now: time.Now}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(v); err != nil {
			return nil, err
		}
	}
	if v.notify == nil {
		return nil, errors.New("otp: notify is required")
	}
	return v, nil
}

func (v *Verification) Method() auth.Method {
	return auth.MethodOTP
}

func (v *Verification) Purposes() []auth.Purpose {
	return []auth.Purpose{auth.PurposeLogin, auth.PurposeVerifyIdentifier, auth.PurposeResetPassword}
}

func (v *Verification) Start(_ context.Context, target auth.Target, _ auth.Purpose) (auth.VerificationRecord, auth.Delivery, error) {
	code, err := v.code()
	if err != nil {
		return auth.VerificationRecord{}, nil, fmt.Errorf("otp: generate code: %w", err)
	}
	verification := auth.VerificationRecord{
		SecretHash: auth.HashToken(target.Identifier + ":" + code),
		ExpiresAt:  v.now().UTC().Add(v.ttl),
	}
	delivery := auth.Delivery(func(ctx context.Context, challenge auth.ChallengeKey) error {
		return v.notify(ctx, target, challenge, code)
	})
	return verification, delivery, nil
}

func (v *Verification) Verify(_ context.Context, verification auth.VerificationRecord, proof string) (bool, error) {
	want := auth.HashToken(verification.Identifier + ":" + proof)
	return subtle.ConstantTimeCompare([]byte(want), []byte(verification.SecretHash)) == 1, nil
}

func (v *Verification) code() (string, error) {
	limit := int64(1)
	for range v.length {
		limit *= 10
	}
	n, err := rand.Int(rand.Reader, big.NewInt(limit))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%0*d", v.length, n.Int64()), nil
}
