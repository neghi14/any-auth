package auth

import (
	"context"
	"time"
)

// Purpose is what a verification is for.
type Purpose string

const (
	PurposeLogin            Purpose = "login"
	PurposeVerifyIdentifier Purpose = "verify_identifier"
	PurposeResetPassword    Purpose = "reset_password"
)

// Target is the identifier a verification is sent to.
type Target struct {
	Kind       Kind
	Identifier string
}

// ChallengeKey is the public lookup key for a verification. It is not the
// verification's internal ID and is the only value returned to the client.
type ChallengeKey string

// Delivery is invoked after the core stores the challenge. The concrete
// verification closes over the generated proof; the core supplies the public
// challenge key so a magic link or reset response can hand it to the client.
type Delivery func(ctx context.Context, challenge ChallengeKey) error

// VerificationRecord is a short-lived verification. ID is internal; ChallengeKey
// is the public lookup key used to load the record when the user submits the
// proof. UsedAt is set when the verification is successfully consumed.
type VerificationRecord struct {
	ID           string
	ChallengeKey ChallengeKey
	Kind         Kind
	Identifier   string
	Method       Method
	Purpose      Purpose
	SecretHash   string
	Attempts     int
	UsedAt       *time.Time
	CreatedAt    time.Time
	ExpiresAt    time.Time
}

func (v VerificationRecord) Expired(now time.Time) bool {
	return !now.Before(v.ExpiresAt)
}

func (v VerificationRecord) Used() bool {
	return v.UsedAt != nil
}

// VerificationPolicy controls how the core issues and limits a verification.
// Zero values mean the Auth defaults are used; Supersede defaults to true when
// provided by a provider only if it explicitly sets it.
type VerificationPolicy struct {
	MaxAttempts  int
	Cooldown     time.Duration
	MaxPerWindow int
	Window       time.Duration
	Supersede    bool
}

// VerificationPolicyProvider lets a verification strategy supply its own
// issuance and attempt policy. It is optional.
type VerificationPolicyProvider interface {
	VerificationPolicy() VerificationPolicy
}

// Verification is a short-lived challenge producer and verifier: OTP or magic
// link. Implementations do not own storage; the auth core persists and
// consumes VerificationRecord values.
type Verification interface {
	Method() Method
	Purposes() []Purpose
	Start(ctx context.Context, target Target, purpose Purpose) (VerificationRecord, Delivery, error)
	Verify(ctx context.Context, verification VerificationRecord, proof string) (bool, error)
}
