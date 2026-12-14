package auth

import (
	"context"
)

// IdentityStore persists identities. CreateIdentity must enforce a unique
// (kind, identifier) pair and return ErrIdentifierTaken on conflict.
type IdentityStore interface {
	CreateIdentity(ctx context.Context, identity Identity) error
	GetIdentityByID(ctx context.Context, id string) (Identity, error)
	GetIdentityByIdentifier(ctx context.Context, kind Kind, identifier string) (Identity, error)
	SetIdentityVerified(ctx context.Context, id string, verified bool) error
	SetIdentityStatus(ctx context.Context, id string, status Status) error
}

// CredentialStore persists credentials. SaveCredential upserts by ID and must
// enforce unique (identity_id, method) and (method, secret) pairs, returning
// ErrConflict on violation. GetCredentialBySecret is used for OAuth links and
// API keys. DeleteCredential is idempotent.
type CredentialStore interface {
	SaveCredential(ctx context.Context, credential CredentialRecord) error
	GetCredential(ctx context.Context, identityID string, method Method) (CredentialRecord, error)
	GetCredentialBySecret(ctx context.Context, method Method, secret string) (CredentialRecord, error)
	DeleteCredential(ctx context.Context, identityID string, method Method) error
}

// VerificationStore persists verification records. SaveVerification upserts by
// ID and must enforce a unique ChallengeKey, returning ErrConflict on
// violation. Delete is idempotent. Stores may clean up expired or used
// verification records at their own pace.
type VerificationStore interface {
	SaveVerification(ctx context.Context, verification VerificationRecord) error
	GetVerificationByChallenge(ctx context.Context, challenge ChallengeKey) (VerificationRecord, error)
	IncrementVerificationAttempts(ctx context.Context, id string) error
	DeleteVerification(ctx context.Context, id string) error
}

// SessionStore persists sessions by token hash. Implementations never receive
// the raw bearer token. Delete operations are idempotent.
type SessionStore interface {
	CreateSession(ctx context.Context, session Session, tokenHash string) error
	GetSessionByTokenHash(ctx context.Context, tokenHash string) (Session, error)
	UpdateSessionAMR(ctx context.Context, sessionID string, amr AMR) error
	DeleteSessionByTokenHash(ctx context.Context, tokenHash string) error
	DeleteSessionsByIdentity(ctx context.Context, identityID string) error
}

// Store is the single persistence contract implemented by the application.
type Store interface {
	IdentityStore
	CredentialStore
	VerificationStore
	SessionStore
}
