package auth

import (
	"context"
	"time"
)

// Transactor is implemented by stores that can execute a unit of work
// atomically. The callback receives a transaction-bound Store; returning an
// error rolls back every write. Implementations must not retry the callback.
type Transactor interface {
	WithTx(ctx context.Context, fn func(Store) error) error
}

// VerificationManager is the atomic verification contract. IssueVerification
// applies supersession and cooldown rules before inserting the record.
// Cooldown and MaxPerWindow are based on issuance history, not only on records
// still present: superseding, consuming, or deleting a token must not reset
// those limits. BeginVerificationAttempt atomically rejects used/expired or
// exhausted records and reserves one attempt; reaching the attempt limit must
// not delete the record because an already-reserved final attempt may still be
// completing. ConsumeVerification marks an unused, unexpired record used and
// fails with ErrInvalidToken if another caller already consumed it.
type VerificationManager interface {
	IssueVerification(ctx context.Context, record VerificationRecord, policy VerificationPolicy, now time.Time) error
	BeginVerificationAttempt(ctx context.Context, id string, maxAttempts int, now time.Time) (VerificationRecord, error)
	ConsumeVerification(ctx context.Context, id string, now time.Time) error
}

// AtomicCredentialStore adds optimistic concurrency to credential persistence.
// CompareAndSwapCredential updates the record only when its stored Version
// equals expectedVersion, increments the version, and returns the saved record.
// A mismatch returns ErrConflict.
type AtomicCredentialStore interface {
	CompareAndSwapCredential(ctx context.Context, record CredentialRecord, expectedVersion uint64) (CredentialRecord, error)
}

// ManagedSessionStore is the optional lifecycle contract for sessions. Stores
// that do not implement it remain usable for basic session-token flows when
// optional session features are disabled.
type ManagedSessionStore interface {
	SessionStore
	GetSessionByID(ctx context.Context, id string) (Session, error)
	ListSessionsByIdentity(ctx context.Context, identityID string) ([]Session, error)
	// UpdateSession applies mutable fields (AMR, metadata, expiry, idle
	// expiry, last activity) when expectedVersion matches and increments
	// Version. Identity, audience, mode, creation time, absolute cap, and the
	// token hash are immutable.
	UpdateSession(ctx context.Context, session Session, expectedVersion uint64) (Session, error)
	// RotateSessionToken atomically replaces oldTokenHash with newTokenHash.
	// It fails with ErrSessionNotFound if the old hash is not current and
	// ErrSessionExpired if the session is no longer valid at now.
	RotateSessionToken(ctx context.Context, sessionID, oldTokenHash, newTokenHash string, now time.Time) (Session, error)
	// DeleteSessionByIdentityAndID revokes one session only when it belongs to
	// identityID. It is idempotent.
	DeleteSessionByIdentityAndID(ctx context.Context, identityID, sessionID string) error
	// DeleteExpiredSessions removes sessions whose absolute or idle lifetime
	// has ended at now and returns the number removed. A refresh-capable session
	// whose short-lived access token has expired is not yet ended.
	DeleteExpiredSessions(ctx context.Context, now time.Time) (int, error)
}

// RefreshSessionRecord is one refresh token in a session's rotation family.
// Consumed records are retained as replay tombstones until the session ends.
type RefreshSessionRecord struct {
	SessionID  string
	TokenHash  string
	CreatedAt  time.Time
	ExpiresAt  time.Time
	ConsumedAt *time.Time
}

// RefreshExchange describes an atomic refresh-token rotation.
type RefreshExchange struct {
	OldTokenHash        string
	NewSessionTokenHash string
	NewRefreshTokenHash string
	Now                 time.Time
	ExpiresAt           time.Time
	IdleExpiresAt       time.Time
	RefreshExpiresAt    time.Time
	ExpectedAudience    Audience
	RequireAudience     bool
}

// RefreshSessionStore adds refresh-token sessions. ExchangeRefreshToken must
// atomically consume the old refresh token and rotate the session token. A
// consumed token is replay: the store revokes the whole session and returns
// ErrRefreshReplay. Expired sessions/tokens return ErrSessionExpired. Audience
// binding is checked before consuming a live token.
type RefreshSessionStore interface {
	ManagedSessionStore
	CreateSessionWithRefresh(ctx context.Context, session Session, sessionTokenHash, refreshTokenHash string, refreshExpiresAt time.Time) error
	// GetRefreshSessionByTokenHash returns the session and refresh record,
	// including consumed records, so the core can detect replay.
	GetRefreshSessionByTokenHash(ctx context.Context, refreshTokenHash string) (Session, RefreshSessionRecord, error)
	ExchangeRefreshToken(ctx context.Context, exchange RefreshExchange) (Session, error)
	// RevokeRefreshSession revokes the session owning the refresh token,
	// including a consumed token. It is idempotent.
	RevokeRefreshSession(ctx context.Context, refreshTokenHash string) error
}

// OAuthStateStore persists OAuth state. ConsumeOAuthState atomically matches
// every supplied binding and marks the record used; missing, used, expired, or
// mismatched state returns ErrOAuthState without consuming a live record whose
// bindings do not match.
type OAuthStateStore interface {
	SaveOAuthState(ctx context.Context, record OAuthStateRecord) error
	ConsumeOAuthState(ctx context.Context, stateHash, provider, redirectURI string, purpose OAuthStatePurpose, identityID string, now time.Time) (OAuthStateRecord, error)
	DeleteExpiredOAuthStates(ctx context.Context, now time.Time) (int, error)
}
