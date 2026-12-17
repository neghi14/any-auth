package auth

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// IssueSession creates a session for an identity obtained from this package.
// Audience-bound sessions must be issued with IssueSessionWithOptions.
func (a *Auth) IssueSession(ctx context.Context, identity Identity, amr AMR, ttl time.Duration) (string, Session, error) {
	if a.audienceRequired {
		return "", Session{}, ErrAudienceRequired
	}
	if ttl <= 0 {
		ttl = a.sessionTTL
	}
	return a.IssueSessionWithOptions(ctx, identity, amr, SessionOptions{TTL: ttl})
}

// IssueSessionWithOptions issues a standard-mode session with the supplied
// optional fields. Its TTL defaults to the configured session TTL.
func (a *Auth) IssueSessionWithOptions(ctx context.Context, identity Identity, amr AMR, opts SessionOptions) (string, Session, error) {
	if identity.ID == "" {
		return "", Session{}, ErrNotFound
	}
	if !identity.Active() {
		return "", Session{}, ErrIdentitySuspended
	}
	if a.audienceRequired && opts.Audience == "" {
		return "", Session{}, ErrAudienceRequired
	}
	if opts.Audience != "" || opts.Metadata != (SessionMetadata{}) {
		if _, ok := a.store.(ManagedSessionStore); !ok {
			return "", Session{}, ErrUnsupportedCapability
		}
	}
	ttl := opts.TTL
	if ttl <= 0 {
		ttl = a.sessionTTL
	}
	bearer, err := NewToken()
	if err != nil {
		return "", Session{}, fmt.Errorf("auth: generate session token: %w", err)
	}
	id, err := newID("ses_")
	if err != nil {
		return "", Session{}, fmt.Errorf("auth: generate session id: %w", err)
	}
	now := a.now().UTC()
	session := a.newSession(id, identity.ID, opts.Audience, amr, SessionModeStandard, opts.Metadata, now.Add(ttl), now)
	if err := a.store.CreateSession(ctx, session, HashToken(bearer)); err != nil {
		return "", Session{}, err
	}
	return bearer, session, nil
}

// IssueSessionWithRefresh issues a refresh-token session and returns both
// bearer tokens. The access-token lifetime is the configured session TTL.
func (a *Auth) IssueSessionWithRefresh(ctx context.Context, identity Identity, amr AMR, opts SessionOptions) (SessionTokens, Session, error) {
	if a.refreshPolicy == nil {
		return SessionTokens{}, Session{}, ErrRefreshDisabled
	}
	store, ok := a.store.(RefreshSessionStore)
	if !ok {
		return SessionTokens{}, Session{}, ErrUnsupportedCapability
	}
	if identity.ID == "" {
		return SessionTokens{}, Session{}, ErrNotFound
	}
	if !identity.Active() {
		return SessionTokens{}, Session{}, ErrIdentitySuspended
	}
	if a.audienceRequired && opts.Audience == "" {
		return SessionTokens{}, Session{}, ErrAudienceRequired
	}
	now := a.now().UTC()
	id, err := newID("ses_")
	if err != nil {
		return SessionTokens{}, Session{}, fmt.Errorf("auth: generate session id: %w", err)
	}
	bearer, err := NewToken()
	if err != nil {
		return SessionTokens{}, Session{}, fmt.Errorf("auth: generate session token: %w", err)
	}
	refresh, err := NewToken()
	if err != nil {
		return SessionTokens{}, Session{}, fmt.Errorf("auth: generate refresh token: %w", err)
	}
	session := a.newSession(id, identity.ID, opts.Audience, amr, SessionModeRefresh, opts.Metadata, now.Add(a.sessionTTL), now)
	absolute := session.AbsoluteExpiry()
	refreshExpiry := now.Add(a.refreshPolicy.TokenTTL)
	if refreshExpiry.After(absolute) {
		refreshExpiry = absolute
	}
	err = store.CreateSessionWithRefresh(ctx, session, HashToken(bearer), HashRefreshToken(refresh), refreshExpiry)
	if err != nil {
		return SessionTokens{}, Session{}, err
	}
	return SessionTokens{SessionToken: bearer, RefreshToken: refresh}, session, nil
}

// newSession builds the common session fields. A configured renewal lifetime
// sets the absolute cap; idle expiry is always capped to that absolute bound.
func (a *Auth) newSession(id, identityID string, audience Audience, amr AMR, mode SessionMode, metadata SessionMetadata, expiresAt, now time.Time) Session {
	session := Session{
		ID:             id,
		IdentityID:     identityID,
		Audience:       audience,
		AMR:            amr.Merge(),
		Mode:           mode,
		Metadata:       metadata,
		CreatedAt:      now,
		ExpiresAt:      expiresAt,
		LastActivityAt: now,
	}
	if a.sessionRenewalMaxLifetime > 0 {
		session.AbsoluteExpiresAt = now.Add(a.sessionRenewalMaxLifetime)
	}
	if mode == SessionModeRefresh && a.refreshPolicy != nil {
		session.AbsoluteExpiresAt = now.Add(a.refreshPolicy.MaxLifetime)
	}
	if absolute := session.AbsoluteExpiry(); session.ExpiresAt.After(absolute) {
		session.ExpiresAt = absolute
	}
	if a.idleTimeout > 0 {
		session.IdleExpiresAt = cappedExpiry(now, a.idleTimeout, session.AbsoluteExpiry())
	}
	return session
}

func cappedExpiry(now time.Time, ttl time.Duration, absolute time.Time) time.Time {
	expiry := now.Add(ttl)
	if !absolute.IsZero() && expiry.After(absolute) {
		return absolute
	}
	return expiry
}

// verifySession loads and validates a session. Audience-aware callers supply
// the expected audience; the plain API rejects sessions when enforcement is on.
func (a *Auth) verifySession(ctx context.Context, bearer string, expected Audience, audienceAware bool) (Identity, Session, error) {
	if bearer == "" {
		return Identity{}, Session{}, ErrSessionNotFound
	}
	tokenHash := HashToken(bearer)
	session, err := a.store.GetSessionByTokenHash(ctx, tokenHash)
	if errors.Is(err, ErrNotFound) {
		return Identity{}, Session{}, ErrSessionNotFound
	}
	if err != nil {
		return Identity{}, Session{}, err
	}
	now := a.now().UTC()
	if audienceAware {
		if expected == "" || session.Audience == "" {
			return Identity{}, Session{}, ErrAudienceRequired
		}
		if session.Audience != expected {
			return Identity{}, Session{}, ErrAudienceMismatch
		}
	} else if a.audienceRequired {
		return Identity{}, Session{}, ErrAudienceRequired
	}
	if session.Expired(now) {
		return Identity{}, Session{}, ErrSessionExpired
	}
	identity, err := a.store.GetIdentityByID(ctx, session.IdentityID)
	if errors.Is(err, ErrNotFound) {
		return Identity{}, Session{}, ErrSessionNotFound
	}
	if err != nil {
		return Identity{}, Session{}, err
	}
	if !identity.Active() {
		return Identity{}, Session{}, ErrIdentitySuspended
	}
	if a.idleTimeout > 0 && !session.IdleExpiresAt.IsZero() {
		managed, ok := a.store.(ManagedSessionStore)
		if !ok {
			return Identity{}, Session{}, ErrUnsupportedCapability
		}
		for i := 0; i < 4; i++ {
			current, err := a.store.GetSessionByTokenHash(ctx, tokenHash)
			if errors.Is(err, ErrNotFound) {
				return Identity{}, Session{}, ErrSessionNotFound
			}
			if err != nil {
				return Identity{}, Session{}, err
			}
			if current.Expired(now) {
				return Identity{}, Session{}, ErrSessionExpired
			}
			current.LastActivityAt = now
			current.IdleExpiresAt = cappedExpiry(now, a.idleTimeout, current.AbsoluteExpiry())
			updated, err := managed.UpdateSession(ctx, current, current.Version)
			if errors.Is(err, ErrConflict) {
				continue
			}
			if errors.Is(err, ErrNotFound) {
				return Identity{}, Session{}, ErrSessionNotFound
			}
			if err != nil {
				return Identity{}, Session{}, err
			}
			return identity, updated, nil
		}
		return Identity{}, Session{}, ErrConflict
	}
	return identity, session, nil
}

func (a *Auth) VerifySession(ctx context.Context, bearer string) (Identity, Session, error) {
	return a.verifySession(ctx, bearer, "", false)
}

// VerifySessionForAudience validates a session against an explicit audience.
func (a *Auth) VerifySessionForAudience(ctx context.Context, bearer string, expected Audience) (Identity, Session, error) {
	return a.verifySession(ctx, bearer, expected, true)
}

// RenewSession extends a session's access expiry up to its absolute cap.
func (a *Auth) RenewSession(ctx context.Context, bearer string) (Session, error) {
	return a.renewSession(ctx, bearer, "", false)
}

// RenewSessionForAudience is the audience-aware form of RenewSession.
func (a *Auth) RenewSessionForAudience(ctx context.Context, bearer string, expected Audience) (Session, error) {
	return a.renewSession(ctx, bearer, expected, true)
}

func (a *Auth) renewSession(ctx context.Context, bearer string, expected Audience, audienceAware bool) (Session, error) {
	if a.sessionRenewalTTL <= 0 {
		return Session{}, ErrRenewalDisabled
	}
	managed, ok := a.store.(ManagedSessionStore)
	if !ok {
		return Session{}, ErrUnsupportedCapability
	}
	if _, _, err := a.verifySession(ctx, bearer, expected, audienceAware); err != nil {
		return Session{}, err
	}
	now := a.now().UTC()
	tokenHash := HashToken(bearer)
	for i := 0; i < 4; i++ {
		current, err := a.store.GetSessionByTokenHash(ctx, tokenHash)
		if errors.Is(err, ErrNotFound) {
			return Session{}, ErrSessionNotFound
		}
		if err != nil {
			return Session{}, err
		}
		if current.Expired(now) {
			return Session{}, ErrSessionExpired
		}
		expiry := cappedExpiry(now, a.sessionRenewalTTL, current.AbsoluteExpiry())
		if expiry.Before(current.ExpiresAt) {
			expiry = current.ExpiresAt
		}
		current.ExpiresAt = expiry
		current.LastActivityAt = now
		if a.idleTimeout > 0 {
			current.IdleExpiresAt = cappedExpiry(now, a.idleTimeout, current.AbsoluteExpiry())
		}
		updated, err := managed.UpdateSession(ctx, current, current.Version)
		if errors.Is(err, ErrConflict) {
			continue
		}
		if errors.Is(err, ErrNotFound) {
			return Session{}, ErrSessionNotFound
		}
		if err != nil {
			return Session{}, err
		}
		return updated, nil
	}
	return Session{}, ErrConflict
}

// RotateSession replaces a session's bearer token atomically. The old token is
// invalid as soon as one caller wins; the logical session is unchanged.
func (a *Auth) RotateSession(ctx context.Context, bearer string) (string, Session, error) {
	return a.rotateSession(ctx, bearer, "", false)
}

// RotateSessionForAudience is the audience-aware form of RotateSession.
func (a *Auth) RotateSessionForAudience(ctx context.Context, bearer string, expected Audience) (string, Session, error) {
	return a.rotateSession(ctx, bearer, expected, true)
}

func (a *Auth) rotateSession(ctx context.Context, bearer string, expected Audience, audienceAware bool) (string, Session, error) {
	managed, ok := a.store.(ManagedSessionStore)
	if !ok {
		return "", Session{}, ErrUnsupportedCapability
	}
	_, session, err := a.verifySession(ctx, bearer, expected, audienceAware)
	if err != nil {
		return "", Session{}, err
	}
	rotated, err := NewToken()
	if err != nil {
		return "", Session{}, fmt.Errorf("auth: generate session token: %w", err)
	}
	updated, err := managed.RotateSessionToken(ctx, session.ID, HashToken(bearer), HashToken(rotated), a.now().UTC())
	if err != nil {
		return "", Session{}, err
	}
	return rotated, updated, nil
}

// ListSessions returns the active sessions of an identity.
func (a *Auth) ListSessions(ctx context.Context, identityID string) ([]Session, error) {
	managed, ok := a.store.(ManagedSessionStore)
	if !ok {
		return nil, ErrUnsupportedCapability
	}
	all, err := managed.ListSessionsByIdentity(ctx, identityID)
	if err != nil {
		return nil, err
	}
	now := a.now().UTC()
	active := make([]Session, 0, len(all))
	for _, session := range all {
		if !session.Ended(now) {
			active = append(active, session)
		}
	}
	return active, nil
}

// RevokeSessionByID revokes one session owned by identityID.
func (a *Auth) RevokeSessionByID(ctx context.Context, identityID, sessionID string) error {
	managed, ok := a.store.(ManagedSessionStore)
	if !ok {
		return ErrUnsupportedCapability
	}
	return managed.DeleteSessionByIdentityAndID(ctx, identityID, sessionID)
}

// RevokeExpiredSessions removes every session expired at now.
func (a *Auth) RevokeExpiredSessions(ctx context.Context, now time.Time) (int, error) {
	managed, ok := a.store.(ManagedSessionStore)
	if !ok {
		return 0, ErrUnsupportedCapability
	}
	if now.IsZero() {
		now = a.now().UTC()
	}
	return managed.DeleteExpiredSessions(ctx, now)
}

func (a *Auth) RevokeSession(ctx context.Context, bearer string) error {
	if bearer == "" {
		return nil
	}
	return a.store.DeleteSessionByTokenHash(ctx, HashToken(bearer))
}

func (a *Auth) RevokeAllSessions(ctx context.Context, identityID string) error {
	if identityID == "" {
		return ErrNotFound
	}
	return a.store.DeleteSessionsByIdentity(ctx, identityID)
}
