package auth

import (
	"context"
	"errors"
	"fmt"
)

// RefreshSession rotates a refresh token and returns a fresh token pair.
func (a *Auth) RefreshSession(ctx context.Context, refreshToken string) (SessionTokens, Session, error) {
	return a.refreshSession(ctx, refreshToken, "", false)
}

// RefreshSessionForAudience is the audience-aware form of RefreshSession.
func (a *Auth) RefreshSessionForAudience(ctx context.Context, refreshToken string, expected Audience) (SessionTokens, Session, error) {
	return a.refreshSession(ctx, refreshToken, expected, true)
}

func (a *Auth) refreshSession(ctx context.Context, refreshToken string, expected Audience, audienceAware bool) (SessionTokens, Session, error) {
	if a.refreshPolicy == nil {
		return SessionTokens{}, Session{}, ErrRefreshDisabled
	}
	store, ok := a.store.(RefreshSessionStore)
	if !ok {
		return SessionTokens{}, Session{}, ErrUnsupportedCapability
	}
	if refreshToken == "" {
		return SessionTokens{}, Session{}, ErrInvalidToken
	}
	refreshHash := HashRefreshToken(refreshToken)
	session, record, err := store.GetRefreshSessionByTokenHash(ctx, refreshHash)
	if errors.Is(err, ErrNotFound) {
		return SessionTokens{}, Session{}, ErrInvalidToken
	}
	if err != nil {
		return SessionTokens{}, Session{}, err
	}
	now := a.now().UTC()
	if record.ConsumedAt != nil {
		_ = store.RevokeRefreshSession(ctx, refreshHash)
		return SessionTokens{}, Session{}, ErrRefreshReplay
	}
	absolute := session.AbsoluteExpiry()
	if !now.Before(record.ExpiresAt) || !now.Before(absolute) ||
		(!session.IdleExpiresAt.IsZero() && !now.Before(session.IdleExpiresAt)) {
		_ = store.RevokeRefreshSession(ctx, refreshHash)
		return SessionTokens{}, Session{}, ErrSessionExpired
	}
	if audienceAware {
		if expected == "" || session.Audience == "" {
			return SessionTokens{}, Session{}, ErrAudienceRequired
		}
		if session.Audience != expected {
			return SessionTokens{}, Session{}, ErrAudienceMismatch
		}
	} else if a.audienceRequired {
		return SessionTokens{}, Session{}, ErrAudienceRequired
	}
	identity, err := a.store.GetIdentityByID(ctx, session.IdentityID)
	if errors.Is(err, ErrNotFound) {
		_ = store.RevokeRefreshSession(ctx, refreshHash)
		return SessionTokens{}, Session{}, ErrInvalidCredentials
	}
	if err != nil {
		return SessionTokens{}, Session{}, err
	}
	if !identity.Active() {
		_ = store.RevokeRefreshSession(ctx, refreshHash)
		return SessionTokens{}, Session{}, ErrIdentitySuspended
	}
	bearer, err := NewToken()
	if err != nil {
		return SessionTokens{}, Session{}, fmt.Errorf("auth: generate session token: %w", err)
	}
	nextRefresh, err := NewToken()
	if err != nil {
		return SessionTokens{}, Session{}, fmt.Errorf("auth: generate refresh token: %w", err)
	}
	next := session
	next.ExpiresAt = cappedExpiry(now, a.sessionTTL, absolute)
	next.LastActivityAt = now
	if a.idleTimeout > 0 {
		next.IdleExpiresAt = cappedExpiry(now, a.idleTimeout, absolute)
	}
	exchange := RefreshExchange{
		OldTokenHash:        refreshHash,
		NewSessionTokenHash: HashToken(bearer),
		NewRefreshTokenHash: HashRefreshToken(nextRefresh),
		Now:                 now,
		ExpiresAt:           next.ExpiresAt,
		IdleExpiresAt:       next.IdleExpiresAt,
		RefreshExpiresAt:    cappedExpiry(now, a.refreshPolicy.TokenTTL, absolute),
		ExpectedAudience:    expected,
		RequireAudience:     audienceAware,
	}
	if !audienceAware {
		exchange.ExpectedAudience = ""
	}
	updated, err := store.ExchangeRefreshToken(ctx, exchange)
	if err != nil {
		return SessionTokens{}, Session{}, err
	}
	return SessionTokens{SessionToken: bearer, RefreshToken: nextRefresh}, updated, nil
}

// RevokeRefreshToken revokes the session family owning a refresh token.
func (a *Auth) RevokeRefreshToken(ctx context.Context, refreshToken string) error {
	if a.refreshPolicy == nil {
		return ErrRefreshDisabled
	}
	store, ok := a.store.(RefreshSessionStore)
	if !ok {
		return ErrUnsupportedCapability
	}
	if refreshToken == "" {
		return ErrInvalidToken
	}
	return store.RevokeRefreshSession(ctx, HashRefreshToken(refreshToken))
}
