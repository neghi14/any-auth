package auth

import "errors"

var (
	ErrNotFound           = errors.New("auth: not found")
	ErrIdentifierTaken    = errors.New("auth: identifier already registered")
	ErrInvalidIdentifier  = errors.New("auth: invalid identifier")
	ErrInvalidKind        = errors.New("auth: invalid identifier kind")
	ErrInvalidStatus      = errors.New("auth: invalid status")
	ErrIdentitySuspended  = errors.New("auth: identity suspended")
	ErrInvalidCredentials = errors.New("auth: invalid credentials")
	ErrSessionNotFound    = errors.New("auth: session not found")
	ErrSessionExpired     = errors.New("auth: session expired")
	ErrInvalidToken       = errors.New("auth: invalid or expired token")
	ErrInvalidCode        = errors.New("auth: invalid code")
	ErrRateLimited        = errors.New("auth: rate limited")
	ErrUnsupportedMethod  = errors.New("auth: unsupported method")
	ErrUnsupportedPurpose = errors.New("auth: unsupported purpose")
	ErrOAuthState         = errors.New("auth: invalid oauth state")
	ErrConflict           = errors.New("auth: conflict")
)
