# Sessions

Sessions are server-side. The raw bearer token is never stored: only its
SHA-256 hash (`auth.HashToken`) is persisted as the lookup key. Session tokens
are opaque random strings — they are not JWTs and carry no client-readable
claims.

This guide uses one configured service:

```go
package sessions

import (
	"context"
	"log"
	"time"

	auth "github.com/neghi14/any-auth"
	"github.com/neghi14/any-auth/password"
	"github.com/neghi14/any-auth/store/memstore"
)

func newAuth() (*auth.Auth, error) {
	passwords, err := password.New()
	if err != nil {
		return nil, err
	}
	return auth.New(
		memstore.New(),
		auth.WithIdentifier(auth.Email),
		auth.WithCredential(passwords),
		auth.WithSessionTTL(24*time.Hour),
	)
}

func login(ctx context.Context, authn *auth.Auth, email, secret string) (auth.Result, error) {
	return authn.AuthenticateCredential(ctx, auth.MethodPassword, email, secret)
}
```

## Standard sessions — required

No optional configuration is needed. Issue with `IssueSession`; a zero TTL uses
the configured session TTL.

```go
package sessions

import (
	"context"

	auth "github.com/neghi14/any-auth"
)

func standardSession(ctx context.Context, authn *auth.Auth, result auth.Result) (string, auth.Session, error) {
	// ttl <= 0 uses the configured session TTL.
	return authn.IssueSession(ctx, result.Identity, result.AMR, 0)
}

func verify(ctx context.Context, authn *auth.Auth, bearer string) (auth.Identity, auth.Session, error) {
	return authn.VerifySession(ctx, bearer)
}

func revoke(ctx context.Context, authn *auth.Auth, bearer string) error {
	return authn.RevokeSession(ctx, bearer)
}

func revokeAll(ctx context.Context, authn *auth.Auth, identityID string) error {
	return authn.RevokeAllSessions(ctx, identityID)
}
```

`VerifySession` returns `ErrSessionNotFound`, `ErrSessionExpired`, or
`ErrIdentitySuspended` for unusable sessions. `Session.Expired(now)` covers the
access expiry, the absolute cap, and the idle deadline; `Session.Ended(now)`
covers only the absolute and idle lifetimes (the end of the whole family).
`Session.AbsoluteExpiry()` falls back to `ExpiresAt` when no absolute cap is set.

`StepUpSession` verifies an additional credential and adds its method to the
session's AMR (an identity can be suspended via `SetIdentityStatus` to cut off
existing sessions immediately):

```go
package sessions

import (
	"context"

	auth "github.com/neghi14/any-auth"
)

func stepUp(ctx context.Context, authn *auth.Auth, bearer, totpCode string) (auth.Session, error) {
	return authn.StepUpSession(ctx, bearer, auth.MethodTOTP, totpCode)
}
```

The base store is enough for standard sessions and step-up (when audience
enforcement and idle timeout are off). `RevokeSessionByID`, listing, and
rotation need `ManagedSessionStore`.

## Audience-bound sessions — optional

An `auth.Audience` is an opaque, application-defined context; the library never
interprets it. Enable enforcement with `WithAudienceRequired`, which requires a
`ManagedSessionStore`. Once enabled, plain `IssueSession` and `VerifySession`
return `ErrAudienceRequired`; use the audience-aware forms:

```go
package sessions

import (
	"context"
	"log"
	"time"

	auth "github.com/neghi14/any-auth"
	"github.com/neghi14/any-auth/password"
	"github.com/neghi14/any-auth/store/memstore"
)

const web auth.Audience = "web"

func newAudienceAuth() (*auth.Auth, error) {
	passwords, err := password.New()
	if err != nil {
		return nil, err
	}
	return auth.New(
		memstore.New(),
		auth.WithIdentifier(auth.Email),
		auth.WithCredential(passwords),
		auth.WithAudienceRequired(),
	)
}

func issueForWeb(ctx context.Context, authn *auth.Auth, result auth.Result) (string, auth.Session, error) {
	return authn.IssueSessionWithOptions(ctx, result.Identity, result.AMR, auth.SessionOptions{
		Audience: web,
		Metadata: auth.SessionMetadata{Device: "browser", IPAddress: "127.0.0.1"},
	})
}

func verifyForWeb(ctx context.Context, authn *auth.Auth, bearer string) (auth.Identity, auth.Session, error) {
	return authn.VerifySessionForAudience(ctx, bearer, web)
}
```

`IssueSessionWithOptions` uses the configured TTL when `TTL` is zero, and
`SessionOptions.Metadata` is non-authoritative context (device/IP/user agent)
you can display to users. A missing audience yields `ErrAudienceRequired`; a
different audience yields `ErrAudienceMismatch`. Equivalent `...ForAudience`
variants exist for `RenewSession`, `RotateSession`, `RefreshSession`,
`StepUpSession`, `StartOAuthLink`, and `CompleteOAuthLink`.

## Renewal, rotation, and idle — optional

`WithSessionRenewal(ttl, maxLifetime)` enables `RenewSession`, which extends the
access expiry up to the absolute cap measured from issuance. `WithIdleTimeout(d)`
slides `IdleExpiresAt` after successful verification. `RotateSession` atomically
replaces the bearer token; the old token becomes invalid as soon as one caller
wins, while the session ID and identity stay the same. All require a
`ManagedSessionStore`.

```go
package sessions

import (
	"context"
	"log"
	"time"

	auth "github.com/neghi14/any-auth"
	"github.com/neghi14/any-auth/password"
	"github.com/neghi14/any-auth/store/memstore"
)

func newManagedAuth() (*auth.Auth, error) {
	passwords, err := password.New()
	if err != nil {
		return nil, err
	}
	return auth.New(
		memstore.New(),
		auth.WithIdentifier(auth.Email),
		auth.WithCredential(passwords),
		auth.WithIdleTimeout(30*time.Minute),
		auth.WithSessionRenewal(15*time.Minute, 24*time.Hour),
	)
}

func renew(ctx context.Context, authn *auth.Auth, bearer string) (auth.Session, error) {
	return authn.RenewSession(ctx, bearer) // ErrRenewalDisabled if not configured
}

func rotate(ctx context.Context, authn *auth.Auth, bearer string) (string, auth.Session, error) {
	// Persist the new token and drop the old one; only one concurrent caller wins.
	return authn.RotateSession(ctx, bearer)
}

func list(ctx context.Context, authn *auth.Auth, identityID string) ([]auth.Session, error) {
	return authn.ListSessions(ctx, identityID) // filters ended sessions
}

func revokeOne(ctx context.Context, authn *auth.Auth, identityID, sessionID string) error {
	return authn.RevokeSessionByID(ctx, identityID, sessionID) // ownership-checked, idempotent
}

func cleanup(ctx context.Context, authn *auth.Auth, now time.Time) (int, error) {
	return authn.RevokeExpiredSessions(ctx, now) // absolute/idle ended, not merely access-expired
}
```

Renewal and rotation use optimistic concurrency (a `Version` field) and retry a
few times on conflict; expose the resulting `Session`/token to the client.
`RevokeExpiredSessions` intentionally keeps refresh-capable sessions whose
short-lived access token has expired but whose family is still alive.

## Refresh-token sessions — optional

Applications opt in with `WithRefreshTokens` and issue a pair with
`IssueSessionWithRefresh`. This requires a `RefreshSessionStore` (which embeds
`ManagedSessionStore`). `RefreshPolicy.TokenTTL` is the refresh token's
lifetime; `MaxLifetime` caps the entire session. The session token's lifetime is
the configured session TTL.

```go
package sessions

import (
	"context"
	"log"
	"time"

	auth "github.com/neghi14/any-auth"
	"github.com/neghi14/any-auth/password"
	"github.com/neghi14/any-auth/store/memstore"
)

func newRefreshAuth() (*auth.Auth, error) {
	passwords, err := password.New()
	if err != nil {
		return nil, err
	}
	return auth.New(
		memstore.New(),
		auth.WithIdentifier(auth.Email),
		auth.WithCredential(passwords),
		auth.WithSessionTTL(15*time.Minute),
		auth.WithRefreshTokens(auth.RefreshPolicy{
			TokenTTL:    7 * 24 * time.Hour,
			MaxLifetime: 30 * 24 * time.Hour,
		}),
	)
}

func issuePair(ctx context.Context, authn *auth.Auth, result auth.Result) (auth.SessionTokens, auth.Session, error) {
	return authn.IssueSessionWithRefresh(ctx, result.Identity, result.AMR, auth.SessionOptions{
		// Audience: "web", // required when WithAudienceRequired is enabled
	})
}

func refreshPair(ctx context.Context, authn *auth.Auth, refreshToken string) (auth.SessionTokens, auth.Session, error) {
	return authn.RefreshSession(ctx, refreshToken) // ForAudience form: RefreshSessionForAudience
}

func revokeFamily(ctx context.Context, authn *auth.Auth, refreshToken string) error {
	return authn.RevokeRefreshToken(ctx, refreshToken) // idempotent; works with a consumed token
}
```

Operational rules:

- Both tokens are opaque. Refresh tokens are stored under
  `auth.HashRefreshToken`, which is domain-separated from `HashToken`, so a
  refresh token is **never** accepted as a session bearer token by
  `VerifySession`.
- Each `RefreshSession` call consumes the old refresh token and returns a fresh
  pair. Consumed records are retained as tombstones until the session ends so
  replay can be detected.
- Replaying a consumed token returns `ErrRefreshReplay` and revokes the whole
  family. `ErrSessionExpired` (expired token, absolute, or idle deadline) also
  revokes. Audience binding is checked before a live token is consumed.
- `RefreshSessionForAudience(ctx, refreshToken, expected)` is the
  audience-aware form and is required when `WithAudienceRequired` is enabled.
- The store is responsible for making exchange atomic: exactly one concurrent
  caller may win. See [storage.md](storage.md).
