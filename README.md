# any-auth

`any-auth` is a Go authentication library that separates an identity from the profiles an application owns. It provides the building blocks for signing users in — passwords, one-time codes, magic links, TOTP, API keys, OAuth, and sessions — while leaving profiles, roles, permissions, and HTTP handling to your application.

## Requirements

- Go 1.27 or later
- A storage implementation (`store/memstore` is included for development and testing)
- Any HTTP framework or the standard library's `net/http`

## Usage

Install the module:

```sh
go get github.com/neghi14/any-auth
```

Configure the service with a store and the credential methods you want to use:

```go
package main

import (
	"context"
	"log"

	"github.com/neghi14/any-auth"
	"github.com/neghi14/any-auth/password"
	"github.com/neghi14/any-auth/store/memstore"
)

func main() {
	ctx := context.Background()

	passwords, err := password.New()
	if err != nil {
		log.Fatal(err)
	}

	authn, err := auth.New(
		memstore.New(),
		auth.WithIdentifier(auth.Email),
		auth.WithCredential(passwords),
	)
	if err != nil {
		log.Fatal(err)
	}

	identity, _, err := authn.RegisterIdentity(ctx, "user@example.com", auth.MethodPassword, "Correct-Horse-Battery-Staple-1")
	if err != nil {
		log.Fatal(err)
	}

	result, err := authn.AuthenticateCredential(ctx, auth.MethodPassword, "user@example.com", "Correct-Horse-Battery-Staple-1")
	if err != nil {
		log.Fatal(err)
	}

	token, _, err := authn.IssueSession(ctx, result.Identity, result.AMR, 0)
	if err != nil {
		log.Fatal(err)
	}

	log.Printf("identity %s signed in with token %s", identity.ID, token)
}
```

Use the issued token to resolve the current session on later requests:

```go
package main

import (
	"context"
	"log"

	"github.com/neghi14/any-auth"
)

func resolve(ctx context.Context, authn *auth.Auth, token string) error {
	identity, session, err := authn.VerifySession(ctx, token)
	if err != nil {
		return err
	}
	log.Printf("session %s belongs to %s", session.ID, identity.Identifier)
	return nil
}
```

### Examples

Runnable examples are available for several HTTP setups:

- [`examples/nethttp`](examples/nethttp) — full reference using only the standard library
- [`examples/chi`](examples/chi) — `go-chi/chi`
- [`examples/gin`](examples/gin) — Gin
- [`examples/echo`](examples/echo) — Echo

## Compatibility: required vs optional

The quickstart above is the whole "basic" path: password registration, password login, and opaque standard sessions. It needs **no optional configuration** — no audience, idle, renewal, or refresh options — and works as-is with `memstore.New()`, which implements every store interface.

For a custom store, the base `auth.Store` interface covers identity, credential, verification, and session CRUD. `RegisterIdentity` (and OAuth signup) additionally need `auth.Transactor` so that an identity and its first credential commit atomically. Everything beyond the basic path is opt-in, and `auth.New` fails fast with `ErrUnsupportedCapability` when a configured feature is missing its store capability:

| Feature | Option / API | Required store capability |
| --- | --- | --- |
| Email / OTP / magic-link verification | `WithVerification` | `VerificationManager` + `Transactor` |
| OAuth providers | `WithOAuth` + `WithOAuthStateKey` | `OAuthStateStore` (and `Transactor` for signup) |
| TOTP (replay-protected credential) | `WithCredential(totp)` | `AtomicCredentialStore` |
| Audience enforcement | `WithAudienceRequired` | `ManagedSessionStore` |
| Idle timeout | `WithIdleTimeout` | `ManagedSessionStore` |
| Renewal, rotation, listing, revoke-by-ID | `WithSessionRenewal`, `RotateSession`, `ListSessions`, `RevokeSessionByID` | `ManagedSessionStore` |
| Refresh-token sessions | `WithRefreshTokens` + `IssueSessionWithRefresh` | `RefreshSessionStore` |

Basic password + session code keeps working without any of these optional capabilities. See [docs/README.md](docs/README.md) for the full guide index.

## Sessions

### Standard sessions

`IssueSession` returns a random, opaque bearer token. Only its SHA-256 hash is persisted (`HashToken`); the raw token is returned to the caller once and never stored. `VerifySession` resolves the token to an `Identity` and `Session` and rejects unknown, expired, and suspended identities. `RevokeSession` (one token) and `RevokeAllSessions` (an identity) work with the base store. A session's AMR records *how* the identity proved itself; roles and permissions belong in your application's profile data.

### Audience-bound sessions (optional)

An audience is an application-defined context that the library treats as opaque. With `WithAudienceRequired`, plain `IssueSession` and `VerifySession` are rejected; issue and verify with the audience-aware APIs (`IssueSessionWithOptions` / `VerifySessionForAudience`, and the `...ForAudience` variants for renewal, rotation, refresh, step-up, and OAuth linking). Audience-bound sessions require a `ManagedSessionStore`.

### Renewal, rotation, and idle (optional)

`WithSessionRenewal(ttl, maxLifetime)` enables `RenewSession`, which extends a session's access expiry up to a hard absolute cap measured from issuance. `WithIdleTimeout(d)` slides an idle deadline after each successful verification. `RotateSession` atomically replaces the bearer token: the old token stops working as soon as one caller wins, while the logical session is unchanged. `ListSessions`, `RevokeSessionByID`, and `RevokeExpiredSessions` manage the lifecycle. All of these require a `ManagedSessionStore`.

### Refresh-token sessions (optional)

Applications opt in with `WithRefreshTokens(policy)` and issue a pair with `IssueSessionWithRefresh`. The session token is opaque and short-lived; the refresh token is a separate opaque credential stored under a domain-separated hash (`HashRefreshToken`) and rotates on each `RefreshSession` call. Refresh tokens are **never accepted as session bearer tokens** — presenting one to `VerifySession` cannot resolve a session. Reusing a consumed refresh token revokes the whole session family and returns `ErrRefreshReplay`; `RevokeRefreshToken` revokes a family on demand. Refresh sessions require a `RefreshSessionStore`.

## License

MIT
