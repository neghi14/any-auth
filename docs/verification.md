# Verification: email, OTP, and TOTP

All three strategies below are **optional**. Verification strategies are pure:
they generate and check proofs but never own storage — the auth core persists
`VerificationRecord`s, so any configured `WithVerification` requires a store
implementing `auth.VerificationManager` and `auth.Transactor` (token consumption
and the resulting identity/session changes commit in one transaction). TOTP is a replay-protected credential
and additionally requires `auth.AtomicCredentialStore`. `auth.New` fails fast
with `ErrUnsupportedCapability` when a required capability is missing.

## Magic links (email) — optional

`magiclink.New` requires a `WithNotify` callback. The callback receives the
public `auth.ChallengeKey` and the raw proof token; both are needed in the link.
API responses should return only the challenge key, never the token.

```go
package verification

import (
	"context"
	"log"
	"time"

	auth "github.com/neghi14/any-auth"
	"github.com/neghi14/any-auth/magiclink"
	"github.com/neghi14/any-auth/store/memstore"
)

func newMagicAuth() (*auth.Auth, error) {
	links, err := magiclink.New(
		magiclink.WithTTL(15*time.Minute),
		magiclink.WithNotify(func(_ context.Context, target auth.Target, challenge auth.ChallengeKey, token string) error {
			// Email a link containing both the challenge key and the token.
			log.Printf("magic link for %s: https://app.example/consume?challenge=%s&token=%s", target.Identifier, challenge, token)
			return nil
		}),
	)
	if err != nil {
		return nil, err
	}
	return auth.New(
		memstore.New(),
		auth.WithIdentifier(auth.Email),
		auth.WithVerification(links),
	)
}

func requestLink(ctx context.Context, authn *auth.Auth, email string) (auth.ChallengeKey, error) {
	return authn.StartVerification(ctx, auth.MethodMagicLink, auth.PurposeLogin, email)
}

func consumeLink(ctx context.Context, authn *auth.Auth, challenge auth.ChallengeKey, token string) (auth.Result, error) {
	return authn.CompleteVerification(ctx, challenge, token)
}
```

`PurposeLogin` gets or creates a verified identity; `PurposeVerifyIdentifier`
and `PurposeResetPassword` act on an existing identity (and
`PurposeResetPassword` revokes all of that identity's sessions). Magic links
only support `auth.Email` targets; a phone identifier is rejected.

## OTP — optional; HMAC key required

`otp.New` requires **both** `WithHashKey` (a key ID plus a secret of at least 32
bytes) and `WithNotify`. Codes are HMAC-SHA256 values bound to the identifier,
purpose, and expiry; the stored hash is `v1.<keyID>.<base64-mac>`. The key ID is
stored with the hash so verification selects exactly one key instead of trying
every key. Without `WithHashKey`, `otp.New` returns an error.

```go
package verification

import (
	"context"
	"log"
	"time"

	auth "github.com/neghi14/any-auth"
	"github.com/neghi14/any-auth/otp"
	"github.com/neghi14/any-auth/store/memstore"
)

func newOTPAuth() (*auth.Auth, error) {
	codes, err := otp.New(
		// Required: the current signing key. ID is 1-64 URL-safe characters.
		otp.WithHashKey("otp-2026-01", []byte("0123456789abcdef0123456789abcdef")),
		// Verification-only keys retained while rolling to a new key.
		otp.WithPreviousHashKeys(otp.HashKey{
			ID:     "otp-2025-12",
			Secret: []byte("fedcba9876543210fedcba9876543210"),
		}),
		otp.WithTTL(5*time.Minute),
		otp.WithLength(6),
		otp.WithMaxAttempts(5),
		otp.WithCooldown(30*time.Second),
		otp.WithMaxPerWindow(5, time.Hour),
		otp.WithNotify(func(_ context.Context, target auth.Target, challenge auth.ChallengeKey, code string) error {
			log.Printf("OTP for %s: %s (challenge=%s)", target.Identifier, code, challenge)
			return nil
		}),
	)
	if err != nil {
		return nil, err
	}
	return auth.New(
		memstore.New(),
		auth.WithIdentifier(auth.Email),
		auth.WithVerification(codes),
	)
}

func requestCode(ctx context.Context, authn *auth.Auth, email string) (auth.ChallengeKey, error) {
	return authn.StartVerification(ctx, auth.MethodOTP, auth.PurposeLogin, email)
}

func checkCode(ctx context.Context, authn *auth.Auth, challenge auth.ChallengeKey, code string) (auth.Result, error) {
	return authn.CompleteVerification(ctx, challenge, code)
}
```

`WithCooldown`, `WithMaxPerWindow`, `WithMaxAttempts`, and `WithTTL` feed the
`auth.VerificationPolicy`; the `VerificationManager` store enforces cooldown and
per-window limits when issuing, supersedes prior unused challenges, and reserves
one attempt per `CompleteVerification`. A wrong code returns `ErrInvalidCode`.

**Key rotation:** keep previous keys registered with `WithPreviousHashKeys`
until every outstanding code issued under them has expired or been consumed;
they are never used to issue new codes. A hash whose key ID is not in the
current or previous set simply fails verification. Unkeyed/legacy OTP hashes
cannot be verified by this version — see [migration.md](migration.md).

## TOTP — optional; key required and atomic store required

`totp.New` requires `WithIssuer` and either `WithKey` (32 bytes, ID `default`)
or `WithKeyRing`. TOTP is a replay-protected credential, so the store must
implement `auth.AtomicCredentialStore`. Enrollment returns a `Setup` containing
the secret and provisioning URL; confirmation validates the first code; login
and step-up validate and consume a time step.

```go
package verification

import (
	"context"
	"log"

	auth "github.com/neghi14/any-auth"
	"github.com/neghi14/any-auth/store/memstore"
	"github.com/neghi14/any-auth/totp"
)

func newTOTPAuth() (*auth.Auth, error) {
	twoFactor, err := totp.New(
		totp.WithIssuer("AnyAuth"),
		totp.WithKey([]byte("0123456789abcdef0123456789abcdef")), // 32 bytes
		totp.WithDigits(6),
		totp.WithPeriod(30),
		totp.WithSkew(1),
	)
	if err != nil {
		return nil, err
	}
	return auth.New(
		memstore.New(),
		auth.WithIdentifier(auth.Email),
		auth.WithCredential(twoFactor),
	)
}

func enroll(ctx context.Context, authn *auth.Auth, identityID string) (auth.Setup, error) {
	return authn.EnrollCredential(ctx, identityID, auth.MethodTOTP, "")
}

func confirm(ctx context.Context, authn *auth.Auth, identityID, firstCode string) error {
	return authn.ConfirmCredential(ctx, identityID, auth.MethodTOTP, firstCode)
}

func loginWithTOTP(ctx context.Context, authn *auth.Auth, email, code string) (auth.Result, error) {
	return authn.AuthenticateCredential(ctx, auth.MethodTOTP, email, code)
}

func stepUp(ctx context.Context, authn *auth.Auth, bearer, code string) (auth.Session, error) {
	return authn.StepUpSession(ctx, bearer, auth.MethodTOTP, code)
}
```

Show `Setup.Secret` / `Setup.URL` to the user once and store nothing yourself —
the core persists the credential record. Secrets are AES-GCM encrypted before
storage; the v2 blob carries a key ID and binds the identity and method, so a
secret cannot be moved between accounts. Replay state lives in the credential's
`Metadata` (`totp_last_step` and `totp_period`), updated with optimistic
concurrency; a reused or stale code never matches.

**Key rotation:** use `WithKeyRing(activeID, keys...)` to name the active key and
retain retired keys:

```go
package verification

import (
	"github.com/neghi14/any-auth/totp"
)

func rotatingKeys() totp.Option {
	return totp.WithKeyRing("2026-01",
		totp.Key{ID: "2026-01", Key: []byte("0123456789abcdef0123456789abcdef")},
		totp.Key{ID: "2025-12", Key: []byte("fedcba9876543210fedcba9876543210")},
	)
}
```

New and re-encrypted secrets use the active key; secrets sealed with a retired
key stay readable as long as that key remains in the ring and are transparently
re-sealed on the next successful confirm/verify. Keep retired keys until all
records have been re-sealed. A record with legacy `last_code` metadata or a
different `totp_period` returns `totp.ErrReenrollRequired` — re-enroll it rather
than trying to map the old replay state onto a time step.
