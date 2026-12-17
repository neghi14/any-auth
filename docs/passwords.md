# Passwords

Passwords are **required only if you use password authentication**. The
`password` package uses Argon2id, enforces a policy at enrollment, and upgrades
hashes transparently on successful login.

## Policy and parameters

```go
package passwords

import (
	"context"
	"log"

	auth "github.com/neghi14/any-auth"
	"github.com/neghi14/any-auth/password"
	"github.com/neghi14/any-auth/store/memstore"
)

func newPasswordAuth() (*auth.Auth, error) {
	passwords, err := password.New(
		password.WithPolicy(password.Policy{
			MinLength:     12,
			MaxLength:     128,
			RequireUpper:  true,
			RequireLower:  true,
			RequireDigit:  true,
			RequireSymbol: false, // opt-in; predictable substitutions are common
		}),
		password.WithParams(password.Params{
			Memory:      64 * 1024, // KiB; default is 19 * 1024
			Iterations:  3,
			Parallelism: 2,
			SaltLength:  16,
			KeyLength:   32,
		}),
	)
	if err != nil {
		return nil, err
	}
	return auth.New(
		memstore.New(),
		auth.WithIdentifier(auth.Email),
		auth.WithCredential(passwords),
	)
}

func register(ctx context.Context, authn *auth.Auth, email, secret string) (auth.Identity, error) {
	identity, _, err := authn.RegisterIdentity(ctx, email, auth.MethodPassword, secret)
	return identity, err
}

func login(ctx context.Context, authn *auth.Auth, email, secret string) (auth.Result, error) {
	return authn.AuthenticateCredential(ctx, auth.MethodPassword, email, secret)
}
```

- `DefaultPolicy()` is 10–128 characters with upper, lower, and digit required;
  a zero `Policy` is replaced by the default. `Policy.Validate` returns
  `password.ErrWeakPassword` when enrollment fails it.
- `DefaultParams()` mirrors `argon2id.DefaultParams` exactly, so existing
  hashes continue to verify. A zero field in a `Params` value falls back to the
  corresponding default. Out-of-range values are **rejected**, not silently
  lowered: memory must be within 19 * 1024 .. 4 * 1024 * 1024 KiB, iterations
  1..20, parallelism at least 1, salt length at least 16, and key length at
  least 32.
- `password.New` does not need any store capability beyond the base
  `auth.Store`. `RegisterIdentity` itself needs `auth.Transactor`.

## Hash upgrade — automatic on successful login

`WithParams` does two jobs: it sets the parameters used for new hashes and the
*desired* parameters used to decide whether a verified hash needs an upgrade.
On a successful `AuthenticateCredential`, the core parses the parameters
embedded in the stored Argon2id hash and rehashes **only when**:

1. the stored parameters differ from the configured ones, and
2. the configured parameters are at least as strong as the stored ones in every
   dimension (memory, iterations, parallelism, salt length, key length).

A hash is never downgraded, and a failed password never triggers a rehash. The
upgraded record is persisted through `AtomicCredentialStore.CompareAndSwapCredential`
when the store implements it, otherwise through `SaveCredential`; no extra
configuration is required. The user's password is unchanged.
