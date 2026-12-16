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
identity, session, err := authn.VerifySession(ctx, token)
if err != nil {
	log.Fatal(err)
}

log.Printf("session %s belongs to %s", session.ID, identity.Identifier)
```

### Examples

Runnable examples are available for several HTTP setups:

- [`examples/nethttp`](examples/nethttp) — full reference using only the standard library
- [`examples/chi`](examples/chi) — `go-chi/chi`
- [`examples/gin`](examples/gin) — Gin
- [`examples/echo`](examples/echo) — Echo

## License

MIT
