# OAuth

OAuth is **optional**. The auth core owns state and account linking; providers
are pure strategies that only produce authorization URLs and exchange codes for
an `auth.OAuthIdentity`.

Configuration requires three things: `WithOAuth(provider)` for each provider, a
`WithOAuthStateKey` of at least 32 bytes, and a store implementing
`auth.OAuthStateStore`. `auth.New` rejects the setup with
`ErrUnsupportedCapability` or an error if any are missing. OAuth signup also
needs `auth.Transactor`.

```go
package oauthguide

import (
	"context"
	"log"

	auth "github.com/neghi14/any-auth"
	"github.com/neghi14/any-auth/store/memstore"
)

func newOAuthAuth(provider auth.OAuth) (*auth.Auth, error) {
	return auth.New(
		memstore.New(),
		auth.WithIdentifier(auth.Email),
		auth.WithOAuth(provider),
		auth.WithOAuthStateKey([]byte("0123456789abcdef0123456789abcdef")),
	)
}
```

## Provider interface — required; PKCE optional

A provider must implement `auth.OAuth`. Implement `auth.OAuthPKCE` as well when
the provider supports PKCE; the core always uses the `S256` method and seals the
one-time verifier into the stored state with the state key.

```go
package oauthguide

import (
	"context"

	auth "github.com/neghi14/any-auth"
)

type provider struct{}

func (provider) Provider() string { return "demo" }

func (provider) AuthorizeURL(ctx context.Context, state, redirectURI string) (string, error) {
	// Build the provider's authorization URL carrying the opaque state.
	return "https://provider.example/authorize?state=" + state + "&redirect_uri=" + redirectURI, nil
}

func (provider) Exchange(ctx context.Context, code, redirectURI string) (auth.OAuthIdentity, error) {
	// Exchange the code with the provider and map it to an OAuthIdentity.
	return auth.OAuthIdentity{
		Provider:   "demo",
		Subject:    "provider-user-id",
		Kind:       auth.Email,
		Identifier: "user@example.com",
		Verified:   true,
	}, nil
}

// The optional PKCE capability. When present the core calls these instead.
type pkceProvider struct{ provider }

func (pkceProvider) AuthorizeURLWithPKCE(ctx context.Context, state, redirectURI, codeChallenge, method string) (string, error) {
	return "https://provider.example/authorize?state=" + state + "&code_challenge=" + codeChallenge + "&code_challenge_method=" + method, nil
}

func (p pkceProvider) ExchangeWithPKCE(ctx context.Context, code, redirectURI, codeVerifier string) (auth.OAuthIdentity, error) {
	// Send codeVerifier to the provider's token endpoint and map the result.
	return p.provider.Exchange(ctx, code, redirectURI) // demo: verifier not checked
}
```

Keep the real `Exchange` implementation free of hard-coded values; the snippet
above only shows the method signatures. `OAuthIdentity.Identifier` is
normalized with the configured `WithIdentifier`/`WithPhoneRegion`, and
`OAuthIdentity.Kind` must match the configured kind or
`ErrInvalidKind` is returned.

## Login flow: server-side state — required

`StartOAuth` generates an opaque random `state`, stores only its hash
(`auth.HashToken`) server-side, and returns the raw state plus the provider URL.
The state record has a 10-minute expiry, binds the provider, redirect URI,
purpose, and (for linking) identity ID, and is consumed atomically. Treat the
returned `state` like a short-lived CSRF token: keep it in the browser session
or a same-site cookie and verify it on callback.

```go
package oauthguide

import (
	"context"
	"log"
	"net/http"

	auth "github.com/neghi14/any-auth"
)

func begin(w http.ResponseWriter, r *http.Request, authn *auth.Auth) {
	state, target, err := authn.StartOAuth(r.Context(), "demo", "https://app.example/auth/oauth/callback")
	if err != nil {
		writeError(w, err)
		return
	}
	// Persist `state` for the callback (e.g. a short-lived, same-site cookie).
	http.SetCookie(w, &http.Cookie{Name: "oauth_state", Value: state, Path: "/", MaxAge: 600, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, target, http.StatusFound)
}

func callback(w http.ResponseWriter, r *http.Request, authn *auth.Auth) {
	cookie, err := r.Cookie("oauth_state")
	if err != nil || cookie.Value != r.URL.Query().Get("state") {
		writeError(w, auth.ErrOAuthState)
		return
	}
	result, err := authn.CompleteOAuth(
		r.Context(),
		"demo",
		cookie.Value,
		r.URL.Query().Get("code"),
		"https://app.example/auth/oauth/callback",
	)
	if err != nil {
		writeError(w, err)
		return
	}
	// Issue a standard session with result.Identity / result.AMR.
	_ = result
	log.Printf("oauth sign-in: %s", result.Identity.ID)
}

func writeError(w http.ResponseWriter, err error) {
	http.Error(w, "oauth flow failed: "+err.Error(), http.StatusBadRequest)
}
```

`CompleteOAuth` atomically consumes the state, checks every binding, and then:

- logs in an existing provider link (matched by `oauth:<provider>` + subject), or
- creates a brand-new identity and link when `AllowSignup` permits and the
  provider's `Verified` flag satisfies `RequireVerified` (the identity is
  verified only when that flag is true), or
- returns `ErrAccountLinkingRequired` if the identifier already belongs to an
  identity that is not linked to this provider.

**There is no automatic email-based linking.** An existing email address is
never silently attached to an OAuth login; doing so would let a provider take
over a password account.

## Signup and linking policy — optional

`DefaultOAuthLinkingPolicy()` allows signup from provider-verified identifiers
and allows explicit linking. Override it with `WithOAuthLinkingPolicy`:

```go
package oauthguide

import auth "github.com/neghi14/any-auth"

func linkingAuth() auth.Option {
	return auth.WithOAuthLinkingPolicy(auth.OAuthLinkingPolicy{
		AllowSignup:          true,
		RequireVerified:      true,
		AllowExplicitLinking: true,
	})
}
```

## Explicit account linking — optional

When an existing identity wants to connect a provider, the user must first
authenticate normally, then start and complete a **link** flow. Both steps take
the session bearer token and require `AllowExplicitLinking`; the state is bound
to the authenticated identity so a different user cannot complete it.

```go
package oauthguide

import (
	"context"
	"net/http"

	auth "github.com/neghi14/any-auth"
)

func beginLink(w http.ResponseWriter, r *http.Request, authn *auth.Auth, bearer string) {
	state, target, err := authn.StartOAuthLink(r.Context(), bearer, "demo", "https://app.example/auth/oauth/link/callback")
	if err != nil {
		writeError(w, err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "oauth_link_state", Value: state, Path: "/", MaxAge: 600, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, target, http.StatusFound)
}

func completeLink(w http.ResponseWriter, r *http.Request, authn *auth.Auth, bearer string) {
	cookie, err := r.Cookie("oauth_link_state")
	if err != nil {
		writeError(w, auth.ErrInvalidLinkState)
		return
	}
	result, err := authn.CompleteOAuthLink(
		r.Context(),
		bearer,
		"demo",
		cookie.Value,
		r.URL.Query().Get("code"),
		"https://app.example/auth/oauth/link/callback",
	)
	if err != nil {
		writeError(w, err)
		return
	}
	_ = result // Result.AMR reports "oauth:demo"; the existing session is unchanged
	w.WriteHeader(http.StatusNoContent)
}
```

`StartOAuthLinkForAudience` and `CompleteOAuthLinkForAudience` are the
audience-aware forms. A subject already linked to a different identity returns
`ErrOAuthAccountLinked`; re-linking the same identity to a different subject
updates its single link in place (the store enforces one link per identity and
provider). A link state consumed with the wrong bearer/provider/redirect/purpose
returns `ErrInvalidLinkState`.
