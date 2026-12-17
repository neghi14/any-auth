package auth

import (
	"context"
	"time"
)

// OAuthIdentity is the external identity returned by a provider exchange.
type OAuthIdentity struct {
	Provider   string
	Subject    string
	Kind       Kind
	Identifier string
	Verified   bool
}

// OAuth is a federated redirect provider. The auth core owns state and linking.
type OAuth interface {
	Provider() string
	AuthorizeURL(ctx context.Context, state, redirectURI string) (string, error)
	Exchange(ctx context.Context, code, redirectURI string) (OAuthIdentity, error)
}

// OAuthPKCE is an optional capability implemented by providers that support
// PKCE. The core always uses the S256 method for these providers.
type OAuthPKCE interface {
	AuthorizeURLWithPKCE(ctx context.Context, state, redirectURI, codeChallenge, method string) (string, error)
	ExchangeWithPKCE(ctx context.Context, code, redirectURI, codeVerifier string) (OAuthIdentity, error)
}

type OAuthStatePurpose string

const (
	OAuthStateLogin OAuthStatePurpose = "login"
	OAuthStateLink  OAuthStatePurpose = "link"
)

// OAuthStateRecord is server-side OAuth flow state. StateHash is the lookup
// key; the raw state is returned only to the client.
type OAuthStateRecord struct {
	StateHash    string
	Provider     string
	RedirectURI  string
	Purpose      OAuthStatePurpose
	IdentityID   string
	PKCEVerifier string
	CreatedAt    time.Time
	ExpiresAt    time.Time
}

// OAuthLinkingPolicy controls federated account creation and linking.
// Automatic linking to an existing identity is never performed.
type OAuthLinkingPolicy struct {
	AllowSignup          bool
	RequireVerified      bool
	AllowExplicitLinking bool
}

// DefaultOAuthLinkingPolicy permits signup only from provider-verified
// identifiers and permits explicit, authenticated linking.
func DefaultOAuthLinkingPolicy() OAuthLinkingPolicy {
	return OAuthLinkingPolicy{
		AllowSignup:          true,
		RequireVerified:      true,
		AllowExplicitLinking: true,
	}
}
