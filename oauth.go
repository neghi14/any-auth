package auth

import "context"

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
