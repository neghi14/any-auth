package auth_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/neghi14/any-auth"
)

type fakeOAuth struct {
	provider string
	external auth.OAuthIdentity
}

func (f *fakeOAuth) Provider() string {
	return f.provider
}

func (f *fakeOAuth) AuthorizeURL(_ context.Context, state, _ string) (string, error) {
	return "https://provider.example/authorize?state=" + state, nil
}

func (f *fakeOAuth) Exchange(_ context.Context, _, _ string) (auth.OAuthIdentity, error) {
	return f.external, nil
}

func TestOAuthFlow(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	provider := &fakeOAuth{
		provider: "fake",
		external: auth.OAuthIdentity{
			Provider:   "fake",
			Subject:    "subject-1",
			Kind:       auth.Email,
			Identifier: "user@example.com",
			Verified:   true,
		},
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	authn, store := newAuth(t, &now,
		auth.WithOAuth(provider),
		auth.WithOAuthStateKey(key),
	)

	state, url, err := authn.StartOAuth(ctx, "fake", "https://app.example/callback")
	if err != nil {
		t.Fatalf("StartOAuth: %v", err)
	}
	if state == "" || url == "" {
		t.Fatalf("unexpected begin result: %q %q", state, url)
	}
	result, err := authn.CompleteOAuth(ctx, "fake", state, "code", "https://app.example/callback")
	if err != nil {
		t.Fatalf("CompleteOAuth: %v", err)
	}
	if !result.Identity.Verified || result.Identity.Identifier != "user@example.com" {
		t.Fatalf("unexpected identity: %+v", result.Identity)
	}
	link, err := store.GetCredentialBySecret(ctx, "oauth:fake", "subject-1")
	if err != nil || link.IdentityID != result.Identity.ID {
		t.Fatalf("oauth link: %+v %v", link, err)
	}

	state, _, err = authn.StartOAuth(ctx, "fake", "https://app.example/callback")
	if err != nil {
		t.Fatalf("StartOAuth: %v", err)
	}
	second, err := authn.CompleteOAuth(ctx, "fake", state, "code", "https://app.example/callback")
	if err != nil {
		t.Fatalf("CompleteOAuth: %v", err)
	}
	if second.Identity.ID != result.Identity.ID {
		t.Fatalf("expected same identity, got %+v", second.Identity)
	}
}

func TestOAuthStateValidation(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	provider := &fakeOAuth{
		provider: "fake",
		external: auth.OAuthIdentity{Provider: "fake", Subject: "subject-1", Kind: auth.Email, Identifier: "user@example.com", Verified: true},
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	authn, _ := newAuth(t, &now,
		auth.WithOAuth(provider),
		auth.WithOAuthStateKey(key),
	)

	state, _, err := authn.StartOAuth(ctx, "fake", "https://app.example/callback")
	if err != nil {
		t.Fatalf("StartOAuth: %v", err)
	}
	if _, err := authn.CompleteOAuth(ctx, "fake", state+"x", "code", "https://app.example/callback"); !errors.Is(err, auth.ErrOAuthState) {
		t.Fatalf("expected tampered state error, got %v", err)
	}
	if _, err := authn.CompleteOAuth(ctx, "fake", state, "code", "https://app.example/other"); !errors.Is(err, auth.ErrOAuthState) {
		t.Fatalf("expected redirect mismatch error, got %v", err)
	}

	state, _, err = authn.StartOAuth(ctx, "fake", "https://app.example/callback")
	if err != nil {
		t.Fatalf("StartOAuth: %v", err)
	}
	now = now.Add(11 * time.Minute)
	if _, err := authn.CompleteOAuth(ctx, "fake", state, "code", "https://app.example/callback"); !errors.Is(err, auth.ErrOAuthState) {
		t.Fatalf("expected expired state error, got %v", err)
	}
}

func TestOAuthLinksExistingIdentity(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	provider := &fakeOAuth{
		provider: "fake",
		external: auth.OAuthIdentity{Provider: "fake", Subject: "subject-2", Kind: auth.Email, Identifier: "user@example.com", Verified: true},
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	authn, store := newAuth(t, &now,
		auth.WithOAuth(provider),
		auth.WithOAuthStateKey(key),
	)
	existing, err := authn.CreateIdentity(ctx, "user@example.com")
	if err != nil {
		t.Fatalf("CreateIdentity: %v", err)
	}
	state, _, err := authn.StartOAuth(ctx, "fake", "https://app.example/callback")
	if err != nil {
		t.Fatalf("StartOAuth: %v", err)
	}
	result, err := authn.CompleteOAuth(ctx, "fake", state, "code", "https://app.example/callback")
	if !errors.Is(err, auth.ErrAccountLinkingRequired) {
		t.Fatalf("expected explicit linking required, got %v", err)
	}
	if result.Identity.ID != "" {
		t.Fatalf("matching local identity must not log in: %+v", result.Identity)
	}
	if _, err := store.GetCredentialBySecret(ctx, "oauth:fake", "subject-2"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("no oauth credential should be created, got %v", err)
	}
	unchanged, err := authn.GetIdentityByID(ctx, existing.ID)
	if err != nil || unchanged.Verified || unchanged.Identifier != existing.Identifier {
		t.Fatalf("local identity was altered: %+v %v", unchanged, err)
	}
}

func TestOAuthRejectsUnverifiedIdentity(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	provider := &fakeOAuth{
		provider: "fake",
		external: auth.OAuthIdentity{Provider: "fake", Subject: "subject-3", Kind: auth.Email, Identifier: "user@example.com", Verified: false},
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	authn, _ := newAuth(t, &now,
		auth.WithOAuth(provider),
		auth.WithOAuthStateKey(key),
	)
	state, _, err := authn.StartOAuth(ctx, "fake", "https://app.example/callback")
	if err != nil {
		t.Fatalf("StartOAuth: %v", err)
	}
	if _, err := authn.CompleteOAuth(ctx, "fake", state, "code", "https://app.example/callback"); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("expected invalid credentials, got %v", err)
	}
}

func TestOAuthKindMismatch(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	provider := &fakeOAuth{
		provider: "fake",
		external: auth.OAuthIdentity{Provider: "fake", Subject: "subject-4", Kind: auth.Phone, Identifier: "+16502530000", Verified: true},
	}
	authn, _ := newAuth(t, &now,
		auth.WithOAuth(provider),
		auth.WithOAuthStateKey([]byte("0123456789abcdef0123456789abcdef")),
	)
	state, _, err := authn.StartOAuth(ctx, "fake", "https://app.example/callback")
	if err != nil {
		t.Fatalf("StartOAuth: %v", err)
	}
	if _, err := authn.CompleteOAuth(ctx, "fake", state, "code", "https://app.example/callback"); !errors.Is(err, auth.ErrInvalidKind) {
		t.Fatalf("expected kind mismatch, got %v", err)
	}
}
