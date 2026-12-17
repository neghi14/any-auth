package auth_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/neghi14/any-auth"
)

const (
	oauthTestRedirect = "https://app.example/callback"
	oauthTestStateKey = "0123456789abcdef0123456789abcdef"
	oauthTestMethod   = auth.Method("oauth:fake")
)

func oauthTestNow() time.Time {
	return time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
}

func verifiedOAuth(provider, subject, identifier string) auth.OAuthIdentity {
	return auth.OAuthIdentity{
		Provider:   provider,
		Subject:    subject,
		Kind:       auth.Email,
		Identifier: identifier,
		Verified:   true,
	}
}

type oauthResult struct {
	result auth.Result
	err    error
}

func localIdentityWithSession(t *testing.T, ctx context.Context, authn *auth.Auth, identifier string) (auth.Identity, string) {
	t.Helper()
	identity, err := authn.CreateIdentity(ctx, identifier)
	if err != nil {
		t.Fatalf("CreateIdentity(%q): %v", identifier, err)
	}
	token, _, err := authn.IssueSession(ctx, identity, auth.AMR{auth.MethodPassword}, time.Hour)
	if err != nil {
		t.Fatalf("IssueSession: %v", err)
	}
	return identity, token
}

// mutableOAuth is a thread-safe non-PKCE provider whose claims and exchange
// result can be changed between flow steps.
type mutableOAuth struct {
	mu             sync.Mutex
	name           string
	external       auth.OAuthIdentity
	err            error
	authorizeState string
}

func (f *mutableOAuth) Provider() string { return f.name }

func (f *mutableOAuth) AuthorizeURL(_ context.Context, state, _ string) (string, error) {
	f.mu.Lock()
	f.authorizeState = state
	f.mu.Unlock()
	return "https://provider.example/authorize?state=" + state, nil
}

func (f *mutableOAuth) Exchange(_ context.Context, _, _ string) (auth.OAuthIdentity, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return auth.OAuthIdentity{}, f.err
	}
	return f.external, nil
}

func (f *mutableOAuth) seenState() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.authorizeState
}

func (f *mutableOAuth) setExternal(external auth.OAuthIdentity) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.external = external
}

func (f *mutableOAuth) setError(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

// barrierOAuth blocks the first Exchange call until the test releases it, so
// concurrent completions race before any of them can finish.
type barrierOAuth struct {
	mu        sync.Mutex
	external  auth.OAuthIdentity
	entered   chan struct{}
	release   chan struct{}
	once      sync.Once
	exchanges int
}

func (f *barrierOAuth) Provider() string { return "fake" }

func (f *barrierOAuth) AuthorizeURL(_ context.Context, state, _ string) (string, error) {
	return "https://provider.example/authorize?state=" + state, nil
}

func (f *barrierOAuth) Exchange(_ context.Context, _, _ string) (auth.OAuthIdentity, error) {
	f.mu.Lock()
	f.exchanges++
	f.mu.Unlock()
	f.once.Do(func() { close(f.entered) })
	<-f.release
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.external, nil
}

func (f *barrierOAuth) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.exchanges
}

// pkceOAuth implements the optional PKCE capability and records what the core
// sends at both ends of the flow.
type pkceOAuth struct {
	mu             sync.Mutex
	external       auth.OAuthIdentity
	authorizeState string
	challenge      string
	method         string
	verifier       string
	authorizeCalls int
}

func (f *pkceOAuth) Provider() string { return "pkce" }

func (f *pkceOAuth) AuthorizeURL(_ context.Context, state, _ string) (string, error) {
	f.mu.Lock()
	f.authorizeCalls++
	f.authorizeState = state
	f.mu.Unlock()
	return "https://provider.example/authorize?state=" + state, nil
}

func (f *pkceOAuth) AuthorizeURLWithPKCE(_ context.Context, state, _, challenge, method string) (string, error) {
	f.mu.Lock()
	f.authorizeState = state
	f.challenge = challenge
	f.method = method
	f.mu.Unlock()
	return "https://provider.example/authorize?state=" + state + "&code_challenge=" + challenge + "&method=" + method, nil
}

func (f *pkceOAuth) Exchange(_ context.Context, _, _ string) (auth.OAuthIdentity, error) {
	return f.external, nil
}

func (f *pkceOAuth) ExchangeWithPKCE(_ context.Context, _, _, verifier string) (auth.OAuthIdentity, error) {
	f.mu.Lock()
	f.verifier = verifier
	f.mu.Unlock()
	return f.external, nil
}

func (f *pkceOAuth) snapshot() (state, challenge, method, verifier string, authorizeCalls int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.authorizeState, f.challenge, f.method, f.verifier, f.authorizeCalls
}

func TestOAuthStateOpaqueAndSingleUse(t *testing.T) {
	ctx := context.Background()
	now := oauthTestNow()
	provider := &mutableOAuth{name: "fake", external: verifiedOAuth("fake", "opaque-subject", "opaque@example.com")}
	authn, store := newAuth(t, &now,
		auth.WithOAuth(provider),
		auth.WithOAuthStateKey([]byte(oauthTestStateKey)),
	)

	state, url, err := authn.StartOAuth(ctx, "fake", oauthTestRedirect)
	if err != nil {
		t.Fatalf("StartOAuth: %v", err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(state)
	if err != nil || len(raw) != 32 {
		t.Fatalf("state is not a random 256-bit value: %q (%v)", state, err)
	}
	if strings.Contains(state, ".") || strings.Contains(state, oauthTestRedirect) || strings.Contains(state, "fake") {
		t.Fatalf("state leaks flow data or looks signed: %q", state)
	}
	if provider.seenState() != state || !strings.Contains(url, state) {
		t.Fatalf("provider saw a different state: seen=%q url=%q returned=%q", provider.seenState(), url, state)
	}
	if _, err := authn.CompleteOAuth(ctx, "fake", "not-a-real-state", "code", oauthTestRedirect); !errors.Is(err, auth.ErrOAuthState) {
		t.Fatalf("expected unknown state to be rejected, got %v", err)
	}
	tampered := state[:len(state)-1] + "A"
	if tampered == state {
		tampered = state[:len(state)-1] + "B"
	}
	if _, err := authn.CompleteOAuth(ctx, "fake", tampered, "code", oauthTestRedirect); !errors.Is(err, auth.ErrOAuthState) {
		t.Fatalf("expected tampered state to be rejected, got %v", err)
	}

	// Completing immediately proves the state was stored before StartOAuth returned.
	result, err := authn.CompleteOAuth(ctx, "fake", state, "code", oauthTestRedirect)
	if err != nil {
		t.Fatalf("CompleteOAuth: %v", err)
	}
	if _, err := authn.CompleteOAuth(ctx, "fake", state, "code", oauthTestRedirect); !errors.Is(err, auth.ErrOAuthState) {
		t.Fatalf("expected completed state to be unusable, got %v", err)
	}
	link, err := store.GetCredentialBySecret(ctx, oauthTestMethod, "opaque-subject")
	if err != nil || link.IdentityID != result.Identity.ID {
		t.Fatalf("unexpected oauth link: %+v %v", link, err)
	}
}

func TestOAuthStateBindings(t *testing.T) {
	ctx := context.Background()

	t.Run("provider", func(t *testing.T) {
		now := oauthTestNow()
		fake := &mutableOAuth{name: "fake", external: verifiedOAuth("fake", "provider-subject", "provider@example.com")}
		other := &mutableOAuth{name: "other", external: verifiedOAuth("other", "other-subject", "other@example.com")}
		authn, _ := newAuth(t, &now,
			auth.WithOAuth(fake), auth.WithOAuth(other),
			auth.WithOAuthStateKey([]byte(oauthTestStateKey)),
		)
		state, _, err := authn.StartOAuth(ctx, "fake", oauthTestRedirect)
		if err != nil {
			t.Fatalf("StartOAuth: %v", err)
		}
		if _, err := authn.CompleteOAuth(ctx, "other", state, "code", oauthTestRedirect); !errors.Is(err, auth.ErrOAuthState) {
			t.Fatalf("state must be bound to its provider, got %v", err)
		}
		if _, err := authn.CompleteOAuth(ctx, "fake", state, "code", oauthTestRedirect); err != nil {
			t.Fatalf("rejected provider must not consume the state: %v", err)
		}
	})

	t.Run("redirect", func(t *testing.T) {
		now := oauthTestNow()
		provider := &mutableOAuth{name: "fake", external: verifiedOAuth("fake", "redirect-subject", "redirect@example.com")}
		authn, _ := newAuth(t, &now, auth.WithOAuth(provider), auth.WithOAuthStateKey([]byte(oauthTestStateKey)))
		state, _, err := authn.StartOAuth(ctx, "fake", oauthTestRedirect)
		if err != nil {
			t.Fatalf("StartOAuth: %v", err)
		}
		if _, err := authn.CompleteOAuth(ctx, "fake", state, "code", "https://app.example/other"); !errors.Is(err, auth.ErrOAuthState) {
			t.Fatalf("state must be bound to its redirect URI, got %v", err)
		}
		if _, err := authn.CompleteOAuth(ctx, "fake", state, "code", oauthTestRedirect); err != nil {
			t.Fatalf("rejected redirect must not consume the state: %v", err)
		}
	})

	t.Run("expiry", func(t *testing.T) {
		now := oauthTestNow()
		provider := &mutableOAuth{name: "fake", external: verifiedOAuth("fake", "expired-subject", "expired@example.com")}
		authn, _ := newAuth(t, &now, auth.WithOAuth(provider), auth.WithOAuthStateKey([]byte(oauthTestStateKey)))
		state, _, err := authn.StartOAuth(ctx, "fake", oauthTestRedirect)
		if err != nil {
			t.Fatalf("StartOAuth: %v", err)
		}
		now = now.Add(11 * time.Minute)
		if _, err := authn.CompleteOAuth(ctx, "fake", state, "code", oauthTestRedirect); !errors.Is(err, auth.ErrOAuthState) {
			t.Fatalf("expected expired state to be rejected, got %v", err)
		}
	})

	t.Run("purpose", func(t *testing.T) {
		now := oauthTestNow()
		provider := &mutableOAuth{name: "fake", external: verifiedOAuth("fake", "purpose-login", "purpose-login@example.com")}
		authn, _ := newAuth(t, &now, auth.WithOAuth(provider), auth.WithOAuthStateKey([]byte(oauthTestStateKey)))
		_, token := localIdentityWithSession(t, ctx, authn, "local@example.com")

		loginState, _, err := authn.StartOAuth(ctx, "fake", oauthTestRedirect)
		if err != nil {
			t.Fatalf("StartOAuth: %v", err)
		}
		if _, err := authn.CompleteOAuthLink(ctx, token, "fake", loginState, "code", oauthTestRedirect); !errors.Is(err, auth.ErrInvalidLinkState) || !errors.Is(err, auth.ErrOAuthState) {
			t.Fatalf("login state must not complete a link, got %v", err)
		}
		linkState, _, err := authn.StartOAuthLink(ctx, token, "fake", oauthTestRedirect)
		if err != nil {
			t.Fatalf("StartOAuthLink: %v", err)
		}
		if _, err := authn.CompleteOAuth(ctx, "fake", linkState, "code", oauthTestRedirect); !errors.Is(err, auth.ErrOAuthState) {
			t.Fatalf("link state must not complete a login, got %v", err)
		}

		if _, err := authn.CompleteOAuth(ctx, "fake", loginState, "code", oauthTestRedirect); err != nil {
			t.Fatalf("wrong-purpose attempt must not consume login state: %v", err)
		}
		provider.setExternal(verifiedOAuth("fake", "purpose-link", "purpose-link@example.com"))
		if _, err := authn.CompleteOAuthLink(ctx, token, "fake", linkState, "code", oauthTestRedirect); err != nil {
			t.Fatalf("wrong-purpose attempt must not consume link state: %v", err)
		}
	})

	t.Run("identity", func(t *testing.T) {
		now := oauthTestNow()
		provider := &mutableOAuth{name: "fake", external: verifiedOAuth("fake", "identity-subject", "identity@example.com")}
		authn, store := newAuth(t, &now, auth.WithOAuth(provider), auth.WithOAuthStateKey([]byte(oauthTestStateKey)))
		owner, ownerToken := localIdentityWithSession(t, ctx, authn, "owner@example.com")
		other, otherToken := localIdentityWithSession(t, ctx, authn, "other@example.com")

		state, _, err := authn.StartOAuthLink(ctx, ownerToken, "fake", oauthTestRedirect)
		if err != nil {
			t.Fatalf("StartOAuthLink: %v", err)
		}
		if _, err := authn.CompleteOAuthLink(ctx, otherToken, "fake", state, "code", oauthTestRedirect); !errors.Is(err, auth.ErrInvalidLinkState) || !errors.Is(err, auth.ErrOAuthState) {
			t.Fatalf("link state must be bound to its identity, got %v", err)
		}
		result, err := authn.CompleteOAuthLink(ctx, ownerToken, "fake", state, "code", oauthTestRedirect)
		if err != nil || result.Identity.ID != owner.ID {
			t.Fatalf("owner should still be able to link: %+v %v", result, err)
		}
		link, err := store.GetCredentialBySecret(ctx, oauthTestMethod, "identity-subject")
		if err != nil || link.IdentityID != owner.ID {
			t.Fatalf("link owner: %+v %v", link, err)
		}
		if _, err := store.GetCredential(ctx, other.ID, oauthTestMethod); !errors.Is(err, auth.ErrNotFound) {
			t.Fatalf("other identity must not gain a link, got %v", err)
		}
	})
}

func TestOAuthSingleStateConcurrentCompletion(t *testing.T) {
	ctx := context.Background()
	now := oauthTestNow()
	provider := &barrierOAuth{
		external: verifiedOAuth("fake", "race-subject", "race@example.com"),
		entered:  make(chan struct{}),
		release:  make(chan struct{}),
	}
	authn, store := newAuth(t, &now, auth.WithOAuth(provider), auth.WithOAuthStateKey([]byte(oauthTestStateKey)))
	state, _, err := authn.StartOAuth(ctx, "fake", oauthTestRedirect)
	if err != nil {
		t.Fatalf("StartOAuth: %v", err)
	}

	const callers = 12
	start := make(chan struct{})
	results := make(chan oauthResult, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			result, err := authn.CompleteOAuth(ctx, "fake", state, "code", oauthTestRedirect)
			results <- oauthResult{result: result, err: err}
		}()
	}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(provider.release) }) }
	defer release()

	close(start)
	select {
	case <-provider.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("no caller reached Exchange")
	}
	if got := provider.count(); got != 1 {
		t.Fatalf("only one caller should reach Exchange, got %d", got)
	}
	release()
	wg.Wait()
	close(results)

	var winner auth.Result
	successes := 0
	for res := range results {
		if res.err != nil {
			if !errors.Is(res.err, auth.ErrOAuthState) {
				t.Errorf("unexpected error from losing caller: %v", res.err)
			}
			continue
		}
		successes++
		winner = res.result
	}
	if successes != 1 {
		t.Fatalf("expected exactly one success, got %d", successes)
	}
	if got := provider.count(); got != 1 {
		t.Fatalf("expected exactly one Exchange call, got %d", got)
	}
	link, err := store.GetCredentialBySecret(ctx, oauthTestMethod, "race-subject")
	if err != nil || link.IdentityID != winner.Identity.ID {
		t.Fatalf("unexpected oauth link: %+v %v", link, err)
	}
	if _, err := store.GetCredential(ctx, winner.Identity.ID, oauthTestMethod); err != nil {
		t.Fatalf("winner must own an oauth credential: %v", err)
	}
	identity, err := store.GetIdentityByIdentifier(ctx, auth.Email, "race@example.com")
	if err != nil || identity.ID != winner.Identity.ID {
		t.Fatalf("expected one identity for the external subject: %+v %v", identity, err)
	}
}

func TestOAuthPKCEChallengeAndVerifier(t *testing.T) {
	ctx := context.Background()
	now := oauthTestNow()
	provider := &pkceOAuth{external: verifiedOAuth("pkce", "pkce-subject", "pkce@example.com")}
	authn, store := newAuth(t, &now, auth.WithOAuth(provider), auth.WithOAuthStateKey([]byte(oauthTestStateKey)))

	state, url, err := authn.StartOAuth(ctx, "pkce", oauthTestRedirect)
	if err != nil {
		t.Fatalf("StartOAuth: %v", err)
	}
	seenState, challenge, method, _, authorizeCalls := provider.snapshot()
	if seenState != state || authorizeCalls != 0 {
		t.Fatalf("PKCE authorize path not used: seen=%q returned=%q plainCalls=%d", seenState, state, authorizeCalls)
	}
	if method != "S256" {
		t.Fatalf("expected S256, got %q", method)
	}
	if !strings.Contains(url, "code_challenge="+challenge) {
		t.Fatalf("authorize URL lacks the challenge: %q", url)
	}
	result, err := authn.CompleteOAuth(ctx, "pkce", state, "code", oauthTestRedirect)
	if err != nil {
		t.Fatalf("CompleteOAuth: %v", err)
	}
	_, challenge, method, verifier, _ := provider.snapshot()
	sum := sha256.Sum256([]byte(verifier))
	want := base64.RawURLEncoding.EncodeToString(sum[:])
	if challenge != want || method != "S256" {
		t.Fatalf("challenge %q does not match S256 verifier %q", challenge, verifier)
	}
	if len(verifier) < 43 {
		t.Fatalf("verifier is too short: %d", len(verifier))
	}
	if verifier == state {
		t.Fatal("verifier must not equal the state")
	}
	link, err := store.GetCredentialBySecret(ctx, auth.Method("oauth:pkce"), "pkce-subject")
	if err != nil || link.IdentityID != result.Identity.ID {
		t.Fatalf("unexpected oauth link: %+v %v", link, err)
	}
}

func TestOAuthWithoutPKCEStillWorks(t *testing.T) {
	ctx := context.Background()
	now := oauthTestNow()
	provider := &mutableOAuth{name: "fake", external: verifiedOAuth("fake", "no-pkce-subject", "no-pkce@example.com")}
	authn, store := newAuth(t, &now, auth.WithOAuth(provider), auth.WithOAuthStateKey([]byte(oauthTestStateKey)))

	state, _, err := authn.StartOAuth(ctx, "fake", oauthTestRedirect)
	if err != nil {
		t.Fatalf("StartOAuth: %v", err)
	}
	if provider.seenState() != state {
		t.Fatalf("provider saw %q, returned %q", provider.seenState(), state)
	}
	result, err := authn.CompleteOAuth(ctx, "fake", state, "code", oauthTestRedirect)
	if err != nil {
		t.Fatalf("CompleteOAuth: %v", err)
	}
	link, err := store.GetCredentialBySecret(ctx, oauthTestMethod, "no-pkce-subject")
	if err != nil || link.IdentityID != result.Identity.ID {
		t.Fatalf("unexpected oauth link: %+v %v", link, err)
	}
}

func TestOAuthExplicitLinking(t *testing.T) {
	ctx := context.Background()
	now := oauthTestNow()
	provider := &mutableOAuth{name: "fake", external: verifiedOAuth("fake", "explicit-subject", "local@example.com")}
	authn, store := newAuth(t, &now, auth.WithOAuth(provider), auth.WithOAuthStateKey([]byte(oauthTestStateKey)))
	identity, token := localIdentityWithSession(t, ctx, authn, "local@example.com")

	plainState, _, err := authn.StartOAuth(ctx, "fake", oauthTestRedirect)
	if err != nil {
		t.Fatalf("StartOAuth: %v", err)
	}
	if _, err := authn.CompleteOAuth(ctx, "fake", plainState, "code", oauthTestRedirect); !errors.Is(err, auth.ErrAccountLinkingRequired) {
		t.Fatalf("plain completion must not auto-link, got %v", err)
	}
	if _, err := store.GetCredentialBySecret(ctx, oauthTestMethod, "explicit-subject"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("plain completion must not create a link, got %v", err)
	}

	provider.setExternal(verifiedOAuth("fake", "explicit-subject", "explicit@example.com"))
	state, _, err := authn.StartOAuthLink(ctx, token, "fake", oauthTestRedirect)
	if err != nil {
		t.Fatalf("StartOAuthLink: %v", err)
	}
	result, err := authn.CompleteOAuthLink(ctx, token, "fake", state, "code", oauthTestRedirect)
	if err != nil || result.Identity.ID != identity.ID {
		t.Fatalf("explicit link: %+v %v", result, err)
	}
	if result.Identity.Verified {
		t.Fatal("explicit link must not verify the local identity")
	}
	stored, err := authn.GetIdentityByID(ctx, identity.ID)
	if err != nil || stored.Verified || stored.Identifier != "local@example.com" {
		t.Fatalf("local identity was altered: %+v %v", stored, err)
	}
	link, err := store.GetCredential(ctx, identity.ID, oauthTestMethod)
	if err != nil || link.Secret != "explicit-subject" || !link.Confirmed {
		t.Fatalf("unexpected stored link: %+v %v", link, err)
	}
	bySecret, err := store.GetCredentialBySecret(ctx, oauthTestMethod, "explicit-subject")
	if err != nil || bySecret.IdentityID != identity.ID {
		t.Fatalf("unexpected link owner: %+v %v", bySecret, err)
	}
}

func TestOAuthLinkRequiresValidSession(t *testing.T) {
	ctx := context.Background()
	now := oauthTestNow()
	provider := &mutableOAuth{name: "fake", external: verifiedOAuth("fake", "session-subject", "session@example.com")}
	authn, _ := newAuth(t, &now, auth.WithOAuth(provider), auth.WithOAuthStateKey([]byte(oauthTestStateKey)))
	identity, token := localIdentityWithSession(t, ctx, authn, "local@example.com")

	if _, _, err := authn.StartOAuthLink(ctx, "invalid", "fake", oauthTestRedirect); !errors.Is(err, auth.ErrSessionNotFound) {
		t.Fatalf("StartOAuthLink must require a session, got %v", err)
	}
	if _, err := authn.CompleteOAuthLink(ctx, "invalid", "fake", "any-state", "code", oauthTestRedirect); !errors.Is(err, auth.ErrSessionNotFound) {
		t.Fatalf("CompleteOAuthLink must require a session, got %v", err)
	}

	state, _, err := authn.StartOAuthLink(ctx, token, "fake", oauthTestRedirect)
	if err != nil {
		t.Fatalf("StartOAuthLink: %v", err)
	}
	if err := authn.RevokeSession(ctx, token); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	if _, err := authn.CompleteOAuthLink(ctx, token, "fake", state, "code", oauthTestRedirect); !errors.Is(err, auth.ErrSessionNotFound) {
		t.Fatalf("revoked session must not complete a link, got %v", err)
	}
	if _, _, err := authn.StartOAuthLink(ctx, token, "fake", oauthTestRedirect); !errors.Is(err, auth.ErrSessionNotFound) {
		t.Fatalf("revoked session must not start a link, got %v", err)
	}

	fresh, _, err := authn.IssueSession(ctx, identity, auth.AMR{auth.MethodPassword}, time.Hour)
	if err != nil {
		t.Fatalf("IssueSession: %v", err)
	}
	result, err := authn.CompleteOAuthLink(ctx, fresh, "fake", state, "code", oauthTestRedirect)
	if err != nil || result.Identity.ID != identity.ID {
		t.Fatalf("invalid session attempts must not consume link state: %+v %v", result, err)
	}
}

func TestOAuthExplicitLinkingPolicies(t *testing.T) {
	ctx := context.Background()

	t.Run("explicit linking disabled", func(t *testing.T) {
		now := oauthTestNow()
		provider := &mutableOAuth{name: "fake", external: verifiedOAuth("fake", "disabled-subject", "disabled@example.com")}
		authn, _ := newAuth(t, &now,
			auth.WithOAuth(provider),
			auth.WithOAuthStateKey([]byte(oauthTestStateKey)),
			auth.WithOAuthLinkingPolicy(auth.OAuthLinkingPolicy{AllowSignup: true, RequireVerified: true, AllowExplicitLinking: false}),
		)
		_, token := localIdentityWithSession(t, ctx, authn, "local@example.com")
		if _, _, err := authn.StartOAuthLink(ctx, token, "fake", oauthTestRedirect); !errors.Is(err, auth.ErrAccountLinkingRequired) {
			t.Fatalf("disabled explicit linking must reject start, got %v", err)
		}
		if _, err := authn.CompleteOAuthLink(ctx, token, "fake", "any-state", "code", oauthTestRedirect); !errors.Is(err, auth.ErrAccountLinkingRequired) {
			t.Fatalf("disabled explicit linking must reject completion, got %v", err)
		}
	})

	t.Run("unverified external rejected", func(t *testing.T) {
		now := oauthTestNow()
		unverified := verifiedOAuth("fake", "unverified-link", "unverified-link@example.com")
		unverified.Verified = false
		provider := &mutableOAuth{name: "fake", external: unverified}
		authn, store := newAuth(t, &now, auth.WithOAuth(provider), auth.WithOAuthStateKey([]byte(oauthTestStateKey)))
		identity, token := localIdentityWithSession(t, ctx, authn, "local@example.com")
		state, _, err := authn.StartOAuthLink(ctx, token, "fake", oauthTestRedirect)
		if err != nil {
			t.Fatalf("StartOAuthLink: %v", err)
		}
		if _, err := authn.CompleteOAuthLink(ctx, token, "fake", state, "code", oauthTestRedirect); !errors.Is(err, auth.ErrInvalidCredentials) {
			t.Fatalf("expected unverified external to be rejected, got %v", err)
		}
		if _, err := store.GetCredential(ctx, identity.ID, oauthTestMethod); !errors.Is(err, auth.ErrNotFound) {
			t.Fatalf("no link should be created, got %v", err)
		}
	})

	t.Run("unverified external allowed when verification not required", func(t *testing.T) {
		now := oauthTestNow()
		unverified := verifiedOAuth("fake", "allowed-link", "allowed-link@example.com")
		unverified.Verified = false
		provider := &mutableOAuth{name: "fake", external: unverified}
		authn, store := newAuth(t, &now,
			auth.WithOAuth(provider),
			auth.WithOAuthStateKey([]byte(oauthTestStateKey)),
			auth.WithOAuthLinkingPolicy(auth.OAuthLinkingPolicy{AllowSignup: true, RequireVerified: false, AllowExplicitLinking: true}),
		)
		identity, token := localIdentityWithSession(t, ctx, authn, "local@example.com")
		state, _, err := authn.StartOAuthLink(ctx, token, "fake", oauthTestRedirect)
		if err != nil {
			t.Fatalf("StartOAuthLink: %v", err)
		}
		if _, err := authn.CompleteOAuthLink(ctx, token, "fake", state, "code", oauthTestRedirect); err != nil {
			t.Fatalf("CompleteOAuthLink: %v", err)
		}
		if _, err := store.GetCredential(ctx, identity.ID, oauthTestMethod); err != nil {
			t.Fatalf("expected link: %v", err)
		}
		stored, err := authn.GetIdentityByID(ctx, identity.ID)
		if err != nil || stored.Verified {
			t.Fatalf("local identity verification changed: %+v %v", stored, err)
		}
	})
}

func TestOAuthExternalSubjectAlreadyLinked(t *testing.T) {
	ctx := context.Background()
	now := oauthTestNow()
	provider := &mutableOAuth{name: "fake", external: verifiedOAuth("fake", "shared-subject", "shared@example.com")}
	authn, store := newAuth(t, &now, auth.WithOAuth(provider), auth.WithOAuthStateKey([]byte(oauthTestStateKey)))
	victim, victimToken := localIdentityWithSession(t, ctx, authn, "victim@example.com")
	attacker, attackerToken := localIdentityWithSession(t, ctx, authn, "attacker@example.com")

	linkState, _, err := authn.StartOAuthLink(ctx, victimToken, "fake", oauthTestRedirect)
	if err != nil {
		t.Fatalf("StartOAuthLink: %v", err)
	}
	if _, err := authn.CompleteOAuthLink(ctx, victimToken, "fake", linkState, "code", oauthTestRedirect); err != nil {
		t.Fatalf("victim link: %v", err)
	}

	attackState, _, err := authn.StartOAuthLink(ctx, attackerToken, "fake", oauthTestRedirect)
	if err != nil {
		t.Fatalf("StartOAuthLink: %v", err)
	}
	result, err := authn.CompleteOAuthLink(ctx, attackerToken, "fake", attackState, "code", oauthTestRedirect)
	if !errors.Is(err, auth.ErrOAuthAccountLinked) {
		t.Fatalf("expected ErrOAuthAccountLinked, got %v", err)
	}
	if result.Identity.ID != "" {
		t.Fatalf("failed link must not log in: %+v", result.Identity)
	}
	link, err := store.GetCredentialBySecret(ctx, oauthTestMethod, "shared-subject")
	if err != nil || link.IdentityID != victim.ID {
		t.Fatalf("link must stay with its owner: %+v %v", link, err)
	}
	if _, err := store.GetCredential(ctx, attacker.ID, oauthTestMethod); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("attacker must not own the link, got %v", err)
	}
	attackerAfter, err := authn.GetIdentityByID(ctx, attacker.ID)
	if err != nil || attackerAfter.Identifier != attacker.Identifier {
		t.Fatalf("attacker identity was altered: %+v %v", attackerAfter, err)
	}
}

func TestOAuthConcurrentSameSubjectLinking(t *testing.T) {
	ctx := context.Background()
	now := oauthTestNow()
	provider := &mutableOAuth{name: "fake", external: verifiedOAuth("fake", "contended-subject", "contended@example.com")}
	authn, store := newAuth(t, &now, auth.WithOAuth(provider), auth.WithOAuthStateKey([]byte(oauthTestStateKey)))

	const callers = 8
	tokens := make([]string, callers)
	states := make([]string, callers)
	identities := make([]auth.Identity, callers)
	for i := range tokens {
		identities[i], tokens[i] = localIdentityWithSession(t, ctx, authn, fmt.Sprintf("contender-%d@example.com", i))
		state, _, err := authn.StartOAuthLink(ctx, tokens[i], "fake", oauthTestRedirect)
		if err != nil {
			t.Fatalf("StartOAuthLink: %v", err)
		}
		states[i] = state
	}

	start := make(chan struct{})
	results := make(chan oauthResult, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			result, err := authn.CompleteOAuthLink(ctx, tokens[i], "fake", states[i], "code", oauthTestRedirect)
			results <- oauthResult{result: result, err: err}
		}(i)
	}
	close(start)
	wg.Wait()
	close(results)

	owner := ""
	successes := 0
	for res := range results {
		if res.err != nil {
			if !errors.Is(res.err, auth.ErrOAuthAccountLinked) {
				t.Errorf("unexpected error from losing caller: %v", res.err)
			}
			continue
		}
		successes++
		owner = res.result.Identity.ID
	}
	if successes != 1 {
		t.Fatalf("expected exactly one owner of the subject, got %d", successes)
	}
	link, err := store.GetCredentialBySecret(ctx, oauthTestMethod, "contended-subject")
	if err != nil || link.IdentityID != owner {
		t.Fatalf("unexpected link owner: %+v %v", link, err)
	}
	owners := 0
	for i := range identities {
		if _, err := store.GetCredential(ctx, identities[i].ID, oauthTestMethod); err == nil {
			owners++
		} else if !errors.Is(err, auth.ErrNotFound) {
			t.Fatalf("credential lookup: %v", err)
		}
	}
	if owners != 1 {
		t.Fatalf("expected one identity to own the credential, got %d", owners)
	}
}

func TestOAuthSignupPolicies(t *testing.T) {
	ctx := context.Background()

	t.Run("signup disabled", func(t *testing.T) {
		now := oauthTestNow()
		provider := &mutableOAuth{name: "fake", external: verifiedOAuth("fake", "no-signup", "no-signup@example.com")}
		authn, store := newAuth(t, &now,
			auth.WithOAuth(provider),
			auth.WithOAuthStateKey([]byte(oauthTestStateKey)),
			auth.WithOAuthLinkingPolicy(auth.OAuthLinkingPolicy{AllowSignup: false, RequireVerified: true, AllowExplicitLinking: true}),
		)
		state, _, err := authn.StartOAuth(ctx, "fake", oauthTestRedirect)
		if err != nil {
			t.Fatalf("StartOAuth: %v", err)
		}
		if _, err := authn.CompleteOAuth(ctx, "fake", state, "code", oauthTestRedirect); !errors.Is(err, auth.ErrAccountLinkingRequired) {
			t.Fatalf("expected signup rejection, got %v", err)
		}
		if _, err := store.GetIdentityByIdentifier(ctx, auth.Email, "no-signup@example.com"); !errors.Is(err, auth.ErrNotFound) {
			t.Fatalf("rejected signup must not create an identity, got %v", err)
		}
		if _, err := store.GetCredentialBySecret(ctx, oauthTestMethod, "no-signup"); !errors.Is(err, auth.ErrNotFound) {
			t.Fatalf("rejected signup must not create a link, got %v", err)
		}
	})

	t.Run("unverified signup allowed", func(t *testing.T) {
		now := oauthTestNow()
		unverified := verifiedOAuth("fake", "unverified-signup", "unverified-signup@example.com")
		unverified.Verified = false
		provider := &mutableOAuth{name: "fake", external: unverified}
		authn, store := newAuth(t, &now,
			auth.WithOAuth(provider),
			auth.WithOAuthStateKey([]byte(oauthTestStateKey)),
			auth.WithOAuthLinkingPolicy(auth.OAuthLinkingPolicy{AllowSignup: true, RequireVerified: false, AllowExplicitLinking: true}),
		)
		state, _, err := authn.StartOAuth(ctx, "fake", oauthTestRedirect)
		if err != nil {
			t.Fatalf("StartOAuth: %v", err)
		}
		result, err := authn.CompleteOAuth(ctx, "fake", state, "code", oauthTestRedirect)
		if err != nil {
			t.Fatalf("CompleteOAuth: %v", err)
		}
		if result.Identity.Verified {
			t.Fatal("unverified provider must not create a verified identity")
		}
		stored, err := store.GetIdentityByID(ctx, result.Identity.ID)
		if err != nil || stored.Verified {
			t.Fatalf("stored identity must remain unverified: %+v %v", stored, err)
		}
		if _, err := store.GetCredentialBySecret(ctx, oauthTestMethod, "unverified-signup"); err != nil {
			t.Fatalf("expected link: %v", err)
		}
	})

	t.Run("default verified signup and changed claims on login", func(t *testing.T) {
		now := oauthTestNow()
		provider := &mutableOAuth{name: "fake", external: verifiedOAuth("fake", "stable-subject", "stable@example.com")}
		authn, store := newAuth(t, &now, auth.WithOAuth(provider), auth.WithOAuthStateKey([]byte(oauthTestStateKey)))

		state, _, err := authn.StartOAuth(ctx, "fake", oauthTestRedirect)
		if err != nil {
			t.Fatalf("StartOAuth: %v", err)
		}
		first, err := authn.CompleteOAuth(ctx, "fake", state, "code", oauthTestRedirect)
		if err != nil || !first.Identity.Verified {
			t.Fatalf("default signup should be verified: %+v %v", first, err)
		}
		link, err := store.GetCredentialBySecret(ctx, oauthTestMethod, "stable-subject")
		if err != nil || link.IdentityID != first.Identity.ID {
			t.Fatalf("unexpected link: %+v %v", link, err)
		}

		changed := verifiedOAuth("fake", "stable-subject", "changed@example.com")
		changed.Verified = false
		provider.setExternal(changed)
		state, _, err = authn.StartOAuth(ctx, "fake", oauthTestRedirect)
		if err != nil {
			t.Fatalf("StartOAuth: %v", err)
		}
		second, err := authn.CompleteOAuth(ctx, "fake", state, "code", oauthTestRedirect)
		if err != nil || second.Identity.ID != first.Identity.ID {
			t.Fatalf("linked login should reuse the identity: %+v %v", second, err)
		}
		stored, err := store.GetIdentityByID(ctx, first.Identity.ID)
		if err != nil || stored.Identifier != "stable@example.com" || !stored.Verified {
			t.Fatalf("claims changed the local identity: %+v %v", stored, err)
		}
		if _, err := store.GetIdentityByIdentifier(ctx, auth.Email, "changed@example.com"); !errors.Is(err, auth.ErrNotFound) {
			t.Fatalf("changed identifier must not create an identity, got %v", err)
		}
		if _, err := store.GetCredentialBySecret(ctx, oauthTestMethod, "stable-subject"); err != nil {
			t.Fatalf("link was altered: %v", err)
		}
	})

	t.Run("matching local identity requires explicit linking", func(t *testing.T) {
		now := oauthTestNow()
		provider := &mutableOAuth{name: "fake", external: verifiedOAuth("fake", "other-subject", "local@example.com")}
		authn, store := newAuth(t, &now, auth.WithOAuth(provider), auth.WithOAuthStateKey([]byte(oauthTestStateKey)))
		local, err := authn.CreateIdentity(ctx, "local@example.com")
		if err != nil {
			t.Fatalf("CreateIdentity: %v", err)
		}
		state, _, err := authn.StartOAuth(ctx, "fake", oauthTestRedirect)
		if err != nil {
			t.Fatalf("StartOAuth: %v", err)
		}
		if _, err := authn.CompleteOAuth(ctx, "fake", state, "code", oauthTestRedirect); !errors.Is(err, auth.ErrAccountLinkingRequired) {
			t.Fatalf("expected explicit linking required, got %v", err)
		}
		if _, err := store.GetCredentialBySecret(ctx, oauthTestMethod, "other-subject"); !errors.Is(err, auth.ErrNotFound) {
			t.Fatalf("no link should be created, got %v", err)
		}
		if _, err := store.GetCredential(ctx, local.ID, oauthTestMethod); !errors.Is(err, auth.ErrNotFound) {
			t.Fatalf("existing identity must not gain a link, got %v", err)
		}
	})
}

func TestOAuthStateConsumedBeforeExchange(t *testing.T) {
	ctx := context.Background()
	now := oauthTestNow()
	wantErr := errors.New("provider unavailable")
	provider := &mutableOAuth{
		name:     "fake",
		external: verifiedOAuth("fake", "failed-exchange", "failed-exchange@example.com"),
		err:      wantErr,
	}
	authn, store := newAuth(t, &now, auth.WithOAuth(provider), auth.WithOAuthStateKey([]byte(oauthTestStateKey)))
	state, _, err := authn.StartOAuth(ctx, "fake", oauthTestRedirect)
	if err != nil {
		t.Fatalf("StartOAuth: %v", err)
	}
	if _, err := authn.CompleteOAuth(ctx, "fake", state, "code", oauthTestRedirect); !errors.Is(err, wantErr) {
		t.Fatalf("expected provider error, got %v", err)
	}

	provider.setError(nil)
	if _, err := authn.CompleteOAuth(ctx, "fake", state, "code", oauthTestRedirect); !errors.Is(err, auth.ErrOAuthState) {
		t.Fatalf("failed exchange must leave state unusable, got %v", err)
	}
	if _, err := store.GetCredentialBySecret(ctx, oauthTestMethod, "failed-exchange"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("failed exchange must not create a link, got %v", err)
	}
	if _, err := store.GetIdentityByIdentifier(ctx, auth.Email, "failed-exchange@example.com"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("failed exchange must not create an identity, got %v", err)
	}
}
