package auth_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/neghi14/any-auth"
	"github.com/neghi14/any-auth/password"
	"github.com/neghi14/any-auth/store/memstore"
)

// ssStoreOnly exposes exactly the auth.Store surface. The optional session
// capabilities (ManagedSessionStore, RefreshSessionStore) are deliberately
// hidden so graceful degradation can be tested.
type ssStoreOnly struct{ auth.Store }

func ssRequireErr(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("expected %v, got %v", want, err)
	}
}

func ssCreateIdentity(t *testing.T, authn *auth.Auth, email string) auth.Identity {
	t.Helper()
	identity, err := authn.CreateIdentity(context.Background(), email)
	if err != nil {
		t.Fatalf("CreateIdentity(%q): %v", email, err)
	}
	return identity
}

func ssRefreshPolicy() auth.RefreshPolicy {
	return auth.RefreshPolicy{TokenTTL: 30 * time.Minute, MaxLifetime: 24 * time.Hour}
}

// ---------------------------------------------------------------------------
// Audience
// ---------------------------------------------------------------------------

func TestAudienceDisabledByDefault(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	authn, _ := newAuth(t, &now)
	identity := ssCreateIdentity(t, authn, "user@example.com")

	token, session, err := authn.IssueSession(ctx, identity, auth.AMR{auth.MethodPassword}, time.Hour)
	if err != nil {
		t.Fatalf("IssueSession: %v", err)
	}
	if session.Audience != "" {
		t.Fatalf("default audience must be empty, got %q", session.Audience)
	}
	resolved, verified, err := authn.VerifySession(ctx, token)
	if err != nil || resolved.ID != identity.ID || verified.ID != session.ID {
		t.Fatalf("VerifySession: %+v %+v %v", resolved, verified, err)
	}

	// The option-taking path also works with no audience when enforcement is off.
	token2, session2, err := authn.IssueSessionWithOptions(ctx, identity, auth.AMR{auth.MethodPassword}, auth.SessionOptions{})
	if err != nil || token2 == "" || session2.Audience != "" {
		t.Fatalf("IssueSessionWithOptions without audience: %+v %v", session2, err)
	}
	if _, _, err := authn.VerifySession(ctx, token2); err != nil {
		t.Fatalf("VerifySession second token: %v", err)
	}
}

func TestAudienceEnforcementRejectsUnboundAPIs(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	authn, _ := newAuth(t, &now,
		auth.WithSessionTTL(30*time.Minute),
		auth.WithAudienceRequired(),
		auth.WithSessionRenewal(time.Hour, 3*time.Hour),
		auth.WithRefreshTokens(ssRefreshPolicy()),
	)
	identity := ssCreateIdentity(t, authn, "user@example.com")

	if _, _, err := authn.IssueSession(ctx, identity, auth.AMR{auth.MethodPassword}, time.Hour); !errors.Is(err, auth.ErrAudienceRequired) {
		t.Fatalf("IssueSession: expected ErrAudienceRequired, got %v", err)
	}

	// An audience-bound session can be created through the options path...
	token, _, err := authn.IssueSessionWithOptions(ctx, identity, auth.AMR{auth.MethodPassword}, auth.SessionOptions{Audience: "app"})
	if err != nil {
		t.Fatalf("IssueSessionWithOptions: %v", err)
	}
	// ...but the plain (audience-agnostic) APIs must all reject it.
	if _, _, err := authn.VerifySession(ctx, token); !errors.Is(err, auth.ErrAudienceRequired) {
		t.Fatalf("VerifySession: expected ErrAudienceRequired, got %v", err)
	}
	if _, err := authn.StepUpSession(ctx, token, auth.MethodPassword, "proof"); !errors.Is(err, auth.ErrAudienceRequired) {
		t.Fatalf("StepUpSession: expected ErrAudienceRequired, got %v", err)
	}
	if _, err := authn.RenewSession(ctx, token); !errors.Is(err, auth.ErrAudienceRequired) {
		t.Fatalf("RenewSession: expected ErrAudienceRequired, got %v", err)
	}
	if _, _, err := authn.RotateSession(ctx, token); !errors.Is(err, auth.ErrAudienceRequired) {
		t.Fatalf("RotateSession: expected ErrAudienceRequired, got %v", err)
	}

	pair, _, err := authn.IssueSessionWithRefresh(ctx, identity, auth.AMR{auth.MethodPassword}, auth.SessionOptions{Audience: "app"})
	if err != nil {
		t.Fatalf("IssueSessionWithRefresh: %v", err)
	}
	if _, _, err := authn.RefreshSession(ctx, pair.RefreshToken); !errors.Is(err, auth.ErrAudienceRequired) {
		t.Fatalf("RefreshSession: expected ErrAudienceRequired, got %v", err)
	}
}

func TestAudienceIssueWithOptionsRequiresAudience(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	authn, _ := newAuth(t, &now,
		auth.WithAudienceRequired(),
		auth.WithRefreshTokens(ssRefreshPolicy()),
	)
	identity := ssCreateIdentity(t, authn, "user@example.com")

	if _, _, err := authn.IssueSessionWithOptions(ctx, identity, auth.AMR{auth.MethodPassword}, auth.SessionOptions{}); !errors.Is(err, auth.ErrAudienceRequired) {
		t.Fatalf("expected ErrAudienceRequired, got %v", err)
	}
	if _, _, err := authn.IssueSessionWithRefresh(ctx, identity, auth.AMR{auth.MethodPassword}, auth.SessionOptions{}); !errors.Is(err, auth.ErrAudienceRequired) {
		t.Fatalf("refresh issue: expected ErrAudienceRequired, got %v", err)
	}
}

func TestAudienceVerifyForAudience(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	t.Run("matching", func(t *testing.T) {
		authn, _ := newAuth(t, &now, auth.WithAudienceRequired())
		identity := ssCreateIdentity(t, authn, "match@example.com")
		token, _, err := authn.IssueSessionWithOptions(ctx, identity, auth.AMR{auth.MethodPassword}, auth.SessionOptions{Audience: "app"})
		if err != nil {
			t.Fatalf("IssueSessionWithOptions: %v", err)
		}
		resolved, session, err := authn.VerifySessionForAudience(ctx, token, "app")
		if err != nil || resolved.ID != identity.ID || session.Audience != "app" {
			t.Fatalf("VerifySessionForAudience: %+v %+v %v", resolved, session, err)
		}
	})

	t.Run("mismatch", func(t *testing.T) {
		authn, _ := newAuth(t, &now, auth.WithAudienceRequired())
		identity := ssCreateIdentity(t, authn, "mismatch@example.com")
		token, _, err := authn.IssueSessionWithOptions(ctx, identity, auth.AMR{auth.MethodPassword}, auth.SessionOptions{Audience: "app"})
		if err != nil {
			t.Fatalf("IssueSessionWithOptions: %v", err)
		}
		if _, _, err := authn.VerifySessionForAudience(ctx, token, "other"); !errors.Is(err, auth.ErrAudienceMismatch) {
			t.Fatalf("expected ErrAudienceMismatch, got %v", err)
		}
		if _, _, err := authn.VerifySessionForAudience(ctx, token, ""); !errors.Is(err, auth.ErrAudienceRequired) {
			t.Fatalf("empty expected: expected ErrAudienceRequired, got %v", err)
		}
	})

	t.Run("missing stored audience", func(t *testing.T) {
		// Enforcement off so an unbound session can exist at all.
		authn, _ := newAuth(t, &now)
		identity := ssCreateIdentity(t, authn, "unbound@example.com")
		token, _, err := authn.IssueSession(ctx, identity, auth.AMR{auth.MethodPassword}, time.Hour)
		if err != nil {
			t.Fatalf("IssueSession: %v", err)
		}
		if _, _, err := authn.VerifySessionForAudience(ctx, token, "app"); !errors.Is(err, auth.ErrAudienceRequired) {
			t.Fatalf("expected ErrAudienceRequired, got %v", err)
		}
	})
}

func TestAudienceSessionsAreIdentityScoped(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	authn, _ := newAuth(t, &now, auth.WithAudienceRequired())
	alice := ssCreateIdentity(t, authn, "alice@example.com")
	bob := ssCreateIdentity(t, authn, "bob@example.com")

	aliceToken, _, err := authn.IssueSessionWithOptions(ctx, alice, auth.AMR{auth.MethodPassword}, auth.SessionOptions{Audience: "alpha"})
	if err != nil {
		t.Fatalf("issue alice: %v", err)
	}
	bobToken, _, err := authn.IssueSessionWithOptions(ctx, bob, auth.AMR{auth.MethodPassword}, auth.SessionOptions{Audience: "beta"})
	if err != nil {
		t.Fatalf("issue bob: %v", err)
	}

	if resolved, _, err := authn.VerifySessionForAudience(ctx, aliceToken, "alpha"); err != nil || resolved.ID != alice.ID {
		t.Fatalf("alice token must resolve to alice: %+v %v", resolved, err)
	}
	if resolved, _, err := authn.VerifySessionForAudience(ctx, bobToken, "beta"); err != nil || resolved.ID != bob.ID {
		t.Fatalf("bob token must resolve to bob: %+v %v", resolved, err)
	}
	// A token cannot be used under another identity's audience.
	if _, _, err := authn.VerifySessionForAudience(ctx, aliceToken, "beta"); !errors.Is(err, auth.ErrAudienceMismatch) {
		t.Fatalf("alice under beta audience: expected ErrAudienceMismatch, got %v", err)
	}
	if _, _, err := authn.VerifySessionForAudience(ctx, bobToken, "alpha"); !errors.Is(err, auth.ErrAudienceMismatch) {
		t.Fatalf("bob under alpha audience: expected ErrAudienceMismatch, got %v", err)
	}
}

func TestAudienceStoreWithoutManagedCapabilities(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	bare := &ssStoreOnly{Store: memstore.New()}
	pass, err := password.New()
	if err != nil {
		t.Fatalf("password.New: %v", err)
	}

	authn, err := auth.New(bare,
		auth.WithIdentifier(auth.Email),
		auth.WithClock(func() time.Time { return now }),
		auth.WithCredential(pass),
	)
	if err != nil {
		t.Fatalf("auth.New with Store-only store: %v", err)
	}
	identity := ssCreateIdentity(t, authn, "user@example.com")
	if _, err := authn.EnrollCredential(ctx, identity.ID, auth.MethodPassword, "CorrectHorse9"); err != nil {
		t.Fatalf("EnrollCredential: %v", err)
	}
	result, err := authn.AuthenticateCredential(ctx, auth.MethodPassword, "user@example.com", "CorrectHorse9")
	if err != nil {
		t.Fatalf("AuthenticateCredential: %v", err)
	}
	token, session, err := authn.IssueSession(ctx, result.Identity, result.AMR, time.Hour)
	if err != nil {
		t.Fatalf("IssueSession: %v", err)
	}
	if !session.AMR.Contains(auth.MethodPassword) {
		t.Fatalf("session must carry password AMR: %v", session.AMR)
	}
	if resolved, _, err := authn.VerifySession(ctx, token); err != nil || resolved.ID != identity.ID {
		t.Fatalf("VerifySession: %+v %v", resolved, err)
	}

	for name, opt := range map[string]auth.Option{
		"audience": auth.WithAudienceRequired(),
		"idle":     auth.WithIdleTimeout(time.Hour),
		"renewal":  auth.WithSessionRenewal(time.Hour, 2*time.Hour),
	} {
		if _, err := auth.New(bare,
			auth.WithIdentifier(auth.Email),
			auth.WithClock(func() time.Time { return now }),
			opt,
		); !errors.Is(err, auth.ErrUnsupportedCapability) {
			t.Fatalf("%s enforcement on Store-only store: expected ErrUnsupportedCapability, got %v", name, err)
		}
	}
}

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------

func TestSessionRenewalExtendsToAbsoluteCap(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	now := start
	authn, _ := newAuth(t, &now,
		auth.WithSessionTTL(30*time.Minute),
		auth.WithSessionRenewal(time.Hour, 3*time.Hour),
	)
	identity := ssCreateIdentity(t, authn, "user@example.com")
	token, session, err := authn.IssueSession(ctx, identity, auth.AMR{auth.MethodPassword}, 0)
	if err != nil {
		t.Fatalf("IssueSession: %v", err)
	}
	if !session.ExpiresAt.Equal(start.Add(30*time.Minute)) || !session.AbsoluteExpiresAt.Equal(start.Add(3*time.Hour)) {
		t.Fatalf("uninitialised session expiry: %+v", session)
	}

	previous := session.ExpiresAt
	// Each step advances now while it is still before the current ExpiresAt.
	for _, step := range []time.Duration{10 * time.Minute, 50 * time.Minute, 50 * time.Minute, 50 * time.Minute} {
		now = now.Add(step)
		renewed, err := authn.RenewSession(ctx, token)
		if err != nil {
			t.Fatalf("RenewSession at %v: %v", now, err)
		}
		if !renewed.ExpiresAt.After(previous) {
			t.Fatalf("renewal did not extend expiry: %v -> %v", previous, renewed.ExpiresAt)
		}
		if renewed.ExpiresAt.After(renewed.AbsoluteExpiresAt) {
			t.Fatalf("renewal exceeded absolute cap: %v > %v", renewed.ExpiresAt, renewed.AbsoluteExpiresAt)
		}
		previous = renewed.ExpiresAt
	}
	if !previous.Equal(start.Add(3 * time.Hour)) {
		t.Fatalf("expected renewal to reach absolute cap, got %v", previous)
	}
	if _, _, err := authn.VerifySession(ctx, token); err != nil {
		t.Fatalf("session must remain valid at the cap: %v", err)
	}
}

func TestSessionRenewalDisabled(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	authn, _ := newAuth(t, &now)
	identity := ssCreateIdentity(t, authn, "user@example.com")
	token, _, err := authn.IssueSession(ctx, identity, auth.AMR{auth.MethodPassword}, time.Hour)
	if err != nil {
		t.Fatalf("IssueSession: %v", err)
	}
	if _, err := authn.RenewSession(ctx, token); !errors.Is(err, auth.ErrRenewalDisabled) {
		t.Fatalf("expected ErrRenewalDisabled, got %v", err)
	}
}

func TestRotateSessionPreservesIdentity(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	authn, _ := newAuth(t, &now)
	identity := ssCreateIdentity(t, authn, "user@example.com")
	metadata := auth.SessionMetadata{Device: "phone", IPAddress: "10.0.0.1", UserAgent: "ua"}
	token, session, err := authn.IssueSessionWithOptions(ctx, identity, auth.AMR{auth.MethodPassword}, auth.SessionOptions{Audience: "app", Metadata: metadata})
	if err != nil {
		t.Fatalf("IssueSessionWithOptions: %v", err)
	}

	rotatedToken, updated, err := authn.RotateSession(ctx, token)
	if err != nil {
		t.Fatalf("RotateSession: %v", err)
	}
	if rotatedToken == token {
		t.Fatal("rotation returned the same token")
	}
	if updated.ID != session.ID || !updated.CreatedAt.Equal(session.CreatedAt) ||
		updated.Audience != session.Audience || updated.Metadata != session.Metadata ||
		!updated.AMR.Contains(auth.MethodPassword) {
		t.Fatalf("rotation changed stable fields: %+v vs %+v", updated, session)
	}
	if updated.Version <= session.Version {
		t.Fatalf("rotation must bump version: %d -> %d", session.Version, updated.Version)
	}
	if _, _, err := authn.VerifySession(ctx, token); !errors.Is(err, auth.ErrSessionNotFound) {
		t.Fatalf("old token must fail immediately: %v", err)
	}
	resolved, validated, err := authn.VerifySession(ctx, rotatedToken)
	if err != nil || resolved.ID != identity.ID || validated.ID != session.ID {
		t.Fatalf("rotated token validation: %+v %+v %v", resolved, validated, err)
	}
}

type ssRotateResult struct {
	token   string
	session auth.Session
	err     error
}

func TestRotateSessionConcurrentSingleWinner(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	authn, _ := newAuth(t, &now)
	identity := ssCreateIdentity(t, authn, "user@example.com")
	token, session, err := authn.IssueSession(ctx, identity, auth.AMR{auth.MethodPassword}, time.Hour)
	if err != nil {
		t.Fatalf("IssueSession: %v", err)
	}

	const n = 8
	start := make(chan struct{})
	results := make(chan ssRotateResult, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			next, updated, err := authn.RotateSession(ctx, token)
			results <- ssRotateResult{next, updated, err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	var winner ssRotateResult
	wins := 0
	for result := range results {
		if result.err == nil {
			wins++
			winner = result
		} else if !errors.Is(result.err, auth.ErrSessionNotFound) {
			t.Fatalf("unexpected rotation error: %v", result.err)
		}
	}
	if wins != 1 {
		t.Fatalf("expected exactly one successful rotation, got %d", wins)
	}
	if winner.token == token {
		t.Fatal("winner returned the old token")
	}
	if winner.session.ID != session.ID {
		t.Fatalf("winner changed session id: %q", winner.session.ID)
	}
	if _, _, err := authn.VerifySession(ctx, token); !errors.Is(err, auth.ErrSessionNotFound) {
		t.Fatalf("old token must not validate: %v", err)
	}
	if _, _, err := authn.VerifySession(ctx, winner.token); err != nil {
		t.Fatalf("winner token must validate: %v", err)
	}
}

type ssRenewResult struct {
	session auth.Session
	err     error
}

func TestSessionConcurrentRenewalsKeepOneSession(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	authn, _ := newAuth(t, &now,
		auth.WithSessionTTL(30*time.Minute),
		auth.WithSessionRenewal(time.Hour, 3*time.Hour),
	)
	identity := ssCreateIdentity(t, authn, "user@example.com")
	token, session, err := authn.IssueSession(ctx, identity, auth.AMR{auth.MethodPassword}, 0)
	if err != nil {
		t.Fatalf("IssueSession: %v", err)
	}

	const n = 6
	start := make(chan struct{})
	results := make(chan ssRenewResult, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			updated, err := authn.RenewSession(ctx, token)
			results <- ssRenewResult{updated, err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	succeeds := 0
	for result := range results {
		if result.err != nil {
			if !errors.Is(result.err, auth.ErrConflict) && !errors.Is(result.err, auth.ErrSessionNotFound) {
				t.Fatalf("unexpected renewal error: %v", result.err)
			}
			continue
		}
		succeeds++
		if result.session.ID != session.ID {
			t.Fatalf("renewal created a different session: %q", result.session.ID)
		}
	}
	if succeeds == 0 {
		t.Fatal("no renewal succeeded")
	}
	sessions, err := authn.ListSessions(ctx, identity.ID)
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if len(sessions) != 1 || sessions[0].ID != session.ID {
		t.Fatalf("concurrent renewals must not add sessions: %+v", sessions)
	}
}

func TestIdleTimeoutAndTouch(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	now := start
	authn, _ := newAuth(t, &now,
		auth.WithSessionTTL(2*time.Hour),
		auth.WithIdleTimeout(30*time.Minute),
	)
	identity := ssCreateIdentity(t, authn, "user@example.com")
	token, session, err := authn.IssueSession(ctx, identity, auth.AMR{auth.MethodPassword}, 0)
	if err != nil {
		t.Fatalf("IssueSession: %v", err)
	}
	if !session.IdleExpiresAt.Equal(start.Add(30 * time.Minute)) {
		t.Fatalf("unexpected initial idle expiry: %v", session.IdleExpiresAt)
	}

	now = start.Add(10 * time.Minute)
	_, touched, err := authn.VerifySession(ctx, token)
	if err != nil {
		t.Fatalf("VerifySession within idle window: %v", err)
	}
	if !touched.IdleExpiresAt.Equal(start.Add(40 * time.Minute)) {
		t.Fatalf("idle expiry not extended: %v", touched.IdleExpiresAt)
	}

	// Past the original boundary but inside the extended one.
	now = start.Add(35 * time.Minute)
	if _, _, err := authn.VerifySession(ctx, token); err != nil {
		t.Fatalf("VerifySession after touch: %v", err)
	}

	// Beyond the extended boundary.
	now = start.Add(70 * time.Minute)
	if _, _, err := authn.VerifySession(ctx, token); !errors.Is(err, auth.ErrSessionExpired) {
		t.Fatalf("expected ErrSessionExpired, got %v", err)
	}
}

func TestIdleTouchCannotResurrectRevokedOrRotatedTokens(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	now := start
	authn, store := newAuth(t, &now,
		auth.WithSessionTTL(2*time.Hour),
		auth.WithIdleTimeout(30*time.Minute),
	)
	identity := ssCreateIdentity(t, authn, "user@example.com")

	revoked, _, err := authn.IssueSession(ctx, identity, auth.AMR{auth.MethodPassword}, 0)
	if err != nil {
		t.Fatalf("IssueSession revoked: %v", err)
	}
	if err := authn.RevokeSession(ctx, revoked); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}

	rotated, _, err := authn.IssueSession(ctx, identity, auth.AMR{auth.MethodPassword}, 0)
	if err != nil {
		t.Fatalf("IssueSession rotated: %v", err)
	}
	live, _, err := authn.IssueSession(ctx, identity, auth.AMR{auth.MethodPassword}, 0)
	if err != nil {
		t.Fatalf("IssueSession live: %v", err)
	}
	if _, _, err := authn.RotateSession(ctx, rotated); err != nil {
		t.Fatalf("RotateSession: %v", err)
	}

	// Several verifies inside the idle window: none may bring a dead token back.
	for _, at := range []time.Duration{5 * time.Minute, 15 * time.Minute} {
		now = start.Add(at)
		for _, dead := range []string{revoked, rotated} {
			if _, _, err := authn.VerifySession(ctx, dead); !errors.Is(err, auth.ErrSessionNotFound) {
				t.Fatalf("dead token %q at %v: expected ErrSessionNotFound, got %v", dead, at, err)
			}
			if _, err := store.GetSessionByTokenHash(ctx, auth.HashToken(dead)); !errors.Is(err, auth.ErrNotFound) {
				t.Fatalf("dead token %q was restored by touch: %v", dead, err)
			}
		}
		if _, _, err := authn.VerifySession(ctx, live); err != nil {
			t.Fatalf("live token at %v: %v", at, err)
		}
	}
}

func TestListSessionsExcludesEnded(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	now := start
	authn, _ := newAuth(t, &now)
	identity := ssCreateIdentity(t, authn, "user@example.com")

	short, shortSession, err := authn.IssueSession(ctx, identity, auth.AMR{auth.MethodPassword}, time.Hour)
	if err != nil {
		t.Fatalf("IssueSession short: %v", err)
	}
	long, longSession, err := authn.IssueSession(ctx, identity, auth.AMR{auth.MethodPassword}, 4*time.Hour)
	if err != nil {
		t.Fatalf("IssueSession long: %v", err)
	}

	all, err := authn.ListSessions(ctx, identity.ID)
	if err != nil || len(all) != 2 {
		t.Fatalf("initial list: %d %v", len(all), err)
	}

	now = start.Add(2 * time.Hour)
	active, err := authn.ListSessions(ctx, identity.ID)
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if len(active) != 1 || active[0].ID != longSession.ID {
		t.Fatalf("ended session still listed: %+v", active)
	}
	if _, _, err := authn.VerifySession(ctx, short); !errors.Is(err, auth.ErrSessionExpired) {
		t.Fatalf("short token: expected ErrSessionExpired, got %v", err)
	}
	if _, _, err := authn.VerifySession(ctx, long); err != nil {
		t.Fatalf("long token must still work: %v", err)
	}
	if shortSession.ID == longSession.ID {
		t.Fatal("sessions must have distinct ids")
	}
}

func TestRevokeSessionByIDOwnerScoped(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	authn, _ := newAuth(t, &now)
	identity := ssCreateIdentity(t, authn, "user@example.com")
	token, session, err := authn.IssueSession(ctx, identity, auth.AMR{auth.MethodPassword}, time.Hour)
	if err != nil {
		t.Fatalf("IssueSession: %v", err)
	}

	if err := authn.RevokeSessionByID(ctx, "someone-else", session.ID); err != nil {
		t.Fatalf("RevokeSessionByID wrong owner: %v", err)
	}
	if _, _, err := authn.VerifySession(ctx, token); err != nil {
		t.Fatalf("wrong owner must not revoke: %v", err)
	}
	if err := authn.RevokeSessionByID(ctx, identity.ID, session.ID); err != nil {
		t.Fatalf("RevokeSessionByID owner: %v", err)
	}
	if _, _, err := authn.VerifySession(ctx, token); !errors.Is(err, auth.ErrSessionNotFound) {
		t.Fatalf("owner must revoke: %v", err)
	}
}

func TestRevokeAllAndExpiredSessions(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	now := start
	authn, _ := newAuth(t, &now)
	alice := ssCreateIdentity(t, authn, "alice@example.com")
	bob := ssCreateIdentity(t, authn, "bob@example.com")

	aliceToken, _, err := authn.IssueSession(ctx, alice, auth.AMR{auth.MethodPassword}, time.Hour)
	if err != nil {
		t.Fatalf("issue alice short: %v", err)
	}
	_, _, err = authn.IssueSession(ctx, alice, auth.AMR{auth.MethodPassword}, 4*time.Hour)
	if err != nil {
		t.Fatalf("issue alice long: %v", err)
	}
	bobToken, _, err := authn.IssueSession(ctx, bob, auth.AMR{auth.MethodPassword}, 4*time.Hour)
	if err != nil {
		t.Fatalf("issue bob: %v", err)
	}

	if err := authn.RevokeAllSessions(ctx, alice.ID); err != nil {
		t.Fatalf("RevokeAllSessions: %v", err)
	}
	if _, _, err := authn.VerifySession(ctx, aliceToken); !errors.Is(err, auth.ErrSessionNotFound) {
		t.Fatalf("alice session must be revoked: %v", err)
	}
	if _, _, err := authn.VerifySession(ctx, bobToken); err != nil {
		t.Fatalf("bob must be unaffected: %v", err)
	}
	if err := authn.RevokeAllSessions(ctx, ""); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("empty identity: expected ErrNotFound, got %v", err)
	}

	short, _, err := authn.IssueSession(ctx, alice, auth.AMR{auth.MethodPassword}, time.Hour)
	if err != nil {
		t.Fatalf("issue expired short: %v", err)
	}
	long, _, err := authn.IssueSession(ctx, alice, auth.AMR{auth.MethodPassword}, 4*time.Hour)
	if err != nil {
		t.Fatalf("issue expired long: %v", err)
	}

	now = start.Add(2 * time.Hour)
	removed, err := authn.RevokeExpiredSessions(ctx, now)
	if err != nil || removed != 1 {
		t.Fatalf("RevokeExpiredSessions: %d %v", removed, err)
	}
	if _, _, err := authn.VerifySession(ctx, short); !errors.Is(err, auth.ErrSessionNotFound) {
		t.Fatalf("expired session must be removed: %v", err)
	}
	if _, _, err := authn.VerifySession(ctx, long); err != nil {
		t.Fatalf("live session must remain: %v", err)
	}
}

func TestSessionMetadataRoundTrip(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	authn, store := newAuth(t, &now)
	identity := ssCreateIdentity(t, authn, "user@example.com")
	metadata := auth.SessionMetadata{Device: "laptop", IPAddress: "192.0.2.4", UserAgent: "browser/1"}

	token, _, err := authn.IssueSessionWithOptions(ctx, identity, auth.AMR{auth.MethodPassword}, auth.SessionOptions{Metadata: metadata})
	if err != nil {
		t.Fatalf("IssueSessionWithOptions: %v", err)
	}
	_, session, err := authn.VerifySession(ctx, token)
	if err != nil {
		t.Fatalf("VerifySession: %v", err)
	}
	if session.Metadata != metadata {
		t.Fatalf("metadata did not round-trip: %+v", session.Metadata)
	}
	stored, err := store.GetSessionByTokenHash(ctx, auth.HashToken(token))
	if err != nil || stored.Metadata != metadata {
		t.Fatalf("stored metadata: %+v %v", stored, err)
	}
}

func TestSessionTokensNotStoredInPlaintext(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	authn, store := newAuth(t, &now)
	identity := ssCreateIdentity(t, authn, "user@example.com")

	token, session, err := authn.IssueSession(ctx, identity, auth.AMR{auth.MethodPassword}, time.Hour)
	if err != nil {
		t.Fatalf("IssueSession: %v", err)
	}
	byHash, err := store.GetSessionByTokenHash(ctx, auth.HashToken(token))
	if err != nil || byHash.ID != session.ID {
		t.Fatalf("hashed lookup: %+v %v", byHash, err)
	}
	if _, err := store.GetSessionByTokenHash(ctx, token); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("raw token must not be used as a key: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Refresh mode
// ---------------------------------------------------------------------------

func TestRefreshIssuePairAndDomainSeparation(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	now := start
	authn, _ := newAuth(t, &now,
		auth.WithSessionTTL(time.Hour),
		auth.WithRefreshTokens(ssRefreshPolicy()),
	)
	identity := ssCreateIdentity(t, authn, "user@example.com")

	tokens, session, err := authn.IssueSessionWithRefresh(ctx, identity, auth.AMR{auth.MethodPassword}, auth.SessionOptions{})
	if err != nil {
		t.Fatalf("IssueSessionWithRefresh: %v", err)
	}
	if tokens.SessionToken == "" || tokens.RefreshToken == "" || tokens.SessionToken == tokens.RefreshToken {
		t.Fatalf("invalid token pair: %+v", tokens)
	}
	if session.Mode != auth.SessionModeRefresh {
		t.Fatalf("expected refresh mode, got %q", session.Mode)
	}
	if !session.ExpiresAt.Equal(start.Add(time.Hour)) {
		t.Fatalf("access TTL must equal session TTL, got %v", session.ExpiresAt)
	}
	if !session.AbsoluteExpiresAt.Equal(start.Add(24 * time.Hour)) {
		t.Fatalf("absolute cap must equal MaxLifetime, got %v", session.AbsoluteExpiresAt)
	}
	if _, _, err := authn.VerifySession(ctx, tokens.SessionToken); err != nil {
		t.Fatalf("session token must verify: %v", err)
	}
	if _, _, err := authn.VerifySession(ctx, tokens.RefreshToken); !errors.Is(err, auth.ErrSessionNotFound) {
		t.Fatalf("refresh token must not pass VerifySession: %v", err)
	}
	if _, _, err := authn.VerifySessionForAudience(ctx, tokens.RefreshToken, "app"); !errors.Is(err, auth.ErrSessionNotFound) {
		t.Fatalf("refresh token must not pass audience verify: %v", err)
	}
}

func TestRefreshRotatesBothTokens(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	authn, _ := newAuth(t, &now,
		auth.WithSessionTTL(time.Hour),
		auth.WithRefreshTokens(ssRefreshPolicy()),
	)
	identity := ssCreateIdentity(t, authn, "user@example.com")
	first, session, err := authn.IssueSessionWithRefresh(ctx, identity, auth.AMR{auth.MethodPassword}, auth.SessionOptions{})
	if err != nil {
		t.Fatalf("IssueSessionWithRefresh: %v", err)
	}

	second, rotated, err := authn.RefreshSession(ctx, first.RefreshToken)
	if err != nil {
		t.Fatalf("RefreshSession: %v", err)
	}
	if second.SessionToken == first.SessionToken || second.RefreshToken == first.RefreshToken {
		t.Fatal("refresh returned an unchanged token pair")
	}
	if rotated.ID != session.ID {
		t.Fatalf("refresh changed session id: %q", rotated.ID)
	}
	if _, _, err := authn.VerifySession(ctx, second.SessionToken); err != nil {
		t.Fatalf("new session token must verify: %v", err)
	}
	if _, _, err := authn.VerifySession(ctx, first.SessionToken); !errors.Is(err, auth.ErrSessionNotFound) {
		t.Fatalf("old session token must stop working: %v", err)
	}

	third, _, err := authn.RefreshSession(ctx, second.RefreshToken)
	if err != nil {
		t.Fatalf("second RefreshSession: %v", err)
	}
	if _, _, err := authn.VerifySession(ctx, third.SessionToken); err != nil {
		t.Fatalf("third session token must verify: %v", err)
	}
	if _, _, err := authn.VerifySession(ctx, second.SessionToken); !errors.Is(err, auth.ErrSessionNotFound) {
		t.Fatalf("superseded session token must stop working: %v", err)
	}

	// Reusing the oldest, consumed refresh token must fail (and revokes family).
	if _, _, err := authn.RefreshSession(ctx, first.RefreshToken); !errors.Is(err, auth.ErrRefreshReplay) {
		t.Fatalf("old refresh token: expected ErrRefreshReplay, got %v", err)
	}
}

func TestRefreshReplayRevokesFamily(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	authn, _ := newAuth(t, &now,
		auth.WithSessionTTL(time.Hour),
		auth.WithRefreshTokens(ssRefreshPolicy()),
	)
	identity := ssCreateIdentity(t, authn, "user@example.com")
	first, _, err := authn.IssueSessionWithRefresh(ctx, identity, auth.AMR{auth.MethodPassword}, auth.SessionOptions{})
	if err != nil {
		t.Fatalf("IssueSessionWithRefresh: %v", err)
	}
	second, _, err := authn.RefreshSession(ctx, first.RefreshToken)
	if err != nil {
		t.Fatalf("RefreshSession 1: %v", err)
	}
	newTokens, _, err := authn.RefreshSession(ctx, second.RefreshToken)
	if err != nil {
		t.Fatalf("RefreshSession 2: %v", err)
	}

	if _, _, err := authn.RefreshSession(ctx, first.RefreshToken); !errors.Is(err, auth.ErrRefreshReplay) {
		t.Fatalf("replay: expected ErrRefreshReplay, got %v", err)
	}
	if _, _, err := authn.VerifySession(ctx, newTokens.SessionToken); !errors.Is(err, auth.ErrSessionNotFound) {
		t.Fatalf("newest session token must fail after replay: %v", err)
	}
	if _, _, err := authn.RefreshSession(ctx, newTokens.RefreshToken); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("newest refresh token must fail after replay: %v", err)
	}
}

type ssRefreshResult struct {
	tokens  auth.SessionTokens
	session auth.Session
	err     error
}

func TestRefreshConcurrentSingleWinner(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	authn, _ := newAuth(t, &now,
		auth.WithSessionTTL(time.Hour),
		auth.WithRefreshTokens(ssRefreshPolicy()),
	)
	identity := ssCreateIdentity(t, authn, "user@example.com")
	original, _, err := authn.IssueSessionWithRefresh(ctx, identity, auth.AMR{auth.MethodPassword}, auth.SessionOptions{})
	if err != nil {
		t.Fatalf("IssueSessionWithRefresh: %v", err)
	}

	const n = 8
	start := make(chan struct{})
	results := make(chan ssRefreshResult, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			tokens, session, err := authn.RefreshSession(ctx, original.RefreshToken)
			results <- ssRefreshResult{tokens, session, err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	wins := 0
	usablePairs := 0
	for result := range results {
		if result.err != nil {
			if !errors.Is(result.err, auth.ErrRefreshReplay) && !errors.Is(result.err, auth.ErrInvalidToken) {
				t.Fatalf("unexpected refresh error: %v", result.err)
			}
			continue
		}
		wins++
		if _, _, err := authn.VerifySession(ctx, result.tokens.SessionToken); err == nil {
			usablePairs++
		}
	}
	if wins > 1 {
		t.Fatalf("more than one refresh succeeded: %d", wins)
	}
	if usablePairs > 1 {
		t.Fatalf("more than one usable token pair: %d", usablePairs)
	}
	// The replay from the losing callers must have invalidated the family.
	if _, _, err := authn.RefreshSession(ctx, original.RefreshToken); err == nil {
		t.Fatal("old refresh token must not be usable after the concurrent exchange")
	}
}

func TestRefreshAudienceRules(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	authn, _ := newAuth(t, &now,
		auth.WithSessionTTL(time.Hour),
		auth.WithAudienceRequired(),
		auth.WithRefreshTokens(ssRefreshPolicy()),
	)
	identity := ssCreateIdentity(t, authn, "user@example.com")

	if _, _, err := authn.IssueSessionWithRefresh(ctx, identity, auth.AMR{auth.MethodPassword}, auth.SessionOptions{}); !errors.Is(err, auth.ErrAudienceRequired) {
		t.Fatalf("issue without audience: expected ErrAudienceRequired, got %v", err)
	}
	pair, _, err := authn.IssueSessionWithRefresh(ctx, identity, auth.AMR{auth.MethodPassword}, auth.SessionOptions{Audience: "app"})
	if err != nil {
		t.Fatalf("IssueSessionWithRefresh: %v", err)
	}
	if _, _, err := authn.RefreshSession(ctx, pair.RefreshToken); !errors.Is(err, auth.ErrAudienceRequired) {
		t.Fatalf("plain refresh: expected ErrAudienceRequired, got %v", err)
	}
	if _, _, err := authn.RefreshSessionForAudience(ctx, pair.RefreshToken, ""); !errors.Is(err, auth.ErrAudienceRequired) {
		t.Fatalf("empty expected audience: expected ErrAudienceRequired, got %v", err)
	}
	if _, _, err := authn.RefreshSessionForAudience(ctx, pair.RefreshToken, "wrong"); !errors.Is(err, auth.ErrAudienceMismatch) {
		t.Fatalf("mismatched audience: expected ErrAudienceMismatch, got %v", err)
	}

	// Audience failures must not consume the live refresh token.
	next, refreshed, err := authn.RefreshSessionForAudience(ctx, pair.RefreshToken, "app")
	if err != nil {
		t.Fatalf("RefreshSessionForAudience: %v", err)
	}
	if refreshed.Audience != "app" {
		t.Fatalf("audience not preserved on refresh: %q", refreshed.Audience)
	}
	if _, _, err := authn.VerifySessionForAudience(ctx, next.SessionToken, "app"); err != nil {
		t.Fatalf("VerifySessionForAudience after refresh: %v", err)
	}
	if _, _, err := authn.VerifySession(ctx, next.SessionToken); !errors.Is(err, auth.ErrAudienceRequired) {
		t.Fatalf("plain verify of bound session: expected ErrAudienceRequired, got %v", err)
	}
}

func TestRefreshExpiryRejected(t *testing.T) {
	ctx := context.Background()

	t.Run("absolute", func(t *testing.T) {
		start := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
		now := start
		authn, _ := newAuth(t, &now,
			auth.WithSessionTTL(time.Hour),
			auth.WithRefreshTokens(auth.RefreshPolicy{TokenTTL: 30 * time.Minute, MaxLifetime: 2 * time.Hour}),
		)
		identity := ssCreateIdentity(t, authn, "abs@example.com")
		pair, _, err := authn.IssueSessionWithRefresh(ctx, identity, auth.AMR{auth.MethodPassword}, auth.SessionOptions{})
		if err != nil {
			t.Fatalf("IssueSessionWithRefresh: %v", err)
		}
		now = start.Add(2 * time.Hour)
		if _, _, err := authn.RefreshSession(ctx, pair.RefreshToken); !errors.Is(err, auth.ErrSessionExpired) {
			t.Fatalf("absolute expiry: expected ErrSessionExpired, got %v", err)
		}
	})

	t.Run("refresh token ttl", func(t *testing.T) {
		start := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
		now := start
		authn, _ := newAuth(t, &now,
			auth.WithSessionTTL(time.Hour),
			auth.WithRefreshTokens(auth.RefreshPolicy{TokenTTL: 15 * time.Minute, MaxLifetime: 24 * time.Hour}),
		)
		identity := ssCreateIdentity(t, authn, "ttl@example.com")
		pair, _, err := authn.IssueSessionWithRefresh(ctx, identity, auth.AMR{auth.MethodPassword}, auth.SessionOptions{})
		if err != nil {
			t.Fatalf("IssueSessionWithRefresh: %v", err)
		}
		// Access token and absolute lifetime are still valid; only the refresh
		// token has expired.
		now = start.Add(30 * time.Minute)
		if _, _, err := authn.RefreshSession(ctx, pair.RefreshToken); !errors.Is(err, auth.ErrSessionExpired) {
			t.Fatalf("refresh ttl: expected ErrSessionExpired, got %v", err)
		}
	})

	t.Run("idle", func(t *testing.T) {
		start := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
		now := start
		authn, _ := newAuth(t, &now,
			auth.WithSessionTTL(2*time.Hour),
			auth.WithIdleTimeout(30*time.Minute),
			auth.WithRefreshTokens(auth.RefreshPolicy{TokenTTL: time.Hour, MaxLifetime: 24 * time.Hour}),
		)
		identity := ssCreateIdentity(t, authn, "idle@example.com")
		pair, session, err := authn.IssueSessionWithRefresh(ctx, identity, auth.AMR{auth.MethodPassword}, auth.SessionOptions{})
		if err != nil {
			t.Fatalf("IssueSessionWithRefresh: %v", err)
		}
		if !session.IdleExpiresAt.Equal(start.Add(30 * time.Minute)) {
			t.Fatalf("unexpected idle expiry: %v", session.IdleExpiresAt)
		}
		now = start.Add(45 * time.Minute)
		if _, _, err := authn.RefreshSession(ctx, pair.RefreshToken); !errors.Is(err, auth.ErrSessionExpired) {
			t.Fatalf("idle expiry: expected ErrSessionExpired, got %v", err)
		}
	})
}

func TestRefreshSuspendedIdentityRevokesFamily(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	authn, _ := newAuth(t, &now,
		auth.WithSessionTTL(time.Hour),
		auth.WithRefreshTokens(ssRefreshPolicy()),
	)
	identity := ssCreateIdentity(t, authn, "user@example.com")
	pair, _, err := authn.IssueSessionWithRefresh(ctx, identity, auth.AMR{auth.MethodPassword}, auth.SessionOptions{})
	if err != nil {
		t.Fatalf("IssueSessionWithRefresh: %v", err)
	}
	if err := authn.SetIdentityStatus(ctx, identity.ID, auth.StatusSuspended); err != nil {
		t.Fatalf("SetIdentityStatus: %v", err)
	}
	if _, _, err := authn.RefreshSession(ctx, pair.RefreshToken); !errors.Is(err, auth.ErrIdentitySuspended) {
		t.Fatalf("expected ErrIdentitySuspended, got %v", err)
	}
	if _, _, err := authn.VerifySession(ctx, pair.SessionToken); !errors.Is(err, auth.ErrSessionNotFound) {
		t.Fatalf("suspension must revoke the session: %v", err)
	}
	if _, _, err := authn.RefreshSession(ctx, pair.RefreshToken); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("suspension must revoke the refresh family: %v", err)
	}
}

func TestRefreshRevokesKillFamily(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	t.Run("revoke refresh token", func(t *testing.T) {
		authn, _ := newAuth(t, &now,
			auth.WithSessionTTL(time.Hour),
			auth.WithRefreshTokens(ssRefreshPolicy()),
		)
		identity := ssCreateIdentity(t, authn, "rr@example.com")
		pair, _, err := authn.IssueSessionWithRefresh(ctx, identity, auth.AMR{auth.MethodPassword}, auth.SessionOptions{})
		if err != nil {
			t.Fatalf("IssueSessionWithRefresh: %v", err)
		}
		if err := authn.RevokeRefreshToken(ctx, pair.RefreshToken); err != nil {
			t.Fatalf("RevokeRefreshToken: %v", err)
		}
		if _, _, err := authn.VerifySession(ctx, pair.SessionToken); !errors.Is(err, auth.ErrSessionNotFound) {
			t.Fatalf("session must be gone: %v", err)
		}
		if _, _, err := authn.RefreshSession(ctx, pair.RefreshToken); !errors.Is(err, auth.ErrInvalidToken) {
			t.Fatalf("refresh must be gone: %v", err)
		}
		if err := authn.RevokeRefreshToken(ctx, pair.RefreshToken); err != nil {
			t.Fatalf("RevokeRefreshToken must be idempotent: %v", err)
		}
	})

	t.Run("revoke session", func(t *testing.T) {
		authn, _ := newAuth(t, &now,
			auth.WithSessionTTL(time.Hour),
			auth.WithRefreshTokens(ssRefreshPolicy()),
		)
		identity := ssCreateIdentity(t, authn, "rs@example.com")
		pair, _, err := authn.IssueSessionWithRefresh(ctx, identity, auth.AMR{auth.MethodPassword}, auth.SessionOptions{})
		if err != nil {
			t.Fatalf("IssueSessionWithRefresh: %v", err)
		}
		if err := authn.RevokeSession(ctx, pair.SessionToken); err != nil {
			t.Fatalf("RevokeSession: %v", err)
		}
		if _, _, err := authn.RefreshSession(ctx, pair.RefreshToken); !errors.Is(err, auth.ErrInvalidToken) {
			t.Fatalf("refresh family must be gone: %v", err)
		}
		if _, _, err := authn.VerifySession(ctx, pair.SessionToken); !errors.Is(err, auth.ErrSessionNotFound) {
			t.Fatalf("session must be gone: %v", err)
		}
	})
}

func TestRefreshDisabledAndPolicyValidation(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	authn, _ := newAuth(t, &now)
	identity := ssCreateIdentity(t, authn, "user@example.com")

	if _, _, err := authn.IssueSessionWithRefresh(ctx, identity, auth.AMR{auth.MethodPassword}, auth.SessionOptions{}); !errors.Is(err, auth.ErrRefreshDisabled) {
		t.Fatalf("issue: expected ErrRefreshDisabled, got %v", err)
	}
	if _, _, err := authn.RefreshSession(ctx, "anything"); !errors.Is(err, auth.ErrRefreshDisabled) {
		t.Fatalf("refresh: expected ErrRefreshDisabled, got %v", err)
	}
	if err := authn.RevokeRefreshToken(ctx, "anything"); !errors.Is(err, auth.ErrRefreshDisabled) {
		t.Fatalf("revoke: expected ErrRefreshDisabled, got %v", err)
	}

	for name, policy := range map[string]auth.RefreshPolicy{
		"zero ttl":       {TokenTTL: 0, MaxLifetime: time.Hour},
		"zero lifetime":  {TokenTTL: time.Hour, MaxLifetime: 0},
		"lifetime < ttl": {TokenTTL: time.Hour, MaxLifetime: 30 * time.Minute},
	} {
		if _, err := auth.New(memstore.New(),
			auth.WithIdentifier(auth.Email),
			auth.WithClock(func() time.Time { return now }),
			auth.WithRefreshTokens(policy),
		); err == nil {
			t.Fatalf("%s: expected validation error", name)
		}
	}
	if _, err := auth.New(memstore.New(),
		auth.WithIdentifier(auth.Email),
		auth.WithClock(func() time.Time { return now }),
		auth.WithRefreshTokens(ssRefreshPolicy()),
	); err != nil {
		t.Fatalf("valid refresh policy: %v", err)
	}

	bare := &ssStoreOnly{Store: memstore.New()}
	if _, err := auth.New(bare,
		auth.WithIdentifier(auth.Email),
		auth.WithClock(func() time.Time { return now }),
		auth.WithRefreshTokens(ssRefreshPolicy()),
	); !errors.Is(err, auth.ErrUnsupportedCapability) {
		t.Fatalf("refresh on Store-only store: expected ErrUnsupportedCapability, got %v", err)
	}
}
