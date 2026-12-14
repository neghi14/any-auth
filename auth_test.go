package auth_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	ptotp "github.com/pquerna/otp/totp"

	"github.com/neghi14/any-auth"
	"github.com/neghi14/any-auth/apikey"
	"github.com/neghi14/any-auth/password"
	"github.com/neghi14/any-auth/store/memstore"
	"github.com/neghi14/any-auth/totp"
)

func newAuth(t *testing.T, now *time.Time, opts ...auth.Option) (*auth.Auth, *memstore.Store) {
	t.Helper()
	store := memstore.New()
	base := []auth.Option{
		auth.WithIdentifier(auth.Email),
		auth.WithClock(func() time.Time { return *now }),
	}
	authn, err := auth.New(store, append(base, opts...)...)
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	return authn, store
}

func TestIdentityAndSessions(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	authn, store := newAuth(t, &now)

	identity, err := authn.CreateIdentity(ctx, " User@Example.com ")
	if err != nil {
		t.Fatalf("CreateIdentity: %v", err)
	}
	if !strings.HasPrefix(identity.ID, "id_") {
		t.Fatalf("identity id %q does not use id_ prefix", identity.ID)
	}
	if identity.Identifier != "user@example.com" || identity.Verified || identity.Status != auth.StatusActive {
		t.Fatalf("unexpected identity: %+v", identity)
	}
	if _, err := authn.CreateIdentity(ctx, "user@example.com"); !errors.Is(err, auth.ErrIdentifierTaken) {
		t.Fatalf("expected ErrIdentifierTaken, got %v", err)
	}
	byIdentifier, err := authn.GetIdentityByIdentifier(ctx, "USER@example.com")
	if err != nil || byIdentifier.ID != identity.ID {
		t.Fatalf("GetIdentityByIdentifier: %+v %v", byIdentifier, err)
	}

	token, session, err := authn.IssueSession(ctx, identity, auth.AMR{auth.MethodPassword}, time.Hour)
	if err != nil {
		t.Fatalf("IssueSession: %v", err)
	}
	if !strings.HasPrefix(session.ID, "ses_") {
		t.Fatalf("session id %q does not use ses_ prefix", session.ID)
	}
	resolved, gotSession, err := authn.VerifySession(ctx, token)
	if err != nil || resolved.ID != identity.ID || gotSession.ID != session.ID {
		t.Fatalf("VerifySession: %+v %+v %v", resolved, gotSession, err)
	}
	if err := authn.RevokeSession(ctx, token); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	if _, _, err := authn.VerifySession(ctx, token); !errors.Is(err, auth.ErrSessionNotFound) {
		t.Fatalf("expected revoked session, got %v", err)
	}

	second, _, err := authn.IssueSession(ctx, identity, auth.AMR{auth.MethodMagicLink}, time.Hour)
	if err != nil {
		t.Fatalf("IssueSession: %v", err)
	}
	now = now.Add(2 * time.Hour)
	if _, _, err := authn.VerifySession(ctx, second); !errors.Is(err, auth.ErrSessionExpired) {
		t.Fatalf("expected expired session, got %v", err)
	}
	now = now.Add(-2 * time.Hour)

	liveToken, _, err := authn.IssueSession(ctx, identity, auth.AMR{auth.MethodPassword}, time.Hour)
	if err != nil {
		t.Fatalf("IssueSession: %v", err)
	}
	if err := authn.SetIdentityStatus(ctx, identity.ID, auth.StatusSuspended); err != nil {
		t.Fatalf("SetIdentityStatus: %v", err)
	}
	if _, _, err := authn.VerifySession(ctx, liveToken); !errors.Is(err, auth.ErrIdentitySuspended) {
		t.Fatalf("expected suspended session, got %v", err)
	}
	suspended, err := authn.GetIdentityByID(ctx, identity.ID)
	if err != nil {
		t.Fatalf("GetIdentityByID: %v", err)
	}
	if _, _, err := authn.IssueSession(ctx, suspended, auth.AMR{auth.MethodPassword}, time.Hour); !errors.Is(err, auth.ErrIdentitySuspended) {
		t.Fatalf("expected suspended identity, got %v", err)
	}

	record, err := store.GetCredential(ctx, identity.ID, "missing")
	if !errors.Is(err, auth.ErrNotFound) || record.ID != "" {
		t.Fatalf("unexpected credential lookup: %+v %v", record, err)
	}
}

func TestPhoneIdentifier(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	authn, _ := newAuth(t, &now,
		auth.WithIdentifier(auth.Phone),
		auth.WithPhoneRegion("US"),
	)
	identity, err := authn.CreateIdentity(ctx, "(650) 253-0000")
	if err != nil {
		t.Fatalf("CreateIdentity: %v", err)
	}
	if identity.Kind != auth.Phone || identity.Identifier != "+16502530000" {
		t.Fatalf("unexpected phone identity: %+v", identity)
	}
	if _, err := authn.CreateIdentity(ctx, "not-a-phone"); !errors.Is(err, auth.ErrInvalidIdentifier) {
		t.Fatalf("expected ErrInvalidIdentifier, got %v", err)
	}
}

func TestPasswordAndAPIKey(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	pass, err := password.New()
	if err != nil {
		t.Fatalf("password.New: %v", err)
	}
	authn, store := newAuth(t, &now,
		auth.WithCredential(pass),
		auth.WithCredential(apikey.New()),
	)
	identity, err := authn.CreateIdentity(ctx, "user@example.com")
	if err != nil {
		t.Fatalf("CreateIdentity: %v", err)
	}
	if _, err := authn.EnrollCredential(ctx, identity.ID, "password", "weak"); !errors.Is(err, password.ErrWeakPassword) {
		t.Fatalf("expected weak password error, got %v", err)
	}
	if _, err := authn.EnrollCredential(ctx, identity.ID, "password", "CorrectHorse9"); err != nil {
		t.Fatalf("EnrollCredential: %v", err)
	}
	record, err := store.GetCredential(ctx, identity.ID, "password")
	if err != nil {
		t.Fatalf("Credential: %v", err)
	}
	if !strings.HasPrefix(record.ID, "cred_") || !record.Confirmed {
		t.Fatalf("unexpected password record: %+v", record)
	}

	result, err := authn.AuthenticateCredential(ctx, "password", "USER@example.com", "CorrectHorse9")
	if err != nil || result.Identity.ID != identity.ID || !result.AMR.Contains(auth.MethodPassword) {
		t.Fatalf("AuthenticateCredential: %+v %v", result, err)
	}
	if _, err := authn.AuthenticateCredential(ctx, "password", "user@example.com", "WrongHorse9"); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("expected invalid credentials, got %v", err)
	}

	if _, err := authn.EnrollCredential(ctx, identity.ID, "password", "NewCorrect9"); err != nil {
		t.Fatalf("re-enroll password: %v", err)
	}
	if _, err := authn.AuthenticateCredential(ctx, "password", "user@example.com", "CorrectHorse9"); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("old password should fail, got %v", err)
	}
	if _, err := authn.AuthenticateCredential(ctx, "password", "user@example.com", "NewCorrect9"); err != nil {
		t.Fatalf("new password should work: %v", err)
	}

	setup, err := authn.EnrollCredential(ctx, identity.ID, "api_key", "")
	if err != nil {
		t.Fatalf("enroll api key: %v", err)
	}
	if setup.Secret == "" {
		t.Fatal("api key setup secret is empty")
	}
	result, err = authn.AuthenticateCredentialBySecret(ctx, "api_key", setup.Secret)
	if err != nil {
		t.Fatalf("authenticate api key: %v", err)
	}
	if !result.AMR.Contains(auth.MethodAPIKey) {
		t.Fatalf("unexpected api key AMR: %v", result.AMR)
	}
	if _, err := authn.AuthenticateCredentialBySecret(ctx, "api_key", "wrong"); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("expected invalid api key, got %v", err)
	}
	if _, err := authn.AuthenticateCredentialBySecret(ctx, "password", "CorrectHorse9"); !errors.Is(err, auth.ErrUnsupportedMethod) {
		t.Fatalf("password must not support secret lookup, got %v", err)
	}
	if _, err := authn.AuthenticateCredentialBySecret(ctx, "missing", "key"); !errors.Is(err, auth.ErrUnsupportedMethod) {
		t.Fatalf("expected unsupported method, got %v", err)
	}

	rotated, err := authn.EnrollCredential(ctx, identity.ID, "api_key", "")
	if err != nil {
		t.Fatalf("rotate api key: %v", err)
	}
	if _, err := authn.AuthenticateCredentialBySecret(ctx, "api_key", setup.Secret); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("old api key should fail, got %v", err)
	}
	if _, err := authn.AuthenticateCredentialBySecret(ctx, "api_key", rotated.Secret); err != nil {
		t.Fatalf("rotated api key should work: %v", err)
	}

	if err := authn.SetIdentityStatus(ctx, identity.ID, auth.StatusSuspended); err != nil {
		t.Fatalf("SetIdentityStatus: %v", err)
	}
	if _, err := authn.AuthenticateCredential(ctx, "password", "user@example.com", "NewCorrect9"); !errors.Is(err, auth.ErrIdentitySuspended) {
		t.Fatalf("expected suspended identity, got %v", err)
	}
}

func TestRegisterIdentityRejectsWeakPasswordWithoutCreatingIdentity(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	pass, err := password.New()
	if err != nil {
		t.Fatalf("password.New: %v", err)
	}
	authn, _ := newAuth(t, &now, auth.WithCredential(pass))

	if _, _, err := authn.RegisterIdentity(ctx, "new@example.com", auth.MethodPassword, "weak"); !errors.Is(err, password.ErrWeakPassword) {
		t.Fatalf("expected weak password error, got %v", err)
	}
	if _, err := authn.GetIdentityByIdentifier(ctx, "new@example.com"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("rejected password must not create an identity, got %v", err)
	}

	identity, _, err := authn.RegisterIdentity(ctx, "new@example.com", auth.MethodPassword, "CorrectHorse9")
	if err != nil {
		t.Fatalf("RegisterIdentity: %v", err)
	}
	if identity.Identifier != "new@example.com" {
		t.Fatalf("unexpected identity: %+v", identity)
	}
	if _, err := authn.AuthenticateCredential(ctx, auth.MethodPassword, "new@example.com", "CorrectHorse9"); err != nil {
		t.Fatalf("AuthenticateCredential: %v", err)
	}
	if _, _, err := authn.RegisterIdentity(ctx, "new@example.com", auth.MethodPassword, "AnotherCorrect9"); !errors.Is(err, auth.ErrIdentifierTaken) {
		t.Fatalf("expected ErrIdentifierTaken, got %v", err)
	}
}

func TestTOTPStepUp(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	key := []byte("0123456789abcdef0123456789abcdef")
	twoFactor, err := totp.New(
		totp.WithIssuer("AnyAuth"),
		totp.WithKey(key),
		totp.WithClock(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatalf("totp.New: %v", err)
	}
	pass, err := password.New()
	if err != nil {
		t.Fatalf("password.New: %v", err)
	}
	authn, _ := newAuth(t, &now,
		auth.WithCredential(pass),
		auth.WithCredential(twoFactor),
	)
	identity, err := authn.CreateIdentity(ctx, "admin@example.com")
	if err != nil {
		t.Fatalf("CreateIdentity: %v", err)
	}
	if _, err := authn.EnrollCredential(ctx, identity.ID, "password", "CorrectHorse9"); err != nil {
		t.Fatalf("enroll password: %v", err)
	}
	setup, err := authn.EnrollCredential(ctx, identity.ID, "totp", "")
	if err != nil {
		t.Fatalf("enroll totp: %v", err)
	}
	code, err := ptotp.GenerateCode(setup.Secret, now)
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	if err := authn.ConfirmCredential(ctx, identity.ID, "totp", code); err != nil {
		t.Fatalf("ConfirmCredential: %v", err)
	}

	result, err := authn.AuthenticateCredential(ctx, "password", "admin@example.com", "CorrectHorse9")
	if err != nil {
		t.Fatalf("AuthenticateCredential: %v", err)
	}
	token, session, err := authn.IssueSession(ctx, identity, result.AMR, 15*time.Minute)
	if err != nil {
		t.Fatalf("IssueSession: %v", err)
	}
	if session.AMR.Contains(auth.MethodTOTP) {
		t.Fatal("password session should not have totp yet")
	}

	now = now.Add(30 * time.Second)
	stepUpCode, err := ptotp.GenerateCode(setup.Secret, now)
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	session, err = authn.StepUpSession(ctx, token, "totp", stepUpCode)
	if err != nil {
		t.Fatalf("StepUpSession: %v", err)
	}
	if !session.AMR.Contains(auth.MethodPassword, auth.MethodTOTP) {
		t.Fatalf("unexpected AMR: %v", session.AMR)
	}
}

type limiterFunc func(ctx context.Context, key string) (bool, error)

func (f limiterFunc) Allow(ctx context.Context, key string) (bool, error) {
	return f(ctx, key)
}

func TestLimiter(t *testing.T) {
	ctx := context.Background()
	if err := auth.Allow(ctx, nil, "key"); err != nil {
		t.Fatalf("nil limiter should allow: %v", err)
	}
	if err := auth.Allow(ctx, limiterFunc(func(context.Context, string) (bool, error) { return true, nil }), "key"); err != nil {
		t.Fatalf("allow: %v", err)
	}
	if err := auth.Allow(ctx, limiterFunc(func(context.Context, string) (bool, error) { return false, nil }), "key"); !errors.Is(err, auth.ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited, got %v", err)
	}
	failure := errors.New("limiter down")
	if err := auth.Allow(ctx, limiterFunc(func(context.Context, string) (bool, error) { return false, failure }), "key"); !errors.Is(err, failure) {
		t.Fatalf("expected limiter error, got %v", err)
	}
}

func TestOptions(t *testing.T) {
	store := memstore.New()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	clock := auth.WithClock(func() time.Time { return now })

	if _, err := auth.New(nil, auth.WithIdentifier(auth.Email)); err == nil {
		t.Fatal("expected missing store error")
	}
	if _, err := auth.New(store); !errors.Is(err, auth.ErrInvalidKind) {
		t.Fatalf("expected identifier error, got %v", err)
	}
	first, err := password.New()
	if err != nil {
		t.Fatalf("password.New: %v", err)
	}
	second, err := password.New()
	if err != nil {
		t.Fatalf("password.New: %v", err)
	}
	if _, err := auth.New(store,
		auth.WithIdentifier(auth.Email),
		auth.WithCredential(first),
		auth.WithCredential(second),
		clock,
	); err == nil {
		t.Fatal("expected duplicate credential error")
	}
	if _, err := auth.New(store,
		auth.WithIdentifier(auth.Email),
		auth.WithOAuth(&fakeOAuth{provider: "fake"}),
		clock,
	); err == nil {
		t.Fatal("expected oauth state key error")
	}
	if _, err := auth.New(store,
		auth.WithIdentifier(auth.Email),
		auth.WithSessionTTL(0),
		clock,
	); err == nil {
		t.Fatal("expected session ttl error")
	}
}
