package auth_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/neghi14/any-auth"
	"github.com/neghi14/any-auth/magiclink"
	"github.com/neghi14/any-auth/otp"
	"github.com/neghi14/any-auth/password"
)

type fakeVerification struct {
	method   auth.Method
	secret   string
	ttl      time.Duration
	now      func() time.Time
	purposes []auth.Purpose
}

func (f *fakeVerification) Method() auth.Method {
	return f.method
}

func (f *fakeVerification) Purposes() []auth.Purpose {
	if len(f.purposes) > 0 {
		return f.purposes
	}
	return []auth.Purpose{auth.PurposeLogin, auth.PurposeVerifyIdentifier, auth.PurposeResetPassword}
}

func (f *fakeVerification) Start(_ context.Context, _ auth.Target, _ auth.Purpose) (auth.VerificationRecord, auth.Delivery, error) {
	ttl := f.ttl
	if ttl <= 0 {
		ttl = time.Minute
	}
	record := auth.VerificationRecord{
		SecretHash: auth.HashToken(f.secret),
		ExpiresAt:  f.now().Add(ttl),
	}
	return record, auth.Delivery(func(context.Context, auth.ChallengeKey) error { return nil }), nil
}

func (f *fakeVerification) Verify(_ context.Context, _ auth.VerificationRecord, proof string) (bool, error) {
	return proof == f.secret, nil
}

func TestVerificationLogin(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	fake := &fakeVerification{method: "test", secret: "code", now: func() time.Time { return now }}
	authn, store := newAuth(t, &now, auth.WithVerification(fake))

	challenge, err := authn.StartVerification(ctx, "test", auth.PurposeLogin, "User@Example.com")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	record, err := store.GetVerificationByChallenge(ctx, challenge)
	if err != nil {
		t.Fatalf("GetVerificationByChallenge: %v", err)
	}
	if !strings.HasPrefix(record.ID, "ver_") || record.Method != "test" || record.Purpose != auth.PurposeLogin {
		t.Fatalf("unexpected verification record: %+v", record)
	}
	if record.ID == string(challenge) || record.ChallengeKey != challenge || !strings.HasPrefix(string(challenge), "ch_") {
		t.Fatalf("challenge key must be separate from the verification ID: %+v challenge=%q", record, challenge)
	}

	result, err := authn.CompleteVerification(ctx, challenge, "code")
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if result.Identity.Identifier != "user@example.com" || !result.Identity.Verified {
		t.Fatalf("unexpected identity: %+v", result.Identity)
	}
	if !result.AMR.Contains("test") {
		t.Fatalf("unexpected AMR: %v", result.AMR)
	}
	used, err := store.GetVerificationByChallenge(ctx, challenge)
	if err != nil || !used.Used() || used.UsedAt == nil {
		t.Fatalf("verification should be marked used: %+v %v", used, err)
	}
	if _, err := authn.CompleteVerification(ctx, challenge, "code"); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("expected consumed verification, got %v", err)
	}
}

func TestVerificationPurposes(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	fake := &fakeVerification{method: "test", secret: "code", now: func() time.Time { return now }}
	pass, err := password.New()
	if err != nil {
		t.Fatalf("password.New: %v", err)
	}
	authn, _ := newAuth(t, &now,
		auth.WithVerification(fake),
		auth.WithCredential(pass),
	)

	identity, err := authn.CreateIdentity(ctx, "user@example.com")
	if err != nil {
		t.Fatalf("CreateIdentity: %v", err)
	}
	if identity.Verified {
		t.Fatal("new identity should be unverified")
	}
	challenge, err := authn.StartVerification(ctx, "test", auth.PurposeVerifyIdentifier, "user@example.com")
	if err != nil {
		t.Fatalf("Start verify: %v", err)
	}
	if _, err := authn.CompleteVerification(ctx, challenge, "code"); err != nil {
		t.Fatalf("Complete verify: %v", err)
	}
	verified, err := authn.GetIdentityByID(ctx, identity.ID)
	if err != nil || !verified.Verified {
		t.Fatalf("identity not verified: %+v %v", verified, err)
	}

	challenge, err = authn.StartVerification(ctx, "test", auth.PurposeResetPassword, "user@example.com")
	if err != nil {
		t.Fatalf("Start reset: %v", err)
	}
	token, _, err := authn.IssueSession(ctx, identity, auth.AMR{auth.MethodMagicLink}, time.Hour)
	if err != nil {
		t.Fatalf("IssueSession: %v", err)
	}
	result, err := authn.CompleteVerification(ctx, challenge, "code")
	if err != nil {
		t.Fatalf("Complete reset: %v", err)
	}
	if result.Identity.ID != identity.ID {
		t.Fatalf("reset returned wrong identity: %+v", result.Identity)
	}
	if _, _, err := authn.VerifySession(ctx, token); !errors.Is(err, auth.ErrSessionNotFound) {
		t.Fatalf("reset should revoke sessions, got %v", err)
	}
	if _, err := authn.EnrollCredential(ctx, identity.ID, "password", "NewCorrect9"); err != nil {
		t.Fatalf("enroll new password: %v", err)
	}
	if _, err := authn.AuthenticateCredential(ctx, "password", "user@example.com", "NewCorrect9"); err != nil {
		t.Fatalf("authenticate new password: %v", err)
	}
}

func TestVerificationAttemptsAndExpiry(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	fake := &fakeVerification{method: "test", secret: "code", ttl: time.Minute, now: func() time.Time { return now }}
	authn, _ := newAuth(t, &now,
		auth.WithVerification(fake),
		auth.WithMaxVerificationAttempts(3),
	)

	challenge, err := authn.StartVerification(ctx, "test", auth.PurposeLogin, "user@example.com")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	for i := 0; i < 3; i++ {
		if _, err := authn.CompleteVerification(ctx, challenge, "wrong"); !errors.Is(err, auth.ErrInvalidCode) {
			t.Fatalf("attempt %d: expected invalid code, got %v", i, err)
		}
	}
	if _, err := authn.CompleteVerification(ctx, challenge, "code"); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("expected destroyed verification, got %v", err)
	}

	challenge, err = authn.StartVerification(ctx, "test", auth.PurposeLogin, "user@example.com")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	now = now.Add(2 * time.Minute)
	if _, err := authn.CompleteVerification(ctx, challenge, "code"); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("expected expired verification, got %v", err)
	}
}

func TestUnsupportedPurpose(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	fake := &fakeVerification{
		method:   "login-only",
		secret:   "code",
		now:      func() time.Time { return now },
		purposes: []auth.Purpose{auth.PurposeLogin},
	}
	authn, _ := newAuth(t, &now, auth.WithVerification(fake))
	if _, err := authn.StartVerification(ctx, "login-only", auth.PurposeResetPassword, "user@example.com"); !errors.Is(err, auth.ErrUnsupportedPurpose) {
		t.Fatalf("expected ErrUnsupportedPurpose, got %v", err)
	}
}

func TestMagicLinkVerification(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	var token string
	var notifiedChallenge auth.ChallengeKey
	links, err := magiclink.New(
		magiclink.WithNotify(func(_ context.Context, _ auth.Target, challenge auth.ChallengeKey, value string) error {
			notifiedChallenge = challenge
			token = value
			return nil
		}),
		magiclink.WithClock(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatalf("magiclink.New: %v", err)
	}
	if _, _, err := links.Start(ctx, auth.Target{Kind: auth.Phone, Identifier: "+16502530000"}, auth.PurposeLogin); err == nil {
		t.Fatal("magiclink should reject phone targets")
	}
	authn, _ := newAuth(t, &now, auth.WithVerification(links))

	challenge, err := authn.StartVerification(ctx, auth.MethodMagicLink, auth.PurposeLogin, "user@example.com")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if token == "" || notifiedChallenge != challenge {
		t.Fatalf("challenge/token not delivered: %q %q", notifiedChallenge, token)
	}
	if _, err := authn.CompleteVerification(ctx, challenge, "wrong"); !errors.Is(err, auth.ErrInvalidCode) {
		t.Fatalf("expected invalid code, got %v", err)
	}
	result, err := authn.CompleteVerification(ctx, challenge, token)
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if !result.Identity.Verified {
		t.Fatalf("identity not verified: %+v", result.Identity)
	}

	first := challenge
	challenge, err = authn.StartVerification(ctx, auth.MethodMagicLink, auth.PurposeLogin, "user@example.com")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if _, err := authn.CompleteVerification(ctx, first, token); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("used challenge should be invalid, got %v", err)
	}
	if _, err := authn.CompleteVerification(ctx, challenge, token); err != nil {
		t.Fatalf("new challenge should work: %v", err)
	}
}

func TestOTPVerificationAndPhone(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	var code string
	var notifiedChallenge auth.ChallengeKey
	var target auth.Target
	codes, err := otp.New(
		otp.WithNotify(func(_ context.Context, got auth.Target, challenge auth.ChallengeKey, value string) error {
			target = got
			notifiedChallenge = challenge
			code = value
			return nil
		}),
		otp.WithClock(func() time.Time { return now }),
		otp.WithHashKey("test-key", []byte("0123456789abcdef0123456789abcdef")),
	)
	if err != nil {
		t.Fatalf("otp.New: %v", err)
	}
	authn, _ := newAuth(t, &now,
		auth.WithIdentifier(auth.Phone),
		auth.WithPhoneRegion("US"),
		auth.WithVerification(codes),
	)

	challenge, err := authn.StartVerification(ctx, auth.MethodOTP, auth.PurposeLogin, "(650) 253-0000")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if target.Kind != auth.Phone || target.Identifier != "+16502530000" || len(code) != 6 || strings.Trim(code, "0123456789") != "" {
		t.Fatalf("unexpected delivery: %+v %q", target, code)
	}
	if notifiedChallenge != challenge {
		t.Fatalf("notified challenge %q, want %q", notifiedChallenge, challenge)
	}
	wrong := "000000"
	if wrong == code {
		wrong = "111111"
	}
	if _, err := authn.CompleteVerification(ctx, challenge, wrong); !errors.Is(err, auth.ErrInvalidCode) {
		t.Fatalf("expected invalid code, got %v", err)
	}
	result, err := authn.CompleteVerification(ctx, challenge, code)
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if result.Identity.Kind != auth.Phone || result.Identity.Identifier != "+16502530000" {
		t.Fatalf("unexpected identity: %+v", result.Identity)
	}
}
