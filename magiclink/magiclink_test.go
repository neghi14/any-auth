package magiclink

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/neghi14/any-auth"
)

var testNow = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

func TestVerificationPolicy(t *testing.T) {
	v, err := New(WithNotify(func(context.Context, auth.Target, auth.ChallengeKey, string) error { return nil }))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var provider auth.VerificationPolicyProvider = v
	p := provider.VerificationPolicy()
	if !p.Supersede || p.MaxAttempts != 0 || p.Cooldown != 0 || p.MaxPerWindow != 0 || p.Window != 0 {
		t.Fatalf("unexpected policy: %+v", p)
	}
}

func TestTokenIsHashedAndVerifies(t *testing.T) {
	var token string
	v, err := New(
		WithNotify(func(_ context.Context, _ auth.Target, _ auth.ChallengeKey, value string) error {
			token = value
			return nil
		}),
		WithClock(func() time.Time { return testNow }),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	rec, delivery, err := v.Start(context.Background(), auth.Target{Kind: auth.Email, Identifier: "user@example.com"}, auth.PurposeLogin)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if delivery == nil {
		t.Fatal("Start returned no delivery")
	}
	if err := delivery(context.Background(), "ch_test"); err != nil {
		t.Fatalf("delivery: %v", err)
	}
	if token == "" {
		t.Fatal("no token was delivered")
	}
	if rec.SecretHash == token || strings.Contains(rec.SecretHash, token) {
		t.Fatalf("token stored in plaintext: %q", rec.SecretHash)
	}
	if rec.SecretHash != auth.HashToken(token) {
		t.Fatalf("token hash changed: %q", rec.SecretHash)
	}
	if !rec.ExpiresAt.Equal(testNow.Add(15 * time.Minute)) {
		t.Fatalf("unexpected expiry: %v", rec.ExpiresAt)
	}

	rec.Identifier = "user@example.com"
	rec.Purpose = auth.PurposeLogin
	rec.Method = auth.MethodMagicLink

	ok, err := v.Verify(context.Background(), rec, token)
	if err != nil || !ok {
		t.Fatalf("correct token: ok=%v err=%v", ok, err)
	}
	ok, err = v.Verify(context.Background(), rec, "wrong")
	if err != nil || ok {
		t.Fatalf("wrong token: ok=%v err=%v", ok, err)
	}
}
