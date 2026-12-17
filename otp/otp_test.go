package otp

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/neghi14/any-auth"
)

var testNow = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

func testSecret(b byte) []byte {
	s := make([]byte, 32)
	for i := range s {
		s[i] = b
	}
	return s
}

type harness struct {
	v    *Verification
	code string
}

func newHarness(t *testing.T, opts ...Option) *harness {
	t.Helper()
	h := &harness{}
	base := []Option{
		WithNotify(func(_ context.Context, _ auth.Target, _ auth.ChallengeKey, value string) error {
			h.code = value
			return nil
		}),
		WithClock(func() time.Time { return testNow }),
		WithHashKey("k1", testSecret(1)),
	}
	opts = append(base, opts...)
	v, err := New(opts...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h.v = v
	return h
}

func (h *harness) start(t *testing.T, identifier string, purpose auth.Purpose) auth.VerificationRecord {
	t.Helper()
	rec, delivery, err := h.v.Start(context.Background(), auth.Target{Kind: auth.Email, Identifier: identifier}, purpose)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if delivery == nil {
		t.Fatal("Start returned no delivery")
	}
	if err := delivery(context.Background(), "ch_test"); err != nil {
		t.Fatalf("delivery: %v", err)
	}
	// The core fills these after Start; mirror that for Verify.
	rec.Identifier = identifier
	rec.Purpose = purpose
	rec.Method = auth.MethodOTP
	rec.Kind = auth.Email
	return rec
}

func TestSecretHashDoesNotContainCodeOrIdentifier(t *testing.T) {
	h := newHarness(t)
	rec := h.start(t, "user@example.com", auth.PurposeLogin)
	if h.code == "" {
		t.Fatal("no code was delivered")
	}
	if strings.Contains(rec.SecretHash, h.code) {
		t.Fatalf("code %q leaked into SecretHash %q", h.code, rec.SecretHash)
	}
	if strings.Contains(rec.SecretHash, "user@example.com") {
		t.Fatalf("identifier leaked into SecretHash %q", rec.SecretHash)
	}
	if !strings.HasPrefix(rec.SecretHash, "v1.k1.") {
		t.Fatalf("unexpected stored hash format %q", rec.SecretHash)
	}
}

func TestStoredHashIsKeyedHMACNotUnkeyedSHA256(t *testing.T) {
	h := newHarness(t)
	rec := h.start(t, "user@example.com", auth.PurposeLogin)
	identifier := "user@example.com"

	unkeyed := sha256.Sum256([]byte(identifier + h.code))
	unkeyedHex := hex.EncodeToString(unkeyed[:])
	legacyColon := auth.HashToken(identifier + ":" + h.code)

	if rec.SecretHash == unkeyedHex || rec.SecretHash == legacyColon ||
		strings.HasSuffix(rec.SecretHash, unkeyedHex) || strings.HasSuffix(rec.SecretHash, legacyColon) {
		t.Fatalf("stored hash looks unkeyed: %q", rec.SecretHash)
	}

	mac := computeMAC(testSecret(1), identifier, auth.PurposeLogin, rec.ExpiresAt, h.code)
	want := "v1.k1." + base64.RawURLEncoding.EncodeToString(mac)
	if rec.SecretHash != want {
		t.Fatalf("stored hash = %q, want keyed HMAC %q", rec.SecretHash, want)
	}
}

func TestExpiryIsStableAcrossStorePrecision(t *testing.T) {
	now := testNow.Add(987654321 * time.Nanosecond)
	var code string
	v, err := New(
		WithNotify(func(_ context.Context, _ auth.Target, _ auth.ChallengeKey, value string) error {
			code = value
			return nil
		}),
		WithClock(func() time.Time { return now }),
		WithHashKey("k1", testSecret(1)),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	rec, delivery, err := v.Start(context.Background(), auth.Target{Kind: auth.Email, Identifier: "user@example.com"}, auth.PurposeLogin)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := delivery(context.Background(), "ch"); err != nil {
		t.Fatalf("delivery: %v", err)
	}
	if rec.ExpiresAt.Nanosecond() != 0 {
		t.Fatalf("expiry must use a store-stable precision: %v", rec.ExpiresAt)
	}
	rec.Identifier = "user@example.com"
	rec.Purpose = auth.PurposeLogin
	for _, truncated := range []time.Time{
		rec.ExpiresAt.Truncate(time.Microsecond),
		rec.ExpiresAt.Truncate(time.Second),
	} {
		rec.ExpiresAt = truncated
		ok, err := v.Verify(context.Background(), rec, code)
		if err != nil || !ok {
			t.Fatalf("verification after timestamp truncation to %v: ok=%v err=%v", truncated, ok, err)
		}
	}
}

func TestVerifySucceedsAndRejectsWrongCode(t *testing.T) {
	h := newHarness(t)
	rec := h.start(t, "user@example.com", auth.PurposeLogin)

	ok, err := h.v.Verify(context.Background(), rec, h.code)
	if err != nil || !ok {
		t.Fatalf("correct code: ok=%v err=%v", ok, err)
	}
	wrong := "000000"
	if wrong == h.code {
		wrong = "111111"
	}
	ok, err = h.v.Verify(context.Background(), rec, wrong)
	if err != nil || ok {
		t.Fatalf("wrong code: ok=%v err=%v", ok, err)
	}
}

func TestVerifyBindsIdentifierPurposeAndExpiry(t *testing.T) {
	h := newHarness(t)
	rec := h.start(t, "user@example.com", auth.PurposeLogin)

	tests := map[string]func(*auth.VerificationRecord){
		"identifier": func(r *auth.VerificationRecord) { r.Identifier = "other@example.com" },
		"purpose":    func(r *auth.VerificationRecord) { r.Purpose = auth.PurposeResetPassword },
		"expiry":     func(r *auth.VerificationRecord) { r.ExpiresAt = r.ExpiresAt.Add(time.Nanosecond) },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			changed := rec
			mutate(&changed)
			ok, err := h.v.Verify(context.Background(), changed, h.code)
			if err != nil || ok {
				t.Fatalf("changed %s: ok=%v err=%v", name, ok, err)
			}
		})
	}
}

func TestPreviousKeyVerifiesPrimaryIssues(t *testing.T) {
	old := newHarness(t)
	oldRec := old.start(t, "user@example.com", auth.PurposeLogin)

	rotated, err := New(
		WithNotify(func(context.Context, auth.Target, auth.ChallengeKey, string) error { return nil }),
		WithClock(func() time.Time { return testNow }),
		WithHashKey("k2", testSecret(2)),
		WithPreviousHashKeys(HashKey{ID: "k1", Secret: testSecret(1)}),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ok, err := rotated.Verify(context.Background(), oldRec, old.code)
	if err != nil || !ok {
		t.Fatalf("previous key should verify old record: ok=%v err=%v", ok, err)
	}

	newRec, _, err := rotated.Start(context.Background(), auth.Target{Kind: auth.Email, Identifier: "user@example.com"}, auth.PurposeLogin)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if !strings.HasPrefix(newRec.SecretHash, "v1.k2.") {
		t.Fatalf("new issuance must use primary key, got %q", newRec.SecretHash)
	}
}

func TestMalformedAndLegacyHashesFailClosed(t *testing.T) {
	h := newHarness(t)
	rec := h.start(t, "user@example.com", auth.PurposeLogin)
	validMAC := computeMAC(testSecret(1), rec.Identifier, rec.Purpose, rec.ExpiresAt, h.code)
	validMACB64 := base64.RawURLEncoding.EncodeToString(validMAC)

	cases := map[string]string{
		"legacy sha256":   auth.HashToken(rec.Identifier + ":" + h.code),
		"empty":           "",
		"two parts":       "v1.k1",
		"bad base64":      "v1.k1.!!!",
		"short mac":       "v1.k1." + base64.RawURLEncoding.EncodeToString(make([]byte, 31)),
		"unknown version": "v2.k1." + validMACB64,
		"unknown key":     "v1.k9." + validMACB64,
		"invalid key id":  "v1.bad!id." + validMACB64,
	}
	for name, stored := range cases {
		t.Run(name, func(t *testing.T) {
			changed := rec
			changed.SecretHash = stored
			ok, err := h.v.Verify(context.Background(), changed, h.code)
			if err != nil || ok {
				t.Fatalf("%s: ok=%v err=%v", name, ok, err)
			}
		})
	}
}

func TestOptionValidation(t *testing.T) {
	validNotify := WithNotify(func(context.Context, auth.Target, auth.ChallengeKey, string) error { return nil })

	bad := map[string][]Option{
		"missing primary":   {validNotify},
		"empty id":          {validNotify, WithHashKey("", testSecret(1))},
		"invalid id char":   {validNotify, WithHashKey("bad id", testSecret(1))},
		"long id":           {validNotify, WithHashKey(strings.Repeat("a", 65), testSecret(1))},
		"short secret":      {validNotify, WithHashKey("k1", make([]byte, 31))},
		"bad previous id":   {validNotify, WithHashKey("k1", testSecret(1)), WithPreviousHashKeys(HashKey{ID: "bad id", Secret: testSecret(2)})},
		"short previous":    {validNotify, WithHashKey("k1", testSecret(1)), WithPreviousHashKeys(HashKey{ID: "k2", Secret: make([]byte, 31)})},
		"duplicate id":      {validNotify, WithHashKey("k1", testSecret(1)), WithPreviousHashKeys(HashKey{ID: "k1", Secret: testSecret(2)})},
		"negative attempts": {validNotify, WithHashKey("k1", testSecret(1)), WithMaxAttempts(-1)},
		"negative cooldown": {validNotify, WithHashKey("k1", testSecret(1)), WithCooldown(-time.Second)},
		"negative count":    {validNotify, WithHashKey("k1", testSecret(1)), WithMaxPerWindow(-1, time.Minute)},
		"negative window":   {validNotify, WithHashKey("k1", testSecret(1)), WithMaxPerWindow(1, -time.Minute)},
	}
	for name, opts := range bad {
		t.Run(name, func(t *testing.T) {
			if _, err := New(opts...); err == nil {
				t.Fatal("expected error")
			}
		})
	}

	good := map[string][]Option{
		"symbols in id": {validNotify, WithHashKey("K_1-a", testSecret(1))},
		"64 char id":    {validNotify, WithHashKey(strings.Repeat("a", 64), testSecret(1))},
	}
	for name, opts := range good {
		t.Run(name, func(t *testing.T) {
			if _, err := New(opts...); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestPrimarySecretIsCopied(t *testing.T) {
	secret := testSecret(9)
	v, err := New(
		WithNotify(func(context.Context, auth.Target, auth.ChallengeKey, string) error { return nil }),
		WithClock(func() time.Time { return testNow }),
		WithHashKey("k1", secret),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	secret[0] ^= 0xff
	if v.primary.Secret[0] == secret[0] {
		t.Fatal("New aliased the caller's secret")
	}
}

func TestVerificationPolicy(t *testing.T) {
	h := newHarness(t)
	p := h.v.VerificationPolicy()
	if !p.Supersede || p.MaxAttempts != 0 || p.Cooldown != 0 || p.MaxPerWindow != 0 || p.Window != 0 {
		t.Fatalf("unexpected default policy: %+v", p)
	}

	v, err := New(
		WithNotify(func(context.Context, auth.Target, auth.ChallengeKey, string) error { return nil }),
		WithHashKey("k1", testSecret(1)),
		WithMaxAttempts(3),
		WithCooldown(time.Second),
		WithMaxPerWindow(7, time.Minute),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	p = v.VerificationPolicy()
	if !p.Supersede || p.MaxAttempts != 3 || p.Cooldown != time.Second || p.MaxPerWindow != 7 || p.Window != time.Minute {
		t.Fatalf("unexpected configured policy: %+v", p)
	}
}
