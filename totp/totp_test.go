package totp_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	ptotp "github.com/pquerna/otp/totp"

	"github.com/neghi14/any-auth"
	"github.com/neghi14/any-auth/totp"
)

func TestCredential(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0).UTC()
	credential, err := totp.New(
		totp.WithIssuer("AnyAuth"),
		totp.WithKey([]byte("0123456789abcdef0123456789abcdef")),
		totp.WithClock(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatalf("totp.New: %v", err)
	}
	identity := auth.Identity{ID: "id_test", Identifier: "user@example.com"}
	record, setup, err := credential.Enroll(ctx, identity, "")
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if record.Secret == setup.Secret || record.Confirmed || !strings.HasPrefix(setup.URL, "otpauth://totp/") {
		t.Fatalf("unexpected enrollment: %+v %+v", record, setup)
	}
	if _, _, err := credential.Verify(ctx, identity, record, "123456"); !errors.Is(err, totp.ErrNotEnabled) {
		t.Fatalf("expected ErrNotEnabled, got %v", err)
	}

	code, err := ptotp.GenerateCode(setup.Secret, now)
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	if _, err := credential.Confirm(ctx, identity, record, "000000"); !errors.Is(err, auth.ErrInvalidCode) {
		t.Fatalf("expected invalid code, got %v", err)
	}
	record, err = credential.Confirm(ctx, identity, record, code)
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if !record.Confirmed || record.Metadata["last_code"] != code {
		t.Fatalf("unexpected confirmed record: %+v", record)
	}

	if _, ok, err := credential.Verify(ctx, identity, record, code); err != nil || ok {
		t.Fatalf("replay should fail: %v %v", ok, err)
	}
	now = now.Add(30 * time.Second)
	next, err := ptotp.GenerateCode(setup.Secret, now)
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	record, ok, err := credential.Verify(ctx, identity, record, next)
	if err != nil || !ok || record.Metadata["last_code"] != next {
		t.Fatalf("Verify: %+v %v %v", record, ok, err)
	}
	stale, err := ptotp.GenerateCode(setup.Secret, now)
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	now = now.Add(2 * time.Minute)
	if _, ok, err := credential.Verify(ctx, identity, record, stale); err != nil || ok {
		t.Fatalf("stale code accepted: %v %v", ok, err)
	}
}

func TestNewValidation(t *testing.T) {
	if _, err := totp.New(totp.WithIssuer("AnyAuth"), totp.WithKey([]byte("short"))); err == nil {
		t.Fatal("expected short key error")
	}
	if _, err := totp.New(totp.WithKey([]byte("0123456789abcdef0123456789abcdef"))); err == nil {
		t.Fatal("expected issuer error")
	}
	if _, err := totp.New(
		totp.WithIssuer("AnyAuth"),
		totp.WithKey([]byte("0123456789abcdef0123456789abcdef")),
		totp.WithDigits(7),
	); err == nil {
		t.Fatal("expected digits error")
	}
}
