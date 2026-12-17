package password_test

import (
	"context"
	"testing"

	"github.com/alexedwards/argon2id"

	"github.com/neghi14/any-auth"
	"github.com/neghi14/any-auth/password"
)

const (
	goodPassword = "Abcdefgh12"
	weakMemory   = 19 * 1024
)

func weakParams() password.Params {
	return password.Params{Memory: weakMemory, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}
}

func strongParams() password.Params {
	return password.Params{Memory: 2 * weakMemory, Iterations: 2, Parallelism: 1, SaltLength: 16, KeyLength: 32}
}

func hashWith(t *testing.T, p password.Params, plain string) string {
	t.Helper()
	h, err := argon2id.CreateHash(plain, &argon2id.Params{
		Memory:      p.Memory,
		Iterations:  p.Iterations,
		Parallelism: p.Parallelism,
		SaltLength:  p.SaltLength,
		KeyLength:   p.KeyLength,
	})
	if err != nil {
		t.Fatalf("CreateHash: %v", err)
	}
	return h
}

func TestDefaultParamsMirrorArgon2id(t *testing.T) {
	got := password.DefaultParams()
	want := argon2id.DefaultParams
	if got.Memory != want.Memory || got.Iterations != want.Iterations ||
		got.Parallelism != want.Parallelism || got.SaltLength != want.SaltLength ||
		got.KeyLength != want.KeyLength {
		t.Fatalf("DefaultParams() = %+v, argon2id.DefaultParams = %+v", got, *want)
	}
}

func TestWithParamsValidation(t *testing.T) {
	valid := []struct {
		name   string
		params password.Params
	}{
		{"zero uses defaults", password.Params{}},
		{"partial fills rest with defaults", password.Params{Iterations: 2}},
		{"minimums", weakParams()},
		{"custom", password.Params{Memory: 20 * 1024, Iterations: 2, Parallelism: 1, SaltLength: 20, KeyLength: 40}},
	}
	for _, tc := range valid {
		if _, err := password.New(password.WithParams(tc.params)); err != nil {
			t.Errorf("%s: unexpected error: %v", tc.name, err)
		}
	}

	invalid := []struct {
		name   string
		params password.Params
	}{
		{"memory too low", password.Params{Memory: 1024}},
		{"memory too high", password.Params{Memory: 4*1024*1024 + 1}},
		{"iterations too high", password.Params{Iterations: 21}},
		{"salt too short", password.Params{SaltLength: 8}},
		{"key too short", password.Params{KeyLength: 16}},
	}
	for _, tc := range invalid {
		if _, err := password.New(password.WithParams(tc.params)); err == nil {
			t.Errorf("%s: expected an error", tc.name)
		}
	}
}

func TestHashWithCustomParams(t *testing.T) {
	p := password.Params{Memory: 20 * 1024, Iterations: 2, Parallelism: 1, SaltLength: 20, KeyLength: 40}
	c, err := password.New(password.WithParams(p))
	if err != nil {
		t.Fatal(err)
	}
	record, _, err := c.Enroll(context.Background(), auth.Identity{}, goodPassword)
	if err != nil {
		t.Fatal(err)
	}
	stored, _, _, err := argon2id.DecodeHash(record.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Memory != p.Memory || stored.Iterations != p.Iterations ||
		stored.Parallelism != p.Parallelism || stored.SaltLength != p.SaltLength ||
		stored.KeyLength != p.KeyLength {
		t.Fatalf("stored params = %+v, want %+v", *stored, p)
	}
}

func TestVerifyUpgradesOnSuccess(t *testing.T) {
	c, err := password.New(password.WithParams(strongParams()))
	if err != nil {
		t.Fatal(err)
	}
	oldHash := hashWith(t, weakParams(), goodPassword)
	record := auth.CredentialRecord{Secret: oldHash, Confirmed: true}

	updated, ok, err := c.Verify(context.Background(), auth.Identity{}, record, goodPassword)
	if err != nil || !ok {
		t.Fatalf("Verify: ok=%v err=%v", ok, err)
	}
	if updated.Secret == oldHash {
		t.Fatal("hash was not upgraded")
	}
	stored, _, _, err := argon2id.DecodeHash(updated.Secret)
	if err != nil {
		t.Fatal(err)
	}
	want := strongParams()
	if stored.Memory != want.Memory || stored.Iterations != want.Iterations {
		t.Fatalf("upgraded params = m=%d,t=%d, want m=%d,t=%d", stored.Memory, stored.Iterations, want.Memory, want.Iterations)
	}
	if match, err := argon2id.ComparePasswordAndHash(goodPassword, updated.Secret); err != nil || !match {
		t.Fatalf("upgraded hash does not verify: match=%v err=%v", match, err)
	}
}

func TestVerifyNoUpgradeOnFailure(t *testing.T) {
	c, err := password.New(password.WithParams(strongParams()))
	if err != nil {
		t.Fatal(err)
	}
	oldHash := hashWith(t, weakParams(), goodPassword)
	record := auth.CredentialRecord{Secret: oldHash, Confirmed: true}

	updated, ok, err := c.Verify(context.Background(), auth.Identity{}, record, "WrongPass12")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("wrong password matched")
	}
	if updated.Secret != oldHash {
		t.Fatal("hash changed on failed comparison")
	}
}

func TestVerifyDoesNotDowngrade(t *testing.T) {
	c, err := password.New(password.WithParams(weakParams()))
	if err != nil {
		t.Fatal(err)
	}
	strongHash := hashWith(t, strongParams(), goodPassword)
	record := auth.CredentialRecord{Secret: strongHash, Confirmed: true}

	updated, ok, err := c.Verify(context.Background(), auth.Identity{}, record, goodPassword)
	if err != nil || !ok {
		t.Fatalf("Verify: ok=%v err=%v", ok, err)
	}
	if updated.Secret != strongHash {
		t.Fatal("stronger hash was replaced with weaker params")
	}
}

func TestDefaultDoesNotUpgrade(t *testing.T) {
	c, err := password.New()
	if err != nil {
		t.Fatal(err)
	}
	record, _, err := c.Enroll(context.Background(), auth.Identity{}, goodPassword)
	if err != nil {
		t.Fatal(err)
	}
	updated, ok, err := c.Verify(context.Background(), auth.Identity{}, record, goodPassword)
	if err != nil || !ok {
		t.Fatalf("Verify: ok=%v err=%v", ok, err)
	}
	if updated.Secret != record.Secret {
		t.Fatal("default params triggered an unnecessary rehash")
	}
}
