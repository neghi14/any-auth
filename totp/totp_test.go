package totp_test

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	ptotp "github.com/pquerna/otp/totp"

	"github.com/neghi14/any-auth"
	"github.com/neghi14/any-auth/totp"
)

var _ auth.ReplayProtectedCredential = (*totp.Credential)(nil)

const stepMetadataKey = "totp_last_step"

func newCredential(t *testing.T, now func() time.Time, opts ...totp.Option) *totp.Credential {
	t.Helper()
	all := append([]totp.Option{totp.WithIssuer("AnyAuth"), totp.WithClock(now)}, opts...)
	c, err := totp.New(all...)
	if err != nil {
		t.Fatalf("totp.New: %v", err)
	}
	return c
}

func codeAt(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	code, err := ptotp.GenerateCode(secret, at)
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	return code
}

// legacySeal reproduces the old unversioned base64(nonce||ciphertext) format
// with nil AAD so tests can prove old records stay usable.
func legacySeal(t *testing.T, key []byte, secret string) string {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte(secret), nil))
}

func TestCredentialFlow(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0).UTC()
	key := []byte("0123456789abcdef0123456789abcdef")
	credential := newCredential(t, func() time.Time { return now }, totp.WithKey(key))
	identity := auth.Identity{ID: "id_test", Identifier: "user@example.com"}

	record, setup, err := credential.Enroll(ctx, identity, "")
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(record.Secret)
	if err != nil {
		t.Fatalf("decode secret: %v", err)
	}
	if bytes.Contains(raw, []byte(setup.Secret)) {
		t.Fatal("secret stored in plaintext")
	}
	if record.Secret == setup.Secret || record.Confirmed || !strings.HasPrefix(setup.URL, "otpauth://totp/") {
		t.Fatalf("unexpected enrollment: %+v %+v", record, setup)
	}
	if _, _, err := credential.Verify(ctx, identity, record, "123456"); !errors.Is(err, totp.ErrNotEnabled) {
		t.Fatalf("expected ErrNotEnabled, got %v", err)
	}

	before := record
	if _, err := credential.Confirm(ctx, identity, record, "000000"); !errors.Is(err, auth.ErrInvalidCode) {
		t.Fatalf("expected invalid code, got %v", err)
	}
	// Invalid code must leave the record unchanged.
	if got, _ := credential.Confirm(ctx, identity, record, "000000"); !reflect.DeepEqual(got, before) {
		t.Fatalf("invalid Confirm changed record: %+v", got)
	}

	code := codeAt(t, setup.Secret, now)
	record, err = credential.Confirm(ctx, identity, record, code)
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if !record.Confirmed {
		t.Fatal("record not confirmed")
	}
	wantStep := strconv.FormatInt(now.Unix()/30, 10)
	if record.Metadata[stepMetadataKey] != wantStep || record.Metadata["totp_period"] != "30" {
		t.Fatalf("unexpected replay metadata: %+v", record.Metadata)
	}
	if _, ok := record.Metadata["last_code"]; ok {
		t.Fatal("legacy last_code was written")
	}

	afterConfirm := record
	got, ok, err := credential.Verify(ctx, identity, record, code)
	if err != nil || ok {
		t.Fatalf("same code after Confirm should replay: %v %v", ok, err)
	}
	if !reflect.DeepEqual(got, afterConfirm) {
		t.Fatalf("replayed Verify changed record: %+v", got)
	}

	now = now.Add(30 * time.Second)
	next := codeAt(t, setup.Secret, now)
	record, ok, err = credential.Verify(ctx, identity, record, next)
	if err != nil || !ok {
		t.Fatalf("Verify next step: %v %v", ok, err)
	}
	if record.Metadata[stepMetadataKey] != strconv.FormatInt(now.Unix()/30, 10) {
		t.Fatalf("step not advanced: %+v", record.Metadata)
	}

	// An older step still inside the skew window is replay, not a fresh login.
	older := codeAt(t, setup.Secret, now.Add(-30*time.Second))
	before = record
	got, ok, err = credential.Verify(ctx, identity, record, older)
	if err != nil || ok {
		t.Fatalf("older step accepted: %v %v", ok, err)
	}
	if !reflect.DeepEqual(got, before) {
		t.Fatalf("replayed older step changed record: %+v", got)
	}

	// A code outside the skew window is expired.
	now = now.Add(2 * time.Minute)
	if _, ok, err := credential.Verify(ctx, identity, record, next); err != nil || ok {
		t.Fatalf("expired code accepted: %v %v", ok, err)
	}
}

func TestLegacyDecryptAndUpgrade(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0).UTC()
	key := []byte("0123456789abcdef0123456789abcdef")
	credential := newCredential(t, func() time.Time { return now }, totp.WithKey(key))
	identity := auth.Identity{ID: "id_test", Identifier: "user@example.com"}
	secret := "JBSWY3DPEHPK3PXP"
	code := codeAt(t, secret, now)

	legacy := legacySeal(t, key, secret)
	record := auth.CredentialRecord{IdentityID: identity.ID, Method: auth.MethodTOTP, Secret: legacy}
	record, err := credential.Confirm(ctx, identity, record, code)
	if err != nil {
		t.Fatalf("Confirm legacy: %v", err)
	}
	if record.Secret == legacy || !record.Confirmed {
		t.Fatalf("legacy Confirm did not upgrade: %+v", record)
	}
	now = now.Add(30 * time.Second)
	record, ok, err := credential.Verify(ctx, identity, record, codeAt(t, secret, now))
	if err != nil || !ok {
		t.Fatalf("Verify upgraded record: %v %v", ok, err)
	}

	// Verify also upgrades a confirmed legacy record.
	now = time.Unix(1_700_000_000, 0).UTC()
	legacy2 := legacySeal(t, key, secret)
	record2 := auth.CredentialRecord{IdentityID: identity.ID, Method: auth.MethodTOTP, Secret: legacy2, Confirmed: true}
	record2, ok, err = credential.Verify(ctx, identity, record2, code)
	if err != nil || !ok || record2.Secret == legacy2 {
		t.Fatalf("Verify legacy upgrade: %+v %v %v", record2, ok, err)
	}
}

func TestAADBinding(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0).UTC()
	key := []byte("0123456789abcdef0123456789abcdef")
	credential := newCredential(t, func() time.Time { return now }, totp.WithKey(key))
	identity := auth.Identity{ID: "id_a", Identifier: "a@example.com"}

	record, setup, err := credential.Enroll(ctx, identity, "")
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	record, err = credential.Confirm(ctx, identity, record, codeAt(t, setup.Secret, now))
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	next := codeAt(t, setup.Secret, now.Add(30*time.Second))

	other := auth.Identity{ID: "id_b", Identifier: "b@example.com"}
	copied := record
	copied.IdentityID = other.ID
	if _, _, err := credential.Verify(ctx, other, copied, next); !errors.Is(err, totp.ErrSecretUnreadable) {
		t.Fatalf("copied record should not decrypt: %v", err)
	}

	swapped := record
	swapped.Method = auth.MethodPassword
	if _, _, err := credential.Verify(ctx, identity, swapped, next); !errors.Is(err, totp.ErrSecretUnreadable) {
		t.Fatalf("swapped method should not decrypt: %v", err)
	}
}

func TestKeyRotation(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0).UTC()
	oldKey := []byte("oldkey0123456789abcdef0123456789")
	newKey := []byte("newkey0123456789abcdef0123456789")
	oldCred := newCredential(t, func() time.Time { return now }, totp.WithKeyRing("k1", totp.Key{ID: "k1", Key: oldKey}))
	identity := auth.Identity{ID: "id_test", Identifier: "user@example.com"}

	record, setup, err := oldCred.Enroll(ctx, identity, "")
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	record, err = oldCred.Confirm(ctx, identity, record, codeAt(t, setup.Secret, now))
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}

	rotated := newCredential(t, func() time.Time { return now }, totp.WithKeyRing("k2",
		totp.Key{ID: "k1", Key: oldKey}, totp.Key{ID: "k2", Key: newKey}))
	now = now.Add(30 * time.Second)
	sealedBefore := record.Secret
	record, ok, err := rotated.Verify(ctx, identity, record, codeAt(t, setup.Secret, now))
	if err != nil || !ok {
		t.Fatalf("Verify with rotated keyring: %v %v", ok, err)
	}
	if record.Secret == sealedBefore {
		t.Fatal("rotation did not re-encrypt the secret")
	}
	if _, _, err := oldCred.Verify(ctx, identity, record, codeAt(t, setup.Secret, now)); !errors.Is(err, totp.ErrSecretUnreadable) {
		t.Fatalf("old-only keyring should not open new secret: %v", err)
	}
	now = now.Add(30 * time.Second)
	if _, ok, err := rotated.Verify(ctx, identity, record, codeAt(t, setup.Secret, now)); err != nil || !ok {
		t.Fatalf("Verify after rotation: %v %v", ok, err)
	}
}

func TestLegacyLastCodeRejected(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0).UTC()
	credential := newCredential(t, func() time.Time { return now }, totp.WithKey([]byte("0123456789abcdef0123456789abcdef")))
	identity := auth.Identity{ID: "id_test", Identifier: "user@example.com"}

	record, setup, err := credential.Enroll(ctx, identity, "")
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	code := codeAt(t, setup.Secret, now)
	record.Metadata = map[string]string{"last_code": code}
	record.Confirmed = true
	if _, _, err := credential.Verify(ctx, identity, record, code); !errors.Is(err, totp.ErrReenrollRequired) {
		t.Fatalf("expected ErrReenrollRequired on Verify, got %v", err)
	}

	unconfirmed := record
	unconfirmed.Confirmed = false
	if _, err := credential.Confirm(ctx, identity, unconfirmed, code); !errors.Is(err, totp.ErrReenrollRequired) {
		t.Fatalf("expected ErrReenrollRequired on Confirm, got %v", err)
	}
}

func TestOptionValidation(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	short := []byte("short")
	cases := []struct {
		name string
		opts []totp.Option
	}{
		{"short key", []totp.Option{totp.WithIssuer("AnyAuth"), totp.WithKey(short)}},
		{"missing issuer", []totp.Option{totp.WithKey(key)}},
		{"bad digits", []totp.Option{totp.WithIssuer("AnyAuth"), totp.WithKey(key), totp.WithDigits(7)}},
		{"zero period", []totp.Option{totp.WithIssuer("AnyAuth"), totp.WithKey(key), totp.WithPeriod(0)}},
		{"large skew", []totp.Option{totp.WithIssuer("AnyAuth"), totp.WithKey(key), totp.WithSkew(11)}},
		{"nil clock", []totp.Option{totp.WithIssuer("AnyAuth"), totp.WithKey(key), totp.WithClock(nil)}},
		{"no keys", []totp.Option{totp.WithIssuer("AnyAuth")}},
		{"ring short key", []totp.Option{totp.WithIssuer("AnyAuth"), totp.WithKeyRing("k1", totp.Key{ID: "k1", Key: short})}},
		{"ring empty id", []totp.Option{totp.WithIssuer("AnyAuth"), totp.WithKeyRing("k1", totp.Key{ID: "", Key: key})}},
		{"ring unsafe id", []totp.Option{totp.WithIssuer("AnyAuth"), totp.WithKeyRing("bad id", totp.Key{ID: "bad id", Key: key})}},
		{"ring duplicate id", []totp.Option{totp.WithIssuer("AnyAuth"), totp.WithKeyRing("k1", totp.Key{ID: "k1", Key: key}, totp.Key{ID: "k1", Key: key})}},
		{"ring active missing", []totp.Option{totp.WithIssuer("AnyAuth"), totp.WithKeyRing("missing", totp.Key{ID: "k1", Key: key})}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := totp.New(tc.opts...); err == nil {
				t.Fatal("expected an error")
			}
		})
	}

	if _, err := totp.New(totp.WithIssuer("AnyAuth"), totp.WithKeyRing("k2",
		totp.Key{ID: "k1", Key: key}, totp.Key{ID: "k2", Key: key})); err != nil {
		t.Fatalf("valid keyring: %v", err)
	}
	credential := newCredential(t, time.Now, totp.WithKey(key))
	if _, _, err := credential.Enroll(context.Background(), auth.Identity{Identifier: "no-id@example.com"}, ""); err == nil {
		t.Fatal("expected empty identity id error")
	}
}

func TestTamperedCiphertext(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0).UTC()
	credential := newCredential(t, func() time.Time { return now }, totp.WithKey([]byte("0123456789abcdef0123456789abcdef")))
	identity := auth.Identity{ID: "id_test", Identifier: "user@example.com"}

	record, setup, err := credential.Enroll(ctx, identity, "")
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	record, err = credential.Confirm(ctx, identity, record, codeAt(t, setup.Secret, now))
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	code := codeAt(t, setup.Secret, now.Add(30*time.Second))

	raw, err := base64.RawURLEncoding.DecodeString(record.Secret)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	raw[len(raw)-1] ^= 0xff
	tampered := record
	tampered.Secret = base64.RawURLEncoding.EncodeToString(raw)
	before := tampered

	_, _, err = credential.Verify(ctx, identity, tampered, code)
	if !errors.Is(err, totp.ErrSecretUnreadable) {
		t.Fatalf("expected ErrSecretUnreadable, got %v", err)
	}
	if strings.Contains(err.Error(), setup.Secret) || strings.Contains(err.Error(), code) {
		t.Fatalf("error leaks secret or code: %v", err)
	}
	if !reflect.DeepEqual(tampered, before) {
		t.Fatalf("tampered Verify changed record: %+v", tampered)
	}
}
