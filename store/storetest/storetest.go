// Package storetest is a conformance suite for auth.Store implementations.
//
// Run it against your own store:
//
//	func TestStore(t *testing.T) {
//		storetest.Run(t, func(t *testing.T) auth.Store {
//			return myapp.NewAuthStore(db)
//		})
//	}
package storetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/neghi14/any-auth"
)

// Run exercises the Store contract. newStore must return an isolated store for
// each subtest.
func Run(t *testing.T, newStore func(t *testing.T) auth.Store) {
	t.Helper()
	t.Run("identity", func(t *testing.T) {
		runIdentity(t, newStore(t))
	})
	t.Run("credential", func(t *testing.T) {
		runCredential(t, newStore(t))
	})
	t.Run("verification", func(t *testing.T) {
		runVerification(t, newStore(t))
	})
	t.Run("session", func(t *testing.T) {
		runSession(t, newStore(t))
	})
}

func runIdentity(t *testing.T, store auth.Store) {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	identity := auth.Identity{
		ID:         "id_1",
		Kind:       auth.Email,
		Identifier: "one@example.com",
		Status:     auth.StatusActive,
		CreatedAt:  now,
	}
	if err := store.CreateIdentity(ctx, identity); err != nil {
		t.Fatalf("CreateIdentity: %v", err)
	}
	if err := store.CreateIdentity(ctx, auth.Identity{
		ID:         "id_2",
		Kind:       auth.Email,
		Identifier: "one@example.com",
		Status:     auth.StatusActive,
		CreatedAt:  now,
	}); !errors.Is(err, auth.ErrIdentifierTaken) {
		t.Fatalf("duplicate identifier: expected ErrIdentifierTaken, got %v", err)
	}
	got, err := store.GetIdentityByID(ctx, identity.ID)
	if err != nil || got.Identifier != identity.Identifier {
		t.Fatalf("GetIdentityByID: %+v %v", got, err)
	}
	got, err = store.GetIdentityByIdentifier(ctx, auth.Email, identity.Identifier)
	if err != nil || got.ID != identity.ID {
		t.Fatalf("GetIdentityByIdentifier: %+v %v", got, err)
	}
	if err := store.SetIdentityVerified(ctx, identity.ID, true); err != nil {
		t.Fatalf("SetIdentityVerified: %v", err)
	}
	if err := store.SetIdentityStatus(ctx, identity.ID, auth.StatusSuspended); err != nil {
		t.Fatalf("SetIdentityStatus: %v", err)
	}
	got, err = store.GetIdentityByID(ctx, identity.ID)
	if err != nil || !got.Verified || got.Status != auth.StatusSuspended {
		t.Fatalf("identity update: %+v %v", got, err)
	}
	if _, err := store.GetIdentityByID(ctx, "id_missing"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if _, err := store.GetIdentityByIdentifier(ctx, auth.Email, "missing@example.com"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func runCredential(t *testing.T, store auth.Store) {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	record := auth.CredentialRecord{
		ID:         "cred_1",
		IdentityID: "id_1",
		Method:     auth.MethodPassword,
		Secret:     "hash-a",
		Metadata:   map[string]string{"a": "1"},
		Confirmed:  true,
		CreatedAt:  now,
	}
	if err := store.SaveCredential(ctx, record); err != nil {
		t.Fatalf("SaveCredential: %v", err)
	}
	got, err := store.GetCredential(ctx, "id_1", auth.MethodPassword)
	if err != nil || got.ID != record.ID || got.Metadata["a"] != "1" {
		t.Fatalf("Credential: %+v %v", got, err)
	}
	got, err = store.GetCredentialBySecret(ctx, auth.MethodPassword, "hash-a")
	if err != nil || got.ID != record.ID {
		t.Fatalf("GetCredentialBySecret: %+v %v", got, err)
	}

	record.Secret = "hash-b"
	record.Metadata = map[string]string{"b": "2"}
	if err := store.SaveCredential(ctx, record); err != nil {
		t.Fatalf("update credential: %v", err)
	}
	if _, err := store.GetCredentialBySecret(ctx, auth.MethodPassword, "hash-a"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("old secret must be removed, got %v", err)
	}
	got, err = store.GetCredentialBySecret(ctx, auth.MethodPassword, "hash-b")
	if err != nil || got.Metadata["b"] != "2" {
		t.Fatalf("updated secret: %+v %v", got, err)
	}

	if err := store.SaveCredential(ctx, auth.CredentialRecord{
		ID:         "cred_2",
		IdentityID: "id_1",
		Method:     auth.MethodPassword,
		Secret:     "hash-c",
		Confirmed:  true,
		CreatedAt:  now,
	}); !errors.Is(err, auth.ErrConflict) {
		t.Fatalf("identity+method conflict: expected ErrConflict, got %v", err)
	}
	if err := store.SaveCredential(ctx, auth.CredentialRecord{
		ID:         "cred_3",
		IdentityID: "id_2",
		Method:     auth.MethodPassword,
		Secret:     "hash-b",
		Confirmed:  true,
		CreatedAt:  now,
	}); !errors.Is(err, auth.ErrConflict) {
		t.Fatalf("method+secret conflict: expected ErrConflict, got %v", err)
	}
	if err := store.DeleteCredential(ctx, "id_1", auth.MethodPassword); err != nil {
		t.Fatalf("DeleteCredential: %v", err)
	}
	if err := store.DeleteCredential(ctx, "id_1", auth.MethodPassword); err != nil {
		t.Fatalf("delete must be idempotent: %v", err)
	}
	if _, err := store.GetCredential(ctx, "id_1", auth.MethodPassword); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func runVerification(t *testing.T, store auth.Store) {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	verification := auth.VerificationRecord{
		ID:           "ver_1",
		ChallengeKey: "ch_1",
		Kind:         auth.Email,
		Identifier:   "one@example.com",
		Method:       auth.MethodOTP,
		Purpose:      auth.PurposeLogin,
		SecretHash:   "hash-a",
		ExpiresAt:    now.Add(time.Minute),
		CreatedAt:    now,
	}
	if err := store.SaveVerification(ctx, verification); err != nil {
		t.Fatalf("SaveVerification: %v", err)
	}
	got, err := store.GetVerificationByChallenge(ctx, "ch_1")
	if err != nil || got.ID != verification.ID || got.SecretHash != "hash-a" {
		t.Fatalf("GetVerificationByChallenge: %+v %v", got, err)
	}
	if got.ID == string(got.ChallengeKey) {
		t.Fatal("challenge key must not be the internal verification ID")
	}

	second := verification
	second.ID = "ver_2"
	second.ChallengeKey = "ch_2"
	second.SecretHash = "hash-b"
	if err := store.SaveVerification(ctx, second); err != nil {
		t.Fatalf("SaveVerification: %v", err)
	}
	if _, err := store.GetVerificationByChallenge(ctx, "ch_1"); err != nil {
		t.Fatalf("verification must remain independently addressable: %v", err)
	}
	if got, err := store.GetVerificationByChallenge(ctx, "ch_2"); err != nil || got.SecretHash != "hash-b" {
		t.Fatalf("second verification: %+v %v", got, err)
	}
	if err := store.SaveVerification(ctx, auth.VerificationRecord{
		ID:           "ver_3",
		ChallengeKey: "ch_1",
		Kind:         auth.Email,
		Identifier:   "two@example.com",
		Method:       auth.MethodOTP,
		Purpose:      auth.PurposeLogin,
		SecretHash:   "hash-c",
		ExpiresAt:    now.Add(time.Minute),
		CreatedAt:    now,
	}); !errors.Is(err, auth.ErrConflict) {
		t.Fatalf("duplicate challenge key: expected ErrConflict, got %v", err)
	}

	if err := store.IncrementVerificationAttempts(ctx, "ver_1"); err != nil {
		t.Fatalf("IncrementVerificationAttempts: %v", err)
	}
	got, err = store.GetVerificationByChallenge(ctx, "ch_1")
	if err != nil || got.Attempts != 1 {
		t.Fatalf("attempts: %+v %v", got, err)
	}

	usedAt := now.Add(30 * time.Second)
	got.UsedAt = &usedAt
	if err := store.SaveVerification(ctx, got); err != nil {
		t.Fatalf("save used verification: %v", err)
	}
	got, err = store.GetVerificationByChallenge(ctx, "ch_1")
	if err != nil || !got.Used() || got.UsedAt == nil || !got.UsedAt.Equal(usedAt) {
		t.Fatalf("usedAt: %+v %v", got, err)
	}

	if err := store.DeleteVerification(ctx, "ver_1"); err != nil {
		t.Fatalf("DeleteVerification: %v", err)
	}
	if err := store.DeleteVerification(ctx, "ver_1"); err != nil {
		t.Fatalf("delete must be idempotent: %v", err)
	}
	if _, err := store.GetVerificationByChallenge(ctx, "ch_1"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if _, err := store.GetVerificationByChallenge(ctx, "ch_2"); err != nil {
		t.Fatalf("second verification must still exist: %v", err)
	}
}

func runSession(t *testing.T, store auth.Store) {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	session := auth.Session{
		ID:         "ses_1",
		IdentityID: "id_1",
		AMR:        auth.AMR{auth.MethodPassword},
		CreatedAt:  now,
		ExpiresAt:  now.Add(time.Hour),
	}
	if err := store.CreateSession(ctx, session, "hash-1"); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	got, err := store.GetSessionByTokenHash(ctx, "hash-1")
	if err != nil || got.ID != session.ID || !got.AMR.Contains(auth.MethodPassword) {
		t.Fatalf("GetSessionByTokenHash: %+v %v", got, err)
	}
	if err := store.UpdateSessionAMR(ctx, session.ID, auth.AMR{auth.MethodPassword, auth.MethodTOTP}); err != nil {
		t.Fatalf("UpdateSessionAMR: %v", err)
	}
	got, err = store.GetSessionByTokenHash(ctx, "hash-1")
	if err != nil || !got.AMR.Contains(auth.MethodPassword, auth.MethodTOTP) {
		t.Fatalf("updated AMR: %+v %v", got, err)
	}
	if _, err := store.GetSessionByTokenHash(ctx, "hash-missing"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	second := session
	second.ID = "ses_2"
	if err := store.CreateSession(ctx, second, "hash-2"); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if err := store.DeleteSessionsByIdentity(ctx, session.IdentityID); err != nil {
		t.Fatalf("DeleteSessionsByIdentity: %v", err)
	}
	for _, hash := range []string{"hash-1", "hash-2"} {
		if _, err := store.GetSessionByTokenHash(ctx, hash); !errors.Is(err, auth.ErrNotFound) {
			t.Fatalf("expected deleted session, got %v", err)
		}
	}

	if err := store.CreateSession(ctx, session, "hash-3"); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if err := store.DeleteSessionByTokenHash(ctx, "hash-3"); err != nil {
		t.Fatalf("DeleteSessionByTokenHash: %v", err)
	}
	if err := store.DeleteSessionByTokenHash(ctx, "hash-3"); err != nil {
		t.Fatalf("delete must be idempotent: %v", err)
	}
}
