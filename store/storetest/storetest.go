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
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/neghi14/any-auth"
)

type atomicCredentialStore interface {
	auth.Store
	auth.AtomicCredentialStore
}

type transactorStore interface {
	auth.Store
	auth.Transactor
}

type verificationManagerStore interface {
	auth.Store
	auth.VerificationManager
}

type managedSessionStore interface {
	auth.Store
	auth.ManagedSessionStore
}

type refreshSessionStore interface {
	auth.Store
	auth.RefreshSessionStore
}

type oauthStateStore interface {
	auth.Store
	auth.OAuthStateStore
}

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
	if s, ok := newStore(t).(atomicCredentialStore); ok {
		t.Run("atomic_credential", func(t *testing.T) { runAtomicCredential(t, s) })
	}
	if s, ok := newStore(t).(transactorStore); ok {
		t.Run("transactor", func(t *testing.T) { runTransactor(t, s) })
	}
	if s, ok := newStore(t).(verificationManagerStore); ok {
		t.Run("verification_manager", func(t *testing.T) { runVerificationManager(t, s) })
	}
	if s, ok := newStore(t).(managedSessionStore); ok {
		t.Run("managed_session", func(t *testing.T) { runManagedSessions(t, s) })
	}
	if s, ok := newStore(t).(refreshSessionStore); ok {
		t.Run("refresh_session", func(t *testing.T) { runRefreshSessions(t, s) })
	}
	if s, ok := newStore(t).(oauthStateStore); ok {
		t.Run("oauth_state", func(t *testing.T) { runOAuthStates(t, s) })
	}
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

func runAtomicCredential(t *testing.T, store atomicCredentialStore) {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	record := auth.CredentialRecord{
		ID:         "cas_1",
		IdentityID: "cas_id",
		Method:     auth.MethodPassword,
		Secret:     "secret-1",
		Metadata:   map[string]string{"k": "v1"},
		CreatedAt:  now,
	}
	if err := store.SaveCredential(ctx, record); err != nil {
		t.Fatalf("SaveCredential: %v", err)
	}
	got, err := store.GetCredential(ctx, "cas_id", auth.MethodPassword)
	if err != nil || got.Version != 1 {
		t.Fatalf("new credential must start at version 1: %+v %v", got, err)
	}

	if _, err := store.CompareAndSwapCredential(ctx, record, 0); !errors.Is(err, auth.ErrConflict) {
		t.Fatalf("stale version: expected ErrConflict, got %v", err)
	}
	got, err = store.GetCredential(ctx, "cas_id", auth.MethodPassword)
	if err != nil || got.Version != 1 || got.Secret != "secret-1" {
		t.Fatalf("failed CAS must not mutate: %+v %v", got, err)
	}

	updated := record
	updated.Secret = "secret-2"
	updated.Metadata = map[string]string{"k": "v2"}
	saved, err := store.CompareAndSwapCredential(ctx, updated, 1)
	if err != nil {
		t.Fatalf("CompareAndSwapCredential: %v", err)
	}
	if saved.ID != record.ID || saved.Version != 2 || saved.Secret != "secret-2" || saved.Metadata["k"] != "v2" {
		t.Fatalf("CAS result: %+v", saved)
	}
	got, err = store.GetCredential(ctx, "cas_id", auth.MethodPassword)
	if err != nil || got.Version != 2 || got.Secret != "secret-2" {
		t.Fatalf("stored CAS result: %+v %v", got, err)
	}
	if _, err := store.GetCredentialBySecret(ctx, auth.MethodPassword, "secret-1"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("old secret must be removed, got %v", err)
	}
	if _, err := store.GetCredentialBySecret(ctx, auth.MethodPassword, "secret-2"); err != nil {
		t.Fatalf("new secret lookup: %v", err)
	}
	saved.Metadata["k"] = "tampered"
	got, err = store.GetCredential(ctx, "cas_id", auth.MethodPassword)
	if err != nil || got.Metadata["k"] != "v2" {
		t.Fatalf("metadata must be cloned: %+v %v", got, err)
	}
	if err := store.SaveCredential(ctx, got); err != nil {
		t.Fatalf("SaveCredential update: %v", err)
	}
	got, err = store.GetCredential(ctx, "cas_id", auth.MethodPassword)
	if err != nil || got.Version != 3 {
		t.Fatalf("SaveCredential must bump version: %+v %v", got, err)
	}

	if err := store.SaveCredential(ctx, auth.CredentialRecord{
		ID: "cas_other", IdentityID: "cas_other_id", Method: auth.MethodPassword,
		Secret: "secret-3", CreatedAt: now,
	}); err != nil {
		t.Fatalf("SaveCredential other: %v", err)
	}
	conflict := got
	conflict.Secret = "secret-3"
	if _, err := store.CompareAndSwapCredential(ctx, conflict, got.Version); !errors.Is(err, auth.ErrConflict) {
		t.Fatalf("CAS unique secret: expected ErrConflict, got %v", err)
	}
	if _, err := store.CompareAndSwapCredential(ctx, record, 99); !errors.Is(err, auth.ErrConflict) {
		t.Fatalf("CAS mismatch: expected ErrConflict, got %v", err)
	}
	if _, err := store.CompareAndSwapCredential(ctx, auth.CredentialRecord{
		ID: "missing", IdentityID: "x", Method: auth.MethodPassword, Secret: "x",
	}, 1); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("CAS missing: expected ErrNotFound, got %v", err)
	}
}

func runTransactor(t *testing.T, store transactorStore) {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	sentinel := errors.New("rollback")

	err := store.WithTx(ctx, func(tx auth.Store) error {
		if err := tx.CreateIdentity(ctx, auth.Identity{
			ID: "tx_rollback", Kind: auth.Email, Identifier: "rollback@example.com", Status: auth.StatusActive,
		}); err != nil {
			return err
		}
		if err := tx.CreateSession(ctx, auth.Session{
			ID: "tx_rollback_ses", CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		}, "tx_rollback_hash"); err != nil {
			return err
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("WithTx must propagate callback error, got %v", err)
	}
	if _, err := store.GetIdentityByID(ctx, "tx_rollback"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("rollback must discard identity: %v", err)
	}
	if _, err := store.GetSessionByTokenHash(ctx, "tx_rollback_hash"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("rollback must discard session: %v", err)
	}

	err = store.WithTx(ctx, func(tx auth.Store) error {
		if _, ok := tx.(auth.Transactor); !ok {
			return errors.New("transaction store must implement auth.Transactor")
		}
		if _, ok := tx.(auth.VerificationManager); !ok {
			return errors.New("transaction store must implement auth.VerificationManager")
		}
		if _, ok := tx.(auth.AtomicCredentialStore); !ok {
			return errors.New("transaction store must implement auth.AtomicCredentialStore")
		}
		if _, ok := tx.(auth.ManagedSessionStore); !ok {
			return errors.New("transaction store must implement auth.ManagedSessionStore")
		}
		if _, ok := tx.(auth.RefreshSessionStore); !ok {
			return errors.New("transaction store must implement auth.RefreshSessionStore")
		}
		if _, ok := tx.(auth.OAuthStateStore); !ok {
			return errors.New("transaction store must implement auth.OAuthStateStore")
		}
		if err := tx.CreateIdentity(ctx, auth.Identity{
			ID: "tx_commit", Kind: auth.Email, Identifier: "commit@example.com", Status: auth.StatusActive,
		}); err != nil {
			return err
		}
		if err := tx.CreateSession(ctx, auth.Session{
			ID: "tx_commit_ses", IdentityID: "tx_commit", CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		}, "tx_commit_hash"); err != nil {
			return err
		}
		if tr, ok := tx.(auth.Transactor); ok {
			if err := tr.WithTx(ctx, func(auth.Store) error { return nil }); err == nil {
				return errors.New("nested WithTx must fail")
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithTx success: %v", err)
	}
	identity, err := store.GetIdentityByID(ctx, "tx_commit")
	if err != nil || identity.Identifier != "commit@example.com" {
		t.Fatalf("commit identity: %+v %v", identity, err)
	}
	session, err := store.GetSessionByTokenHash(ctx, "tx_commit_hash")
	if err != nil || session.ID != "tx_commit_ses" {
		t.Fatalf("commit session: %+v %v", session, err)
	}
}

func runVerificationManager(t *testing.T, store verificationManagerStore) {
	t.Helper()
	ctx := context.Background()
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	newRecord := func(id, key, identifier string) auth.VerificationRecord {
		return auth.VerificationRecord{
			ID: id, ChallengeKey: auth.ChallengeKey(key), Kind: auth.Email,
			Identifier: identifier, Method: auth.MethodOTP, Purpose: auth.PurposeLogin,
			SecretHash: "hash-" + id, CreatedAt: base, ExpiresAt: base.Add(time.Hour),
		}
	}
	policy := auth.VerificationPolicy{
		MaxAttempts: 3, Cooldown: time.Minute, MaxPerWindow: 2, Window: time.Hour, Supersede: true,
	}
	if err := store.IssueVerification(ctx, newRecord("v1", "c1", "one@example.com"), policy, base); err != nil {
		t.Fatalf("IssueVerification: %v", err)
	}
	if err := store.IssueVerification(ctx, newRecord("v2", "c2", "one@example.com"), policy, base.Add(30*time.Second)); !errors.Is(err, auth.ErrRateLimited) {
		t.Fatalf("cooldown: expected ErrRateLimited, got %v", err)
	}
	if err := store.IssueVerification(ctx, newRecord("v3", "c3", "one@example.com"), policy, base.Add(2*time.Minute)); err != nil {
		t.Fatalf("IssueVerification after cooldown: %v", err)
	}
	if _, err := store.GetVerificationByChallenge(ctx, "c1"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("supersede must remove prior unused record: %v", err)
	}
	if _, err := store.GetVerificationByChallenge(ctx, "c3"); err != nil {
		t.Fatalf("superseding record: %v", err)
	}

	windowPolicy := auth.VerificationPolicy{MaxAttempts: 3, MaxPerWindow: 2, Window: time.Hour}
	if err := store.IssueVerification(ctx, newRecord("w1", "wc1", "window@example.com"), windowPolicy, base); err != nil {
		t.Fatalf("window issue 1: %v", err)
	}
	if err := store.IssueVerification(ctx, newRecord("w2", "wc2", "window@example.com"), windowPolicy, base.Add(time.Minute)); err != nil {
		t.Fatalf("window issue 2: %v", err)
	}
	if err := store.IssueVerification(ctx, newRecord("w3", "wc3", "window@example.com"), windowPolicy, base.Add(2*time.Minute)); !errors.Is(err, auth.ErrRateLimited) {
		t.Fatalf("max per window: expected ErrRateLimited, got %v", err)
	}

	// Supersession must not reset cooldown or issuance-frequency history.
	historyPolicy := auth.VerificationPolicy{
		MaxAttempts: 3, Cooldown: time.Minute, MaxPerWindow: 2, Window: time.Hour, Supersede: true,
	}
	if err := store.IssueVerification(ctx, newRecord("h1", "hc1", "history@example.com"), historyPolicy, base); err != nil {
		t.Fatalf("history issue 1: %v", err)
	}
	if err := store.IssueVerification(ctx, newRecord("h2", "hc2", "history@example.com"), historyPolicy, base.Add(2*time.Minute)); err != nil {
		t.Fatalf("history issue 2: %v", err)
	}
	if _, err := store.GetVerificationByChallenge(ctx, "hc1"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("history supersede must remove old record: %v", err)
	}
	if err := store.IssueVerification(ctx, newRecord("h3", "hc3", "history@example.com"), historyPolicy, base.Add(4*time.Minute)); !errors.Is(err, auth.ErrRateLimited) {
		t.Fatalf("max per window after supersede: expected ErrRateLimited, got %v", err)
	}
	if err := store.ConsumeVerification(ctx, "h2", base.Add(2*time.Minute)); err != nil {
		t.Fatalf("consume history record: %v", err)
	}
	if err := store.IssueVerification(ctx, newRecord("h4", "hc4", "history@example.com"), historyPolicy, base.Add(2*time.Minute+30*time.Second)); !errors.Is(err, auth.ErrRateLimited) {
		t.Fatalf("cooldown after consume/supersede: expected ErrRateLimited, got %v", err)
	}

	// Supersede retains used records.
	usedRecord := newRecord("u1", "uc1", "used@example.com")
	if err := store.IssueVerification(ctx, usedRecord, auth.VerificationPolicy{Supersede: true}, base); err != nil {
		t.Fatalf("IssueVerification used: %v", err)
	}
	if err := store.ConsumeVerification(ctx, "u1", base); err != nil {
		t.Fatalf("ConsumeVerification: %v", err)
	}
	if err := store.IssueVerification(ctx, newRecord("u2", "uc2", "used@example.com"), auth.VerificationPolicy{Supersede: true}, base); err != nil {
		t.Fatalf("IssueVerification after used: %v", err)
	}
	if _, err := store.GetVerificationByChallenge(ctx, "uc1"); err != nil {
		t.Fatalf("supersede must keep used records: %v", err)
	}
	if err := store.ConsumeVerification(ctx, "u1", base); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("double consume: expected ErrInvalidToken, got %v", err)
	}
	if _, err := store.BeginVerificationAttempt(ctx, "u1", 3, base); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("attempt on used: expected ErrInvalidToken, got %v", err)
	}

	// Attempt limit deletes the record.
	if err := store.IssueVerification(ctx, newRecord("a1", "ac1", "attempts@example.com"), auth.VerificationPolicy{MaxAttempts: 2}, base); err != nil {
		t.Fatalf("IssueVerification attempts: %v", err)
	}
	if got, err := store.BeginVerificationAttempt(ctx, "a1", 2, base); err != nil || got.Attempts != 1 {
		t.Fatalf("attempt 1: %+v %v", got, err)
	}
	if got, err := store.BeginVerificationAttempt(ctx, "a1", 2, base); err != nil || got.Attempts != 2 {
		t.Fatalf("attempt 2: %+v %v", got, err)
	}
	if _, err := store.BeginVerificationAttempt(ctx, "a1", 2, base); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("attempt limit: expected ErrInvalidToken, got %v", err)
	}
	if _, err := store.GetVerificationByChallenge(ctx, "ac1"); err != nil {
		t.Fatalf("exhausted record must remain for an in-flight final attempt: %v", err)
	}
	if _, err := store.BeginVerificationAttempt(ctx, "a1", 2, base); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("exhausted record must reject further attempts: %v", err)
	}

	// Expired and missing records use the supplied now.
	if err := store.SaveVerification(ctx, auth.VerificationRecord{
		ID: "exp1", ChallengeKey: "ec1", Kind: auth.Email, Identifier: "exp@example.com",
		Method: auth.MethodOTP, Purpose: auth.PurposeLogin, CreatedAt: base, ExpiresAt: base.Add(-time.Second),
	}); err != nil {
		t.Fatalf("SaveVerification expired: %v", err)
	}
	if _, err := store.BeginVerificationAttempt(ctx, "exp1", 3, base); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("expired attempt: expected ErrInvalidToken, got %v", err)
	}
	if _, err := store.GetVerificationByChallenge(ctx, "ec1"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("expired attempt must delete record: %v", err)
	}
	if _, err := store.BeginVerificationAttempt(ctx, "missing", 3, base); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("missing attempt: expected ErrNotFound, got %v", err)
	}
	if err := store.ConsumeVerification(ctx, "missing", base); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("missing consume: expected ErrInvalidToken, got %v", err)
	}
}

func runManagedSessions(t *testing.T, store managedSessionStore) {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	s1 := auth.Session{
		ID: "s1", IdentityID: "list_id", Audience: "app", AMR: auth.AMR{auth.MethodPassword},
		Metadata: auth.SessionMetadata{Device: "d1"}, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		IdleExpiresAt: now.Add(30 * time.Minute), AbsoluteExpiresAt: now.Add(2 * time.Hour),
	}
	if err := store.CreateSession(ctx, s1, "h1"); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	got, err := store.GetSessionByID(ctx, "s1")
	if err != nil || got.Version != 1 || got.Metadata.Device != "d1" || !got.AMR.Contains(auth.MethodPassword) {
		t.Fatalf("GetSessionByID: %+v %v", got, err)
	}
	if err := store.CreateSession(ctx, s1, "h1"); !errors.Is(err, auth.ErrConflict) {
		t.Fatalf("duplicate token hash: expected ErrConflict, got %v", err)
	}
	dupID := s1
	dupID.ID = "other"
	if err := store.CreateSession(ctx, dupID, "h1"); !errors.Is(err, auth.ErrConflict) {
		t.Fatalf("duplicate token hash with new ID: expected ErrConflict, got %v", err)
	}
	dupHash := s1
	if err := store.CreateSession(ctx, dupHash, "h2"); !errors.Is(err, auth.ErrConflict) {
		t.Fatalf("duplicate session ID: expected ErrConflict, got %v", err)
	}

	s0 := auth.Session{ID: "s0", IdentityID: "list_id", CreatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour)}
	if err := store.CreateSession(ctx, s0, "h0"); err != nil {
		t.Fatalf("CreateSession s0: %v", err)
	}
	s2 := auth.Session{ID: "s2", IdentityID: "list_id", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := store.CreateSession(ctx, s2, "h2b"); err != nil {
		t.Fatalf("CreateSession s2: %v", err)
	}
	list, err := store.ListSessionsByIdentity(ctx, "list_id")
	if err != nil || len(list) != 3 {
		t.Fatalf("ListSessionsByIdentity: %d %v", len(list), err)
	}
	for i, want := range []string{"s0", "s1", "s2"} {
		if list[i].ID != want {
			t.Fatalf("list order at %d: got %s want %s", i, list[i].ID, want)
		}
	}

	got.Metadata.Device = "d2"
	got.ExpiresAt = now.Add(2 * time.Hour)
	updated, err := store.UpdateSession(ctx, got, 1)
	if err != nil {
		t.Fatalf("UpdateSession: %v", err)
	}
	if updated.Version != 2 || updated.Metadata.Device != "d2" {
		t.Fatalf("UpdateSession result: %+v", updated)
	}
	byHash, err := store.GetSessionByTokenHash(ctx, "h1")
	if err != nil || byHash.ID != "s1" || byHash.Version != 2 || byHash.Metadata.Device != "d2" {
		t.Fatalf("token hash index must be preserved: %+v %v", byHash, err)
	}
	if _, err := store.UpdateSession(ctx, got, 1); !errors.Is(err, auth.ErrConflict) {
		t.Fatalf("UpdateSession stale version: expected ErrConflict, got %v", err)
	}
	wrongID := got
	wrongID.ID = "missing"
	if _, err := store.UpdateSession(ctx, wrongID, 1); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("UpdateSession missing: expected ErrNotFound, got %v", err)
	}
	updated.Metadata.Device = "tampered"
	byHash, _ = store.GetSessionByTokenHash(ctx, "h1")
	if byHash.Metadata.Device != "d2" {
		t.Fatalf("session clone must be independent: %+v", byHash)
	}

	rotated, err := store.RotateSessionToken(ctx, "s1", "h1", "h_rot", now)
	if err != nil {
		t.Fatalf("RotateSessionToken: %v", err)
	}
	if rotated.Version != 3 {
		t.Fatalf("rotation version: %+v", rotated)
	}
	if _, err := store.GetSessionByTokenHash(ctx, "h1"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("old token hash must be removed: %v", err)
	}
	if _, err := store.GetSessionByID(ctx, "s1"); err != nil {
		t.Fatalf("session must remain addressable by ID: %v", err)
	}
	if _, err := store.RotateSessionToken(ctx, "s1", "h1", "h_rot2", now); !errors.Is(err, auth.ErrSessionNotFound) {
		t.Fatalf("rotation with stale hash: expected ErrSessionNotFound, got %v", err)
	}
	if err := store.CreateSession(ctx, auth.Session{ID: "taken", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}, "h_taken"); err != nil {
		t.Fatalf("CreateSession taken: %v", err)
	}
	if _, err := store.RotateSessionToken(ctx, "s1", "h_rot", "h_taken", now); !errors.Is(err, auth.ErrConflict) {
		t.Fatalf("rotation hash collision: expected ErrConflict, got %v", err)
	}
	if err := store.CreateSession(ctx, auth.Session{
		ID: "s_expired", IdentityID: "expired_id", CreatedAt: now, ExpiresAt: now.Add(-time.Second),
	}, "h_expired"); err != nil {
		t.Fatalf("CreateSession expired: %v", err)
	}
	if _, err := store.RotateSessionToken(ctx, "s_expired", "h_expired", "h_expired2", now); !errors.Is(err, auth.ErrSessionExpired) {
		t.Fatalf("rotation of expired session: expected ErrSessionExpired, got %v", err)
	}

	if err := store.CreateSession(ctx, auth.Session{
		ID: "owned", IdentityID: "owner", CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}, "h_owned"); err != nil {
		t.Fatalf("CreateSession owned: %v", err)
	}
	if err := store.DeleteSessionByIdentityAndID(ctx, "not_owner", "owned"); err != nil {
		t.Fatalf("DeleteSessionByIdentityAndID: %v", err)
	}
	if _, err := store.GetSessionByID(ctx, "owned"); err != nil {
		t.Fatalf("wrong owner must not delete: %v", err)
	}
	if err := store.DeleteSessionByIdentityAndID(ctx, "owner", "owned"); err != nil {
		t.Fatalf("DeleteSessionByIdentityAndID owner: %v", err)
	}
	if _, err := store.GetSessionByID(ctx, "owned"); !errors.Is(err, auth.ErrSessionNotFound) {
		t.Fatalf("owner must delete: %v", err)
	}
	if err := store.DeleteSessionByIdentityAndID(ctx, "owner", "owned"); err != nil {
		t.Fatalf("delete by owner must be idempotent: %v", err)
	}

	count, err := store.DeleteExpiredSessions(ctx, now)
	if err != nil || count < 1 {
		t.Fatalf("DeleteExpiredSessions: %d %v", count, err)
	}
	if _, err := store.GetSessionByID(ctx, "s_expired"); !errors.Is(err, auth.ErrSessionNotFound) {
		t.Fatalf("expired session must be deleted: %v", err)
	}
	if _, err := store.GetSessionByID(ctx, "s0"); err != nil {
		t.Fatalf("live session must remain: %v", err)
	}
}

func runRefreshSessions(t *testing.T, store refreshSessionStore) {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	newSession := func(id, identityID string, audience auth.Audience) auth.Session {
		return auth.Session{
			ID: id, IdentityID: identityID, Audience: audience, AMR: auth.AMR{auth.MethodPassword},
			CreatedAt: now, ExpiresAt: now.Add(time.Minute), IdleExpiresAt: now.Add(30 * time.Minute),
			AbsoluteExpiresAt: now.Add(time.Hour),
		}
	}
	if err := store.CreateSessionWithRefresh(ctx, newSession("r1", "rid", "app"), "rs1", "rr1", now.Add(2*time.Hour)); err != nil {
		t.Fatalf("CreateSessionWithRefresh: %v", err)
	}
	session, err := store.GetSessionByID(ctx, "r1")
	if err != nil || session.Version != 1 {
		t.Fatalf("refresh session version: %+v %v", session, err)
	}
	refreshSession, record, err := store.GetRefreshSessionByTokenHash(ctx, "rr1")
	if err != nil || refreshSession.ID != "r1" || record.SessionID != "r1" || record.ConsumedAt != nil {
		t.Fatalf("GetRefreshSessionByTokenHash: %+v %+v %v", refreshSession, record, err)
	}
	if err := store.CreateSessionWithRefresh(ctx, newSession("dup", "rid", "app"), "rs_dup", "rr1", now.Add(time.Hour)); !errors.Is(err, auth.ErrConflict) {
		t.Fatalf("duplicate refresh hash: expected ErrConflict, got %v", err)
	}
	if err := store.CreateSessionWithRefresh(ctx, newSession("r1", "rid", "app"), "rs1", "rr_dup", now.Add(time.Hour)); !errors.Is(err, auth.ErrConflict) {
		t.Fatalf("duplicate session: expected ErrConflict, got %v", err)
	}

	t1 := now.Add(10 * time.Minute)
	exchange := auth.RefreshExchange{
		OldTokenHash: "rr1", NewSessionTokenHash: "rs2", NewRefreshTokenHash: "rr2",
		Now: t1, ExpiresAt: t1.Add(time.Hour), IdleExpiresAt: t1.Add(30 * time.Minute),
		RefreshExpiresAt: t1.Add(2 * time.Hour), ExpectedAudience: "app", RequireAudience: true,
	}
	rotated, err := store.ExchangeRefreshToken(ctx, exchange)
	if err != nil {
		t.Fatalf("ExchangeRefreshToken: %v", err)
	}
	if rotated.Version != 2 || !rotated.ExpiresAt.Equal(exchange.ExpiresAt) || !rotated.LastActivityAt.Equal(t1) ||
		!rotated.AbsoluteExpiresAt.Equal(now.Add(time.Hour)) || rotated.Audience != "app" {
		t.Fatalf("rotated session fields: %+v", rotated)
	}
	if _, err := store.GetSessionByTokenHash(ctx, "rs1"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("old session hash must be removed: %v", err)
	}
	if _, err := store.GetSessionByTokenHash(ctx, "rs2"); err != nil {
		t.Fatalf("new session hash: %v", err)
	}
	_, consumedRecord, err := store.GetRefreshSessionByTokenHash(ctx, "rr1")
	if err != nil || consumedRecord.ConsumedAt == nil || !consumedRecord.ConsumedAt.Equal(t1) {
		t.Fatalf("old refresh must be consumed: %+v %v", consumedRecord, err)
	}
	_, nextRecord, err := store.GetRefreshSessionByTokenHash(ctx, "rr2")
	if err != nil || !nextRecord.CreatedAt.Equal(t1) || nextRecord.ConsumedAt != nil {
		t.Fatalf("new refresh record: %+v %v", nextRecord, err)
	}

	// Replay revokes the whole family.
	if _, err := store.ExchangeRefreshToken(ctx, exchange); !errors.Is(err, auth.ErrRefreshReplay) {
		t.Fatalf("replay: expected ErrRefreshReplay, got %v", err)
	}
	if _, err := store.GetSessionByID(ctx, "r1"); !errors.Is(err, auth.ErrSessionNotFound) {
		t.Fatalf("replay must revoke session: %v", err)
	}
	if _, _, err := store.GetRefreshSessionByTokenHash(ctx, "rr2"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("replay must revoke refresh family: %v", err)
	}

	// Audience checks happen before consuming a live token.
	if err := store.CreateSessionWithRefresh(ctx, newSession("aud_empty", "aud_id", ""), "aud_h1", "aud_r1", now.Add(time.Hour)); err != nil {
		t.Fatalf("CreateSessionWithRefresh aud_empty: %v", err)
	}
	audExchange := auth.RefreshExchange{
		OldTokenHash: "aud_r1", NewSessionTokenHash: "aud_h2", NewRefreshTokenHash: "aud_r2",
		Now: now, ExpiresAt: now.Add(time.Hour), IdleExpiresAt: now.Add(time.Hour),
		RefreshExpiresAt: now.Add(time.Hour), RequireAudience: true,
	}
	if _, err := store.ExchangeRefreshToken(ctx, audExchange); !errors.Is(err, auth.ErrAudienceRequired) {
		t.Fatalf("required audience: expected ErrAudienceRequired, got %v", err)
	}
	_, live, err := store.GetRefreshSessionByTokenHash(ctx, "aud_r1")
	if err != nil || live.ConsumedAt != nil {
		t.Fatalf("audience failure must not consume: %+v %v", live, err)
	}
	audExchange.ExpectedAudience = "app"
	audExchange.RequireAudience = false
	if _, err := store.ExchangeRefreshToken(ctx, audExchange); !errors.Is(err, auth.ErrAudienceMismatch) {
		t.Fatalf("audience mismatch: expected ErrAudienceMismatch, got %v", err)
	}
	_, live, err = store.GetRefreshSessionByTokenHash(ctx, "aud_r1")
	if err != nil || live.ConsumedAt != nil {
		t.Fatalf("audience mismatch must not consume: %+v %v", live, err)
	}
	audExchange.ExpectedAudience = ""
	if _, err := store.ExchangeRefreshToken(ctx, audExchange); err != nil {
		t.Fatalf("exchange without audience binding: %v", err)
	}

	// Refresh token expiry, absolute and idle expiry use the supplied now.
	if err := store.CreateSessionWithRefresh(ctx, newSession("expired_refresh", "er_id", "app"), "er_h1", "er_r1", now); err != nil {
		t.Fatalf("CreateSessionWithRefresh expired: %v", err)
	}
	erExchange := auth.RefreshExchange{
		OldTokenHash: "er_r1", NewSessionTokenHash: "er_h2", NewRefreshTokenHash: "er_r2",
		Now: now, ExpiresAt: now.Add(time.Hour), IdleExpiresAt: now.Add(time.Hour),
		RefreshExpiresAt: now.Add(time.Hour), ExpectedAudience: "app",
	}
	if _, err := store.ExchangeRefreshToken(ctx, erExchange); !errors.Is(err, auth.ErrSessionExpired) {
		t.Fatalf("expired refresh token: expected ErrSessionExpired, got %v", err)
	}
	absoluteSession := newSession("expired_abs", "ea_id", "app")
	absoluteSession.AbsoluteExpiresAt = now
	if err := store.CreateSessionWithRefresh(ctx, absoluteSession, "ea_h1", "ea_r1", now.Add(time.Hour)); err != nil {
		t.Fatalf("CreateSessionWithRefresh absolute: %v", err)
	}
	eaExchange := auth.RefreshExchange{
		OldTokenHash: "ea_r1", NewSessionTokenHash: "ea_h2", NewRefreshTokenHash: "ea_r2",
		Now: now, ExpiresAt: now.Add(time.Hour), IdleExpiresAt: now.Add(time.Hour),
		RefreshExpiresAt: now.Add(time.Hour), ExpectedAudience: "app",
	}
	if _, err := store.ExchangeRefreshToken(ctx, eaExchange); !errors.Is(err, auth.ErrSessionExpired) {
		t.Fatalf("absolute expiry: expected ErrSessionExpired, got %v", err)
	}
	idleSession := newSession("expired_idle", "ei_id", "app")
	idleSession.IdleExpiresAt = now
	if err := store.CreateSessionWithRefresh(ctx, idleSession, "ei_h1", "ei_r1", now.Add(time.Hour)); err != nil {
		t.Fatalf("CreateSessionWithRefresh idle: %v", err)
	}
	eiExchange := auth.RefreshExchange{
		OldTokenHash: "ei_r1", NewSessionTokenHash: "ei_h2", NewRefreshTokenHash: "ei_r2",
		Now: now, ExpiresAt: now.Add(time.Hour), IdleExpiresAt: now.Add(time.Hour),
		RefreshExpiresAt: now.Add(time.Hour), ExpectedAudience: "app",
	}
	if _, err := store.ExchangeRefreshToken(ctx, eiExchange); !errors.Is(err, auth.ErrSessionExpired) {
		t.Fatalf("idle expiry: expected ErrSessionExpired, got %v", err)
	}

	// Revoke via a consumed token revokes the family and is idempotent.
	if err := store.CreateSessionWithRefresh(ctx, newSession("revoked", "rev_id", "app"), "rev_h1", "rev_r1", now.Add(time.Hour)); err != nil {
		t.Fatalf("CreateSessionWithRefresh revoked: %v", err)
	}
	revExchange := auth.RefreshExchange{
		OldTokenHash: "rev_r1", NewSessionTokenHash: "rev_h2", NewRefreshTokenHash: "rev_r2",
		Now: now, ExpiresAt: now.Add(time.Hour), IdleExpiresAt: now.Add(time.Hour),
		RefreshExpiresAt: now.Add(time.Hour), ExpectedAudience: "app",
	}
	if _, err := store.ExchangeRefreshToken(ctx, revExchange); err != nil {
		t.Fatalf("revoke setup exchange: %v", err)
	}
	if err := store.RevokeRefreshSession(ctx, "rev_r1"); err != nil {
		t.Fatalf("RevokeRefreshSession consumed: %v", err)
	}
	if _, err := store.GetSessionByID(ctx, "revoked"); !errors.Is(err, auth.ErrSessionNotFound) {
		t.Fatalf("revoke must delete owning session: %v", err)
	}
	if _, _, err := store.GetRefreshSessionByTokenHash(ctx, "rev_r2"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("revoke must delete whole family: %v", err)
	}
	if err := store.RevokeRefreshSession(ctx, "rev_r1"); err != nil {
		t.Fatalf("revoke must be idempotent: %v", err)
	}

	// Concurrent exchange: exactly one caller wins.
	if err := store.CreateSessionWithRefresh(ctx, newSession("concurrent", "conc_id", "app"), "conc_h1", "conc_r1", now.Add(time.Hour)); err != nil {
		t.Fatalf("CreateSessionWithRefresh concurrent: %v", err)
	}
	const workers = 12
	var wg sync.WaitGroup
	results := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := store.ExchangeRefreshToken(ctx, auth.RefreshExchange{
				OldTokenHash: "conc_r1", NewSessionTokenHash: fmt.Sprintf("conc_h_%d", i),
				NewRefreshTokenHash: fmt.Sprintf("conc_r_%d", i), Now: now,
				ExpiresAt: now.Add(time.Hour), IdleExpiresAt: now.Add(time.Hour),
				RefreshExpiresAt: now.Add(time.Hour), ExpectedAudience: "app",
			})
			results[i] = err
		}(i)
	}
	wg.Wait()
	succeeded := 0
	for _, err := range results {
		if err == nil {
			succeeded++
		} else if !errors.Is(err, auth.ErrRefreshReplay) && !errors.Is(err, auth.ErrInvalidToken) {
			t.Fatalf("unexpected concurrent exchange error: %v", err)
		}
	}
	if succeeded != 1 {
		t.Fatalf("exactly one concurrent exchange must succeed, got %d", succeeded)
	}
}

func runOAuthStates(t *testing.T, store oauthStateStore) {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	record := auth.OAuthStateRecord{
		StateHash: "o1", Provider: "google", RedirectURI: "https://app/cb",
		Purpose: auth.OAuthStateLogin, IdentityID: "id1", PKCEVerifier: "pkce",
		CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute),
	}
	if err := store.SaveOAuthState(ctx, record); err != nil {
		t.Fatalf("SaveOAuthState: %v", err)
	}
	if err := store.SaveOAuthState(ctx, record); !errors.Is(err, auth.ErrConflict) {
		t.Fatalf("duplicate state: expected ErrConflict, got %v", err)
	}
	if err := store.SaveOAuthState(ctx, auth.OAuthStateRecord{StateHash: "o2", ExpiresAt: now}); err != nil {
		t.Fatalf("SaveOAuthState o2: %v", err)
	}

	if _, err := store.ConsumeOAuthState(ctx, "o1", "facebook", record.RedirectURI, record.Purpose, record.IdentityID, now); !errors.Is(err, auth.ErrOAuthState) {
		t.Fatalf("provider mismatch: expected ErrOAuthState, got %v", err)
	}
	if _, err := store.ConsumeOAuthState(ctx, "o1", "wrong", record.RedirectURI, auth.OAuthStateLink, "wrong", now); !errors.Is(err, auth.ErrOAuthState) {
		t.Fatalf("binding mismatch: expected ErrOAuthState, got %v", err)
	}
	consumed, err := store.ConsumeOAuthState(ctx, "o1", record.Provider, record.RedirectURI, record.Purpose, record.IdentityID, now)
	if err != nil || consumed.PKCEVerifier != "pkce" {
		t.Fatalf("ConsumeOAuthState: %+v %v", consumed, err)
	}
	if _, err := store.ConsumeOAuthState(ctx, "o1", record.Provider, record.RedirectURI, record.Purpose, record.IdentityID, now); !errors.Is(err, auth.ErrOAuthState) {
		t.Fatalf("reuse: expected ErrOAuthState, got %v", err)
	}
	if _, err := store.ConsumeOAuthState(ctx, "o2", "", "", "", "", now); !errors.Is(err, auth.ErrOAuthState) {
		t.Fatalf("expired state: expected ErrOAuthState, got %v", err)
	}

	count, err := store.DeleteExpiredOAuthStates(ctx, now)
	if err != nil || count != 2 {
		t.Fatalf("DeleteExpiredOAuthStates: %d %v", count, err)
	}
	if _, err := store.ConsumeOAuthState(ctx, "o1", record.Provider, record.RedirectURI, record.Purpose, record.IdentityID, now); !errors.Is(err, auth.ErrOAuthState) {
		t.Fatalf("consumed state must be cleaned up: %v", err)
	}

	if err := store.SaveOAuthState(ctx, auth.OAuthStateRecord{
		StateHash: "o3", Provider: "google", RedirectURI: "https://app/cb",
		Purpose: auth.OAuthStateLogin, IdentityID: "id1", CreatedAt: now, ExpiresAt: now.Add(time.Minute),
	}); err != nil {
		t.Fatalf("SaveOAuthState o3: %v", err)
	}
	const workers = 12
	var wg sync.WaitGroup
	results := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, results[i] = store.ConsumeOAuthState(ctx, "o3", "google", "https://app/cb", auth.OAuthStateLogin, "id1", now)
		}(i)
	}
	wg.Wait()
	succeeded := 0
	for _, err := range results {
		if err == nil {
			succeeded++
		} else if !errors.Is(err, auth.ErrOAuthState) {
			t.Fatalf("unexpected concurrent consume error: %v", err)
		}
	}
	if succeeded != 1 {
		t.Fatalf("exactly one concurrent consume must succeed, got %d", succeeded)
	}
}
