package memstore_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/neghi14/any-auth"
	"github.com/neghi14/any-auth/store/memstore"
	"github.com/neghi14/any-auth/store/storetest"
)

func TestStore(t *testing.T) {
	storetest.Run(t, func(t *testing.T) auth.Store {
		return memstore.New()
	})
}

func TestTransactionSnapshotIsDeep(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	store := memstore.New()
	if err := store.SaveCredential(ctx, auth.CredentialRecord{
		ID: "c1", IdentityID: "id1", Method: auth.MethodPassword,
		Secret: "s1", Metadata: map[string]string{"k": "v1"}, CreatedAt: now,
	}); err != nil {
		t.Fatalf("SaveCredential: %v", err)
	}
	if err := store.CreateSession(ctx, auth.Session{
		ID: "ses1", AMR: auth.AMR{auth.MethodPassword}, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}, "h1"); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	sentinel := errors.New("rollback")
	err := store.WithTx(ctx, func(tx auth.Store) error {
		credential, err := tx.GetCredential(ctx, "id1", auth.MethodPassword)
		if err != nil {
			return err
		}
		credential.Metadata["k"] = "changed"
		session, err := tx.GetSessionByTokenHash(ctx, "h1")
		if err != nil {
			return err
		}
		session.AMR[0] = auth.MethodTOTP
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("WithTx: %v", err)
	}

	credential, err := store.GetCredential(ctx, "id1", auth.MethodPassword)
	if err != nil || credential.Metadata["k"] != "v1" {
		t.Fatalf("metadata mutation leaked: %+v %v", credential, err)
	}
	session, err := store.GetSessionByTokenHash(ctx, "h1")
	if err != nil || !session.AMR.Contains(auth.MethodPassword) || session.AMR.Contains(auth.MethodTOTP) {
		t.Fatalf("AMR mutation leaked: %+v %v", session, err)
	}
}
