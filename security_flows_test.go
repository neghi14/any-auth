package auth_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alexedwards/argon2id"
	ptotp "github.com/pquerna/otp/totp"

	"github.com/neghi14/any-auth"
	"github.com/neghi14/any-auth/limiter/memory"
	"github.com/neghi14/any-auth/otp"
	"github.com/neghi14/any-auth/password"
	"github.com/neghi14/any-auth/store/memstore"
	"github.com/neghi14/any-auth/totp"
)

// --- registration transaction wrappers ---

// rollbackCredentialStore forwards every Store method to a transaction-bound
// store except SaveCredential, which fails so the transaction must roll back.
type rollbackCredentialStore struct {
	auth.Store
	failErr   error
	attempted *auth.CredentialRecord
}

func (s *rollbackCredentialStore) SaveCredential(_ context.Context, record auth.CredentialRecord) error {
	if s.attempted != nil {
		*s.attempted = record
	}
	return s.failErr
}

// failingRegTxStore is a full store whose WithTx injects the failing wrapper
// into the callback, exercising RegisterIdentity's commit/rollback path.
type failingRegTxStore struct {
	*memstore.Store
	failErr   error
	attempted *auth.CredentialRecord
}

func (s *failingRegTxStore) WithTx(ctx context.Context, fn func(auth.Store) error) error {
	return s.Store.WithTx(ctx, func(tx auth.Store) error {
		return fn(&rollbackCredentialStore{Store: tx, failErr: s.failErr, attempted: s.attempted})
	})
}

// storeOnly deliberately exposes auth.Store without any optional capability.
type storeOnly struct{ auth.Store }

func TestRegisterIdentityAtomicRollback(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	pass, err := password.New()
	if err != nil {
		t.Fatalf("password.New: %v", err)
	}
	sentinel := errors.New("credential write failed")
	var attempted auth.CredentialRecord
	base := memstore.New()
	authn, err := auth.New(&failingRegTxStore{Store: base, failErr: sentinel, attempted: &attempted},
		auth.WithIdentifier(auth.Email), auth.WithCredential(pass),
		auth.WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}

	identity, _, err := authn.RegisterIdentity(ctx, "atomic@example.com", auth.MethodPassword, "CorrectHorse9")
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel error, got %v", err)
	}
	if identity.ID != "" {
		t.Fatalf("no identity should be returned on rollback: %+v", identity)
	}
	if _, err := authn.GetIdentityByIdentifier(ctx, "atomic@example.com"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("identity survived rollback: %v", err)
	}
	if attempted.ID == "" || attempted.IdentityID == "" {
		t.Fatal("credential save was never attempted")
	}
	if _, err := base.GetIdentityByID(ctx, attempted.IdentityID); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("transactional identity survived rollback: %v", err)
	}
	if _, err := base.GetCredential(ctx, attempted.IdentityID, attempted.Method); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("orphan credential exists: %v", err)
	}
	if _, err := base.GetCredentialBySecret(ctx, attempted.Method, attempted.Secret); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("orphan credential secret exists: %v", err)
	}

	// A weak password fails during Enroll, before a transaction is even opened.
	if _, _, err := authn.RegisterIdentity(ctx, "weak@example.com", auth.MethodPassword, "weak"); !errors.Is(err, password.ErrWeakPassword) {
		t.Fatalf("expected weak password error, got %v", err)
	}
	if _, err := authn.GetIdentityByIdentifier(ctx, "weak@example.com"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("weak password created an identity: %v", err)
	}
}

func TestRegisterIdentityRequiresTransactor(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	pass, err := password.New()
	if err != nil {
		t.Fatalf("password.New: %v", err)
	}
	base := memstore.New()
	authn, err := auth.New(&storeOnly{Store: base},
		auth.WithIdentifier(auth.Email), auth.WithCredential(pass),
		auth.WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	if _, _, err := authn.RegisterIdentity(ctx, "plain@example.com", auth.MethodPassword, "CorrectHorse9"); !errors.Is(err, auth.ErrUnsupportedCapability) {
		t.Fatalf("expected ErrUnsupportedCapability, got %v", err)
	}
	if _, err := base.GetIdentityByIdentifier(ctx, auth.Email, "plain@example.com"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("non-transacting store created an identity: %v", err)
	}
}

func TestRegisterIdentityCreatesCredential(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	pass, err := password.New()
	if err != nil {
		t.Fatalf("password.New: %v", err)
	}
	authn, store := newAuth(t, &now, auth.WithCredential(pass))
	identity, _, err := authn.RegisterIdentity(ctx, "fresh@example.com", auth.MethodPassword, "CorrectHorse9")
	if err != nil {
		t.Fatalf("RegisterIdentity: %v", err)
	}
	record, err := store.GetCredential(ctx, identity.ID, auth.MethodPassword)
	if err != nil || !record.Confirmed || !strings.HasPrefix(record.ID, "cred_") {
		t.Fatalf("credential not created: %+v %v", record, err)
	}
	if _, err := authn.AuthenticateCredential(ctx, auth.MethodPassword, "fresh@example.com", "CorrectHorse9"); err != nil {
		t.Fatalf("AuthenticateCredential: %v", err)
	}
}

// --- verification ---

func TestVerificationConcurrentComplete(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	var code string
	codes, err := otp.New(
		otp.WithNotify(func(_ context.Context, _ auth.Target, _ auth.ChallengeKey, value string) error {
			code = value
			return nil
		}),
		otp.WithClock(func() time.Time { return now }),
		otp.WithHashKey("key-1", []byte("0123456789abcdef0123456789abcdef")),
	)
	if err != nil {
		t.Fatalf("otp.New: %v", err)
	}
	authn, store := newAuth(t, &now, auth.WithVerification(codes), auth.WithMaxVerificationAttempts(64))

	challenge, err := authn.StartVerification(ctx, auth.MethodOTP, auth.PurposeLogin, "race@example.com")
	if err != nil {
		t.Fatalf("StartVerification: %v", err)
	}
	const workers = 12
	start := make(chan struct{})
	results := make([]error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			_, results[i] = authn.CompleteVerification(ctx, challenge, code)
		}(i)
	}
	close(start)
	wg.Wait()

	succeeded := 0
	for i, err := range results {
		switch {
		case err == nil:
			succeeded++
		case errors.Is(err, auth.ErrInvalidToken), errors.Is(err, auth.ErrInvalidCode):
		default:
			t.Fatalf("worker %d: unexpected error %v", i, err)
		}
	}
	if succeeded != 1 {
		t.Fatalf("exactly one concurrent completion must succeed, got %d", succeeded)
	}
	record, err := store.GetVerificationByChallenge(ctx, challenge)
	if err != nil || !record.Used() {
		t.Fatalf("verification must be consumed: %+v %v", record, err)
	}
	if _, err := authn.CompleteVerification(ctx, challenge, code); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("consumed token must be rejected, got %v", err)
	}

	// An expired challenge is rejected too.
	now = now.Add(10 * time.Minute)
	expiredChallenge, err := authn.StartVerification(ctx, auth.MethodOTP, auth.PurposeLogin, "expired@example.com")
	if err != nil {
		t.Fatalf("StartVerification expired: %v", err)
	}
	now = now.Add(10 * time.Minute)
	if _, err := authn.CompleteVerification(ctx, expiredChallenge, code); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("expired token must be rejected, got %v", err)
	}
}

func TestVerificationResendSupersedesChallenge(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	fake := &fakeVerification{method: "resend", secret: "code", now: func() time.Time { return now }}
	authn, store := newAuth(t, &now, auth.WithVerification(fake))

	first, err := authn.StartVerification(ctx, "resend", auth.PurposeLogin, "resend@example.com")
	if err != nil {
		t.Fatalf("first StartVerification: %v", err)
	}
	second, err := authn.StartVerification(ctx, "resend", auth.PurposeLogin, "resend@example.com")
	if err != nil {
		t.Fatalf("second StartVerification: %v", err)
	}
	if first == second {
		t.Fatal("resending must issue a new challenge")
	}
	if _, err := store.GetVerificationByChallenge(ctx, first); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("prior challenge was not superseded: %v", err)
	}
	if _, err := authn.CompleteVerification(ctx, first, "code"); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("old proof must fail after resend, got %v", err)
	}
	if _, err := authn.CompleteVerification(ctx, second, "code"); err != nil {
		t.Fatalf("new challenge must work: %v", err)
	}
}

func TestVerificationOTPRateLimitsAndSecretHash(t *testing.T) {
	ctx := context.Background()
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	key := []byte("0123456789abcdef0123456789abcdef")

	t.Run("cooldown", func(t *testing.T) {
		now := base
		codes, err := otp.New(
			otp.WithNotify(func(context.Context, auth.Target, auth.ChallengeKey, string) error { return nil }),
			otp.WithClock(func() time.Time { return now }),
			otp.WithHashKey("key-1", key),
			otp.WithCooldown(time.Hour),
		)
		if err != nil {
			t.Fatalf("otp.New: %v", err)
		}
		authn, _ := newAuth(t, &now, auth.WithVerification(codes))
		if _, err := authn.StartVerification(ctx, auth.MethodOTP, auth.PurposeLogin, "cool@example.com"); err != nil {
			t.Fatalf("first issue: %v", err)
		}
		if _, err := authn.StartVerification(ctx, auth.MethodOTP, auth.PurposeLogin, "cool@example.com"); !errors.Is(err, auth.ErrRateLimited) {
			t.Fatalf("cooldown: expected ErrRateLimited, got %v", err)
		}
	})

	t.Run("max_per_window", func(t *testing.T) {
		now := base
		codes, err := otp.New(
			otp.WithNotify(func(context.Context, auth.Target, auth.ChallengeKey, string) error { return nil }),
			otp.WithClock(func() time.Time { return now }),
			otp.WithHashKey("key-1", key),
			otp.WithMaxPerWindow(1, time.Hour),
		)
		if err != nil {
			t.Fatalf("otp.New: %v", err)
		}
		authn, _ := newAuth(t, &now, auth.WithVerification(codes))
		if _, err := authn.StartVerification(ctx, auth.MethodOTP, auth.PurposeLogin, "window@example.com"); err != nil {
			t.Fatalf("first issue: %v", err)
		}
		if _, err := authn.StartVerification(ctx, auth.MethodOTP, auth.PurposeLogin, "window@example.com"); !errors.Is(err, auth.ErrRateLimited) {
			t.Fatalf("max per window: expected ErrRateLimited, got %v", err)
		}
	})

	t.Run("secret_hash_hides_code", func(t *testing.T) {
		now := base
		var code string
		codes, err := otp.New(
			otp.WithNotify(func(_ context.Context, _ auth.Target, _ auth.ChallengeKey, value string) error {
				code = value
				return nil
			}),
			otp.WithClock(func() time.Time { return now }),
			otp.WithHashKey("key-1", key),
		)
		if err != nil {
			t.Fatalf("otp.New: %v", err)
		}
		authn, store := newAuth(t, &now, auth.WithVerification(codes))
		challenge, err := authn.StartVerification(ctx, auth.MethodOTP, auth.PurposeLogin, "hash@example.com")
		if err != nil {
			t.Fatalf("StartVerification: %v", err)
		}
		record, err := store.GetVerificationByChallenge(ctx, challenge)
		if err != nil {
			t.Fatalf("GetVerificationByChallenge: %v", err)
		}
		if strings.Contains(record.SecretHash, code) || strings.Contains(record.SecretHash, "hash@example.com") {
			t.Fatalf("stored hash leaks code or identifier: %q", record.SecretHash)
		}
		result, err := authn.CompleteVerification(ctx, challenge, code)
		if err != nil || !result.Identity.Verified {
			t.Fatalf("CompleteVerification: %+v %v", result, err)
		}
	})
}

// --- credentials, TOTP and password ---

func TestTOTPConcurrentConsume(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	twoFactor, err := totp.New(
		totp.WithIssuer("AnyAuth"),
		totp.WithKey([]byte("0123456789abcdef0123456789abcdef")),
		totp.WithClock(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatalf("totp.New: %v", err)
	}
	authn, _ := newAuth(t, &now, auth.WithCredential(twoFactor))
	identity, err := authn.CreateIdentity(ctx, "totp-race@example.com")
	if err != nil {
		t.Fatalf("CreateIdentity: %v", err)
	}
	setup, err := authn.EnrollCredential(ctx, identity.ID, auth.MethodTOTP, "")
	if err != nil {
		t.Fatalf("EnrollCredential: %v", err)
	}
	code, err := ptotp.GenerateCode(setup.Secret, now)
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	if err := authn.ConfirmCredential(ctx, identity.ID, auth.MethodTOTP, code); err != nil {
		t.Fatalf("ConfirmCredential: %v", err)
	}

	now = now.Add(30 * time.Second)
	code, err = ptotp.GenerateCode(setup.Secret, now)
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	token, _, err := authn.IssueSession(ctx, identity, auth.AMR{auth.MethodPassword}, time.Hour)
	if err != nil {
		t.Fatalf("IssueSession: %v", err)
	}

	const workers = 12
	start := make(chan struct{})
	results := make([]error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			if i%2 == 0 {
				_, results[i] = authn.AuthenticateCredential(ctx, auth.MethodTOTP, "totp-race@example.com", code)
			} else {
				_, results[i] = authn.StepUpSession(ctx, token, auth.MethodTOTP, code)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	succeeded := 0
	for i, err := range results {
		if err == nil {
			succeeded++
		} else if !errors.Is(err, auth.ErrInvalidCredentials) {
			t.Fatalf("worker %d: unexpected error %v", i, err)
		}
	}
	if succeeded != 1 {
		t.Fatalf("exactly one code consumption must succeed, got %d", succeeded)
	}
	if _, err := authn.AuthenticateCredential(ctx, auth.MethodTOTP, "totp-race@example.com", code); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("replayed code must fail, got %v", err)
	}

	now = now.Add(30 * time.Second)
	next, err := ptotp.GenerateCode(setup.Secret, now)
	if err != nil {
		t.Fatalf("GenerateCode next: %v", err)
	}
	if _, err := authn.AuthenticateCredential(ctx, auth.MethodTOTP, "totp-race@example.com", next); err != nil {
		t.Fatalf("next-step code must work: %v", err)
	}
}

func TestTOTPReplayAndSuspended(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	twoFactor, err := totp.New(
		totp.WithIssuer("AnyAuth"),
		totp.WithKey([]byte("0123456789abcdef0123456789abcdef")),
		totp.WithClock(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatalf("totp.New: %v", err)
	}
	pass, err := password.New()
	if err != nil {
		t.Fatalf("password.New: %v", err)
	}
	authn, _ := newAuth(t, &now, auth.WithCredential(pass), auth.WithCredential(twoFactor))
	identity, err := authn.CreateIdentity(ctx, "suspended@example.com")
	if err != nil {
		t.Fatalf("CreateIdentity: %v", err)
	}
	if _, err := authn.EnrollCredential(ctx, identity.ID, auth.MethodPassword, "CorrectHorse9"); err != nil {
		t.Fatalf("enroll password: %v", err)
	}
	setup, err := authn.EnrollCredential(ctx, identity.ID, auth.MethodTOTP, "")
	if err != nil {
		t.Fatalf("enroll totp: %v", err)
	}
	code, err := ptotp.GenerateCode(setup.Secret, now)
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	if err := authn.ConfirmCredential(ctx, identity.ID, auth.MethodTOTP, code); err != nil {
		t.Fatalf("ConfirmCredential: %v", err)
	}
	if err := authn.SetIdentityStatus(ctx, identity.ID, auth.StatusSuspended); err != nil {
		t.Fatalf("SetIdentityStatus: %v", err)
	}

	if _, err := authn.AuthenticateCredential(ctx, auth.MethodPassword, "suspended@example.com", "WrongPass9"); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("wrong password on suspended identity: %v", err)
	}
	if _, err := authn.AuthenticateCredential(ctx, auth.MethodPassword, "suspended@example.com", "CorrectHorse9"); !errors.Is(err, auth.ErrIdentitySuspended) {
		t.Fatalf("correct password on suspended identity: %v", err)
	}

	// Correct TOTP proof is still consumed before suspension is reported.
	now = now.Add(30 * time.Second)
	code, err = ptotp.GenerateCode(setup.Secret, now)
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	if _, err := authn.AuthenticateCredential(ctx, auth.MethodTOTP, "suspended@example.com", code); !errors.Is(err, auth.ErrIdentitySuspended) {
		t.Fatalf("correct totp on suspended identity: %v", err)
	}
	if _, err := authn.AuthenticateCredential(ctx, auth.MethodTOTP, "suspended@example.com", code); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("replayed totp on suspended identity: %v", err)
	}
}

// casConflictStore always reports a stale version, forcing the core's CAS
// persistence path to reject an otherwise valid credential proof.
type casConflictStore struct{ *memstore.Store }

func (s *casConflictStore) CompareAndSwapCredential(context.Context, auth.CredentialRecord, uint64) (auth.CredentialRecord, error) {
	return auth.CredentialRecord{}, auth.ErrConflict
}

func TestTOTPFailedCASRejects(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	twoFactor, err := totp.New(
		totp.WithIssuer("AnyAuth"),
		totp.WithKey([]byte("0123456789abcdef0123456789abcdef")),
		totp.WithClock(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatalf("totp.New: %v", err)
	}
	enrollAuthn, store := newAuth(t, &now, auth.WithCredential(twoFactor))
	identity, err := enrollAuthn.CreateIdentity(ctx, "cas@example.com")
	if err != nil {
		t.Fatalf("CreateIdentity: %v", err)
	}
	setup, err := enrollAuthn.EnrollCredential(ctx, identity.ID, auth.MethodTOTP, "")
	if err != nil {
		t.Fatalf("EnrollCredential: %v", err)
	}
	code, err := ptotp.GenerateCode(setup.Secret, now)
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	if err := enrollAuthn.ConfirmCredential(ctx, identity.ID, auth.MethodTOTP, code); err != nil {
		t.Fatalf("ConfirmCredential: %v", err)
	}

	conflicting, err := auth.New(&casConflictStore{Store: store},
		auth.WithIdentifier(auth.Email), auth.WithCredential(twoFactor),
		auth.WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	now = now.Add(30 * time.Second)
	code, err = ptotp.GenerateCode(setup.Secret, now)
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	before, err := store.GetCredential(ctx, identity.ID, auth.MethodTOTP)
	if err != nil {
		t.Fatalf("GetCredential: %v", err)
	}
	if _, err := conflicting.AuthenticateCredential(ctx, auth.MethodTOTP, "cas@example.com", code); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("failed CAS must reject proof, got %v", err)
	}
	after, err := store.GetCredential(ctx, identity.ID, auth.MethodTOTP)
	if err != nil {
		t.Fatalf("GetCredential after: %v", err)
	}
	if after.Version != before.Version || !reflect.DeepEqual(after.Metadata, before.Metadata) {
		t.Fatalf("failed CAS mutated credential: before=%+v after=%+v", before, after)
	}
}

func TestPasswordUpgradeThroughCore(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	const email = "upgrade@example.com"
	const secret = "CorrectHorse9"

	weak, err := password.New(password.WithParams(password.Params{Iterations: 1}))
	if err != nil {
		t.Fatalf("password.New weak: %v", err)
	}
	weakAuthn, store := newAuth(t, &now, auth.WithCredential(weak))
	identity, _, err := weakAuthn.RegisterIdentity(ctx, email, auth.MethodPassword, secret)
	if err != nil {
		t.Fatalf("RegisterIdentity: %v", err)
	}
	before, err := store.GetCredential(ctx, identity.ID, auth.MethodPassword)
	if err != nil {
		t.Fatalf("GetCredential: %v", err)
	}
	if match, params, err := argon2id.CheckHash(secret, before.Secret); err != nil || !match || params.Iterations != 1 {
		t.Fatalf("initial hash: match=%v params=%+v err=%v", match, params, err)
	}

	strong, err := password.New(password.WithParams(password.Params{Iterations: 2}))
	if err != nil {
		t.Fatalf("password.New strong: %v", err)
	}
	strongAuthn, err := auth.New(store,
		auth.WithIdentifier(auth.Email), auth.WithCredential(strong),
		auth.WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("auth.New strong: %v", err)
	}
	if _, err := strongAuthn.AuthenticateCredential(ctx, auth.MethodPassword, email, secret); err != nil {
		t.Fatalf("AuthenticateCredential: %v", err)
	}
	after, err := store.GetCredential(ctx, identity.ID, auth.MethodPassword)
	if err != nil {
		t.Fatalf("GetCredential after: %v", err)
	}
	if match, params, err := argon2id.CheckHash(secret, after.Secret); err != nil || !match || params.Iterations != 2 {
		t.Fatalf("upgraded hash: match=%v params=%+v err=%v", match, params, err)
	}
	if after.Version <= before.Version {
		t.Fatalf("upgraded credential was not persisted: version %d -> %d", before.Version, after.Version)
	}
}

// --- rate limiting ---

type revokeFailTx struct {
	auth.Store
	auth.VerificationManager
	failErr error
}

func (s *revokeFailTx) DeleteSessionsByIdentity(ctx context.Context, identityID string) error {
	if s.failErr != nil {
		return s.failErr
	}
	return s.Store.DeleteSessionsByIdentity(ctx, identityID)
}

type revokeFailStore struct {
	*memstore.Store
	fail    bool
	failErr error
}

func (s *revokeFailStore) WithTx(ctx context.Context, fn func(auth.Store) error) error {
	return s.Store.WithTx(ctx, func(tx auth.Store) error {
		manager, ok := tx.(auth.VerificationManager)
		if !ok {
			return errors.New("transaction handle lacks VerificationManager")
		}
		wrapped := &revokeFailTx{Store: tx, VerificationManager: manager}
		if s.fail {
			wrapped.failErr = s.failErr
		}
		return fn(wrapped)
	})
}

func TestVerificationCompletionIsAtomic(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	fake := &fakeVerification{method: "test", secret: "code", now: func() time.Time { return now }}
	sentinel := errors.New("session revoke failed")
	base := memstore.New()
	wrapped := &revokeFailStore{Store: base, fail: true, failErr: sentinel}
	authn, err := auth.New(wrapped,
		auth.WithIdentifier(auth.Email),
		auth.WithVerification(fake),
		auth.WithClock(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	identity, err := authn.CreateIdentity(ctx, "atomic-reset@example.com")
	if err != nil {
		t.Fatalf("CreateIdentity: %v", err)
	}
	token, _, err := authn.IssueSession(ctx, identity, auth.AMR{auth.MethodPassword}, time.Hour)
	if err != nil {
		t.Fatalf("IssueSession: %v", err)
	}
	challenge, err := authn.StartVerification(ctx, "test", auth.PurposeResetPassword, "atomic-reset@example.com")
	if err != nil {
		t.Fatalf("StartVerification: %v", err)
	}
	if _, err := authn.CompleteVerification(ctx, challenge, "code"); !errors.Is(err, sentinel) {
		t.Fatalf("expected rollback error, got %v", err)
	}
	record, err := base.GetVerificationByChallenge(ctx, challenge)
	if err != nil || record.Used() {
		t.Fatalf("consumption must roll back with the failed effect: %+v %v", record, err)
	}
	if _, _, err := authn.VerifySession(ctx, token); err != nil {
		t.Fatalf("session should remain after rollback: %v", err)
	}
	got, err := base.GetIdentityByID(ctx, identity.ID)
	if err != nil || got.Verified {
		t.Fatalf("verification flag must roll back: %+v %v", got, err)
	}

	wrapped.fail = false
	if _, err := authn.CompleteVerification(ctx, challenge, "code"); err != nil {
		t.Fatalf("retry after rollback: %v", err)
	}
	if _, _, err := authn.VerifySession(ctx, token); !errors.Is(err, auth.ErrSessionNotFound) {
		t.Fatalf("successful reset must revoke sessions, got %v", err)
	}
}

type errorPolicyLimiter struct{ err error }

func (l errorPolicyLimiter) AllowPolicy(context.Context, string, auth.Limit) (bool, error) {
	return false, l.err
}

func TestRateLimitRegistration(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	pass, err := password.New()
	if err != nil {
		t.Fatalf("password.New: %v", err)
	}
	limiter := memory.New(memory.WithClock(func() time.Time { return now }))
	authn, store := newAuth(t, &now,
		auth.WithCredential(pass),
		auth.WithPolicyLimiter(limiter),
		auth.WithRateLimit(auth.OperationRegistration, auth.Limit{Requests: 1, Window: time.Hour}),
	)

	// A rejected attempt still spends the budget, so the next valid attempt is
	// limited and no identity is created.
	if _, _, err := authn.RegisterIdentity(ctx, "limited@example.com", auth.MethodPassword, "weak"); !errors.Is(err, password.ErrWeakPassword) {
		t.Fatalf("expected weak password error, got %v", err)
	}
	if _, _, err := authn.RegisterIdentity(ctx, "limited@example.com", auth.MethodPassword, "CorrectHorse9"); !errors.Is(err, auth.ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited, got %v", err)
	}
	if _, err := store.GetIdentityByIdentifier(ctx, auth.Email, "limited@example.com"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("limited registration created an identity: %v", err)
	}

	// Budgets are per identifier; a different subject still works.
	identity, _, err := authn.RegisterIdentity(ctx, "other@example.com", auth.MethodPassword, "CorrectHorse9")
	if err != nil {
		t.Fatalf("separate identifier should register: %v", err)
	}
	if identity.Identifier != "other@example.com" {
		t.Fatalf("unexpected identity: %+v", identity)
	}
}

func TestRateLimitPasswordLoginNoEnumeration(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	pass, err := password.New()
	if err != nil {
		t.Fatalf("password.New: %v", err)
	}
	limiter := memory.New(memory.WithClock(func() time.Time { return now }))
	authn, _ := newAuth(t, &now,
		auth.WithCredential(pass),
		auth.WithPolicyLimiter(limiter),
		auth.WithRateLimit(auth.OperationPasswordLogin, auth.Limit{Requests: 1, Window: time.Hour}),
	)
	if _, _, err := authn.RegisterIdentity(ctx, "exists@example.com", auth.MethodPassword, "CorrectHorse9"); err != nil {
		t.Fatalf("RegisterIdentity: %v", err)
	}

	if _, err := authn.AuthenticateCredential(ctx, auth.MethodPassword, "exists@example.com", "WrongPass9"); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("first existing login: %v", err)
	}
	if _, err := authn.AuthenticateCredential(ctx, auth.MethodPassword, "missing@example.com", "WrongPass9"); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("first missing login: %v", err)
	}

	_, existingErr := authn.AuthenticateCredential(ctx, auth.MethodPassword, "exists@example.com", "CorrectHorse9")
	_, missingErr := authn.AuthenticateCredential(ctx, auth.MethodPassword, "missing@example.com", "CorrectHorse9")
	if !errors.Is(existingErr, auth.ErrRateLimited) || !errors.Is(missingErr, auth.ErrRateLimited) {
		t.Fatalf("both exhausted subjects must be limited: existing=%v missing=%v", existingErr, missingErr)
	}
	if existingErr.Error() != missingErr.Error() {
		t.Fatalf("rate-limit errors differ, leaking existence: %q vs %q", existingErr, missingErr)
	}
}

func TestRateLimitFailClosed(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	pass, err := password.New()
	if err != nil {
		t.Fatalf("password.New: %v", err)
	}
	sentinel := errors.New("limiter backend down")

	policyAuthn, policyStore := newAuth(t, &now,
		auth.WithCredential(pass),
		auth.WithPolicyLimiter(errorPolicyLimiter{err: sentinel}),
		auth.WithRateLimit(auth.OperationRegistration, auth.Limit{Requests: 1, Window: time.Hour}),
	)
	if _, _, err := policyAuthn.RegisterIdentity(ctx, "down@example.com", auth.MethodPassword, "CorrectHorse9"); !errors.Is(err, sentinel) {
		t.Fatalf("policy limiter error must propagate, got %v", err)
	}
	if _, err := policyStore.GetIdentityByIdentifier(ctx, auth.Email, "down@example.com"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("limiter failure must not create an identity: %v", err)
	}

	legacyAuthn, legacyStore := newAuth(t, &now,
		auth.WithCredential(pass),
		auth.WithLimiter(limiterFunc(func(context.Context, string) (bool, error) { return false, sentinel })),
	)
	if _, _, err := legacyAuthn.RegisterIdentity(ctx, "legacy-down@example.com", auth.MethodPassword, "CorrectHorse9"); !errors.Is(err, sentinel) {
		t.Fatalf("legacy limiter error must propagate, got %v", err)
	}
	if _, err := legacyStore.GetIdentityByIdentifier(ctx, auth.Email, "legacy-down@example.com"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("limiter failure must not create an identity: %v", err)
	}
}

func TestRateLimitLegacyHashedKey(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	pass, err := password.New()
	if err != nil {
		t.Fatalf("password.New: %v", err)
	}
	const email = "hashed@example.com"
	var keys []string
	authn, _ := newAuth(t, &now,
		auth.WithCredential(pass),
		auth.WithLimiter(limiterFunc(func(_ context.Context, key string) (bool, error) {
			keys = append(keys, key)
			return true, nil
		})),
	)
	if _, _, err := authn.RegisterIdentity(ctx, email, auth.MethodPassword, "CorrectHorse9"); err != nil {
		t.Fatalf("RegisterIdentity: %v", err)
	}
	if _, err := authn.AuthenticateCredential(ctx, auth.MethodPassword, email, "CorrectHorse9"); err != nil {
		t.Fatalf("AuthenticateCredential: %v", err)
	}
	if len(keys) != 2 {
		t.Fatalf("legacy limiter called %d times, want 2", len(keys))
	}
	if want := auth.LimitKey(auth.OperationRegistration, email); keys[0] != want {
		t.Fatalf("registration key = %q, want %q", keys[0], want)
	}
	if want := auth.LimitKey(auth.OperationPasswordLogin, email); keys[1] != want {
		t.Fatalf("login key = %q, want %q", keys[1], want)
	}
	for _, key := range keys {
		if strings.Contains(key, email) || strings.Contains(key, "example.com") {
			t.Fatalf("limit key leaks the identifier: %q", key)
		}
	}
}
