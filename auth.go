package auth

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"time"
)

// Result is the outcome of a successful credential or verification proof.
type Result struct {
	Identity Identity
	AMR      AMR
}

// Auth is the composed authentication service. It owns persistence and flow
// orchestration; credentials, verifications, and OAuth providers are pure
// strategies.
type Auth struct {
	store                     Store
	kind                      Kind
	phoneRegion               string
	credentials               map[Method]Credential
	verifications             map[Method]Verification
	oauth                     map[string]OAuth
	sessionTTL                time.Duration
	maxVerificationAttempts   int
	limiter                   Limiter
	policyLimiter             PolicyLimiter
	rateLimits                map[Operation]Limit
	oauthStateKey             []byte
	oauthPolicy               OAuthLinkingPolicy
	audienceRequired          bool
	idleTimeout               time.Duration
	sessionRenewalTTL         time.Duration
	sessionRenewalMaxLifetime time.Duration
	refreshPolicy             *RefreshPolicy
	now                       func() time.Time
}

func New(store Store, opts ...Option) (*Auth, error) {
	if store == nil {
		return nil, errors.New("auth: store is required")
	}
	a := &Auth{
		store:                   store,
		credentials:             make(map[Method]Credential),
		verifications:           make(map[Method]Verification),
		oauth:                   make(map[string]OAuth),
		sessionTTL:              24 * time.Hour,
		maxVerificationAttempts: 5,
		oauthPolicy:             DefaultOAuthLinkingPolicy(),
		rateLimits:              make(map[Operation]Limit),
		now:                     time.Now,
	}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(a); err != nil {
			return nil, err
		}
	}
	if !a.kind.Valid() {
		return nil, fmt.Errorf("%w: identifier kind is required", ErrInvalidKind)
	}
	if len(a.verifications) > 0 {
		if _, ok := a.store.(VerificationManager); !ok {
			return nil, fmt.Errorf("%w: verification requires a VerificationManager store", ErrUnsupportedCapability)
		}
		if _, ok := a.store.(Transactor); !ok {
			return nil, fmt.Errorf("%w: verification completion requires a Transactor store", ErrUnsupportedCapability)
		}
	}
	if len(a.oauth) > 0 {
		if len(a.oauthStateKey) == 0 {
			return nil, errors.New("auth: oauth state key is required when oauth providers are configured")
		}
		if _, ok := a.store.(OAuthStateStore); !ok {
			return nil, fmt.Errorf("%w: oauth providers require an OAuthStateStore", ErrUnsupportedCapability)
		}
	}
	if a.audienceRequired || a.idleTimeout > 0 || a.sessionRenewalTTL > 0 {
		if _, ok := a.store.(ManagedSessionStore); !ok {
			return nil, fmt.Errorf("%w: audience enforcement, idle timeout and renewal require a ManagedSessionStore", ErrUnsupportedCapability)
		}
	}
	if a.refreshPolicy != nil {
		if _, ok := a.store.(RefreshSessionStore); !ok {
			return nil, fmt.Errorf("%w: refresh tokens require a RefreshSessionStore", ErrUnsupportedCapability)
		}
	}
	for _, credential := range a.credentials {
		if _, replay := credential.(ReplayProtectedCredential); replay {
			if _, ok := a.store.(AtomicCredentialStore); !ok {
				return nil, fmt.Errorf("%w: replay-protected credentials require an AtomicCredentialStore", ErrUnsupportedCapability)
			}
			break
		}
	}
	return a, nil
}

func (a *Auth) normalize(raw string) (string, error) {
	return NormalizeIdentifier(a.kind, raw, a.phoneRegion)
}

// CreateIdentity creates an unverified identity. It is the privileged path for
// provisioning; login verifications create verified identities themselves.
func (a *Auth) CreateIdentity(ctx context.Context, identifier string) (Identity, error) {
	normalized, err := a.normalize(identifier)
	if err != nil {
		return Identity{}, err
	}
	return a.createIdentity(ctx, normalized, false)
}

func (a *Auth) identityWithID(id, normalized string, verified bool) Identity {
	return Identity{
		ID:         id,
		Kind:       a.kind,
		Identifier: normalized,
		Verified:   verified,
		Status:     StatusActive,
		CreatedAt:  a.now().UTC(),
	}
}

func (a *Auth) createIdentity(ctx context.Context, normalized string, verified bool) (Identity, error) {
	id, err := newID("id_")
	if err != nil {
		return Identity{}, fmt.Errorf("auth: generate identity id: %w", err)
	}
	identity := a.identityWithID(id, normalized, verified)
	if err := a.createIdentityIn(ctx, a.store, identity); err != nil {
		return Identity{}, err
	}
	return identity, nil
}

// createIdentityIn writes through the supplied store so OAuth and registration
// can pass a transaction-bound handle.
func (a *Auth) createIdentityIn(ctx context.Context, store IdentityStore, identity Identity) error {
	return store.CreateIdentity(ctx, identity)
}

// createCredentialIn fills credential defaults and writes through the supplied
// store so OAuth and registration can pass a transaction-bound handle.
func (a *Auth) createCredentialIn(ctx context.Context, store CredentialStore, record CredentialRecord) error {
	if record.ID == "" {
		id, err := newID("cred_")
		if err != nil {
			return fmt.Errorf("auth: generate credential id: %w", err)
		}
		record.ID = id
	}
	if record.CreatedAt.IsZero() {
		record.CreatedAt = a.now().UTC()
	}
	return store.SaveCredential(ctx, record)
}

func (a *Auth) GetIdentityByID(ctx context.Context, id string) (Identity, error) {
	return a.store.GetIdentityByID(ctx, id)
}

func (a *Auth) GetIdentityByIdentifier(ctx context.Context, identifier string) (Identity, error) {
	normalized, err := a.normalize(identifier)
	if err != nil {
		return Identity{}, err
	}
	return a.store.GetIdentityByIdentifier(ctx, a.kind, normalized)
}

// SetIdentityStatus changes an identity's global status. Suspension is enforced by
// VerifySession, so outstanding sessions stop working immediately.
func (a *Auth) SetIdentityStatus(ctx context.Context, id string, status Status) error {
	if status != StatusActive && status != StatusSuspended {
		return ErrInvalidStatus
	}
	return a.store.SetIdentityStatus(ctx, id, status)
}

func (a *Auth) getOrCreateVerified(ctx context.Context, store Store, identifier string) (Identity, error) {
	identity, err := store.GetIdentityByIdentifier(ctx, a.kind, identifier)
	if err == nil {
		return a.markVerified(ctx, store, identity)
	}
	if !errors.Is(err, ErrNotFound) {
		return Identity{}, err
	}
	id, err := newID("id_")
	if err != nil {
		return Identity{}, fmt.Errorf("auth: generate identity id: %w", err)
	}
	created := a.identityWithID(id, identifier, true)
	if err := store.CreateIdentity(ctx, created); err != nil {
		return Identity{}, err
	}
	return created, nil
}

func (a *Auth) markVerified(ctx context.Context, store Store, identity Identity) (Identity, error) {
	if identity.Verified {
		return identity, nil
	}
	if err := store.SetIdentityVerified(ctx, identity.ID, true); err != nil {
		return Identity{}, err
	}
	identity.Verified = true
	return identity, nil
}

// AuthenticateCredential verifies a stored credential (password, TOTP, API key).
func (a *Auth) AuthenticateCredential(ctx context.Context, method Method, identifier, proof string) (Result, error) {
	normalized, err := a.normalize(identifier)
	if err != nil {
		return Result{}, err
	}
	if err := a.allow(ctx, credentialOperation(method), normalized); err != nil {
		return Result{}, err
	}
	credential, ok := a.credentials[method]
	if !ok {
		return Result{}, ErrUnsupportedMethod
	}
	identity, err := a.store.GetIdentityByIdentifier(ctx, a.kind, normalized)
	if errors.Is(err, ErrNotFound) {
		return Result{}, ErrInvalidCredentials
	}
	if err != nil {
		return Result{}, err
	}
	record, err := a.store.GetCredential(ctx, identity.ID, method)
	if errors.Is(err, ErrNotFound) {
		return Result{}, ErrInvalidCredentials
	}
	if err != nil {
		return Result{}, err
	}
	if err := a.verifyCredential(ctx, credential, identity, record, proof); err != nil {
		return Result{}, err
	}
	return Result{
		Identity: identity,
		AMR:      AMR{method},
	}, nil
}

// AuthenticateCredentialBySecret authenticates a credential by its proof alone. It is
// for credentials with deterministic lookup values, such as API keys, where
// the client sends only the key.
func (a *Auth) AuthenticateCredentialBySecret(ctx context.Context, method Method, secret string) (Result, error) {
	credential, ok := a.credentials[method]
	if !ok {
		return Result{}, ErrUnsupportedMethod
	}
	lookup, ok := credential.(SecretLookup)
	if !ok {
		return Result{}, ErrUnsupportedMethod
	}
	stored, err := lookup.Lookup(secret)
	if err != nil {
		return Result{}, err
	}
	if err := a.allow(ctx, credentialOperation(method), stored); err != nil {
		return Result{}, err
	}
	record, err := a.store.GetCredentialBySecret(ctx, method, stored)
	if errors.Is(err, ErrNotFound) {
		return Result{}, ErrInvalidCredentials
	}
	if err != nil {
		return Result{}, err
	}
	identity, err := a.store.GetIdentityByID(ctx, record.IdentityID)
	if errors.Is(err, ErrNotFound) {
		return Result{}, ErrInvalidCredentials
	}
	if err != nil {
		return Result{}, err
	}
	if err := a.verifyCredential(ctx, credential, identity, record, secret); err != nil {
		return Result{}, err
	}
	return Result{
		Identity: identity,
		AMR:      AMR{method},
	}, nil
}

// cloneCredentialState snapshots a record before a strategy may mutate it in
// place; credentials update Metadata maps directly.
func cloneCredentialState(record CredentialRecord) CredentialRecord {
	if record.Metadata != nil {
		metadata := make(map[string]string, len(record.Metadata))
		for key, value := range record.Metadata {
			metadata[key] = value
		}
		record.Metadata = metadata
	}
	return record
}

// credentialStateEqual compares the persisted fields of a record, ignoring the
// optimistic-concurrency version.
func credentialStateEqual(left, right CredentialRecord) bool {
	left.Version, right.Version = 0, 0
	return reflect.DeepEqual(left, right)
}

func (a *Auth) persistCredential(ctx context.Context, credential Credential, updated, original CredentialRecord, originalVersion uint64, conflictErr error) error {
	if credentialStateEqual(updated, original) {
		return nil
	}
	_, replayProtected := credential.(ReplayProtectedCredential)
	if atomicStore, ok := a.store.(AtomicCredentialStore); ok {
		_, err := atomicStore.CompareAndSwapCredential(ctx, updated, originalVersion)
		if errors.Is(err, ErrConflict) {
			return conflictErr
		}
		return err
	}
	if replayProtected {
		return ErrUnsupportedCapability
	}
	return a.store.SaveCredential(ctx, updated)
}

func (a *Auth) verifyCredential(ctx context.Context, credential Credential, identity Identity, record CredentialRecord, proof string) error {
	if !record.Confirmed {
		return ErrInvalidCredentials
	}
	original := cloneCredentialState(record)
	originalVersion := record.Version
	updated, matched, err := credential.Verify(ctx, identity, record, proof)
	if err != nil {
		return err
	}
	if !matched {
		return ErrInvalidCredentials
	}
	if err := a.persistCredential(ctx, credential, updated, original, originalVersion, ErrInvalidCredentials); err != nil {
		return err
	}
	if !identity.Active() {
		return ErrIdentitySuspended
	}
	return nil
}

// RegisterIdentity creates an identity with its first credential in one
// transaction, so a rejected proof or a conflicting write leaves no orphan.
func (a *Auth) RegisterIdentity(ctx context.Context, identifier string, method Method, input string) (Identity, Setup, error) {
	normalized, err := a.normalize(identifier)
	if err != nil {
		return Identity{}, Setup{}, err
	}
	if err := a.allow(ctx, OperationRegistration, normalized); err != nil {
		return Identity{}, Setup{}, err
	}
	credential, ok := a.credentials[method]
	if !ok {
		return Identity{}, Setup{}, ErrUnsupportedMethod
	}
	if _, err := a.store.GetIdentityByIdentifier(ctx, a.kind, normalized); err == nil {
		return Identity{}, Setup{}, ErrIdentifierTaken
	} else if !errors.Is(err, ErrNotFound) {
		return Identity{}, Setup{}, err
	}
	id, err := newID("id_")
	if err != nil {
		return Identity{}, Setup{}, fmt.Errorf("auth: generate identity id: %w", err)
	}
	provisional := a.identityWithID(id, normalized, false)
	record, setup, err := credential.Enroll(ctx, provisional, input)
	if err != nil {
		return Identity{}, Setup{}, err
	}
	record.IdentityID = id
	record.Method = method
	tx, ok := a.store.(Transactor)
	if !ok {
		return Identity{}, Setup{}, ErrUnsupportedCapability
	}
	err = tx.WithTx(ctx, func(store Store) error {
		if err := a.createIdentityIn(ctx, store, provisional); err != nil {
			return err
		}
		return a.createCredentialIn(ctx, store, record)
	})
	if err != nil {
		return Identity{}, Setup{}, err
	}
	return provisional, setup, nil
}

// EnrollCredential provisions or replaces a credential for an existing identity.
func (a *Auth) EnrollCredential(ctx context.Context, identityID string, method Method, input string) (Setup, error) {
	credential, ok := a.credentials[method]
	if !ok {
		return Setup{}, ErrUnsupportedMethod
	}
	identity, err := a.store.GetIdentityByID(ctx, identityID)
	if err != nil {
		return Setup{}, err
	}
	existing, err := a.store.GetCredential(ctx, identityID, method)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return Setup{}, err
	}
	record, setup, err := credential.Enroll(ctx, identity, input)
	if err != nil {
		return Setup{}, err
	}
	if existing.ID != "" {
		record.ID = existing.ID
	}
	record.IdentityID = identityID
	record.Method = method
	if err := a.createCredentialIn(ctx, a.store, record); err != nil {
		return Setup{}, err
	}
	return setup, nil
}

func (a *Auth) ConfirmCredential(ctx context.Context, identityID string, method Method, proof string) error {
	credential, ok := a.credentials[method]
	if !ok {
		return ErrUnsupportedMethod
	}
	identity, err := a.store.GetIdentityByID(ctx, identityID)
	if err != nil {
		return err
	}
	record, err := a.store.GetCredential(ctx, identityID, method)
	if err != nil {
		return err
	}
	original := cloneCredentialState(record)
	originalVersion := record.Version
	updated, err := credential.Confirm(ctx, identity, record, proof)
	if err != nil {
		return err
	}
	return a.persistCredential(ctx, credential, updated, original, originalVersion, ErrInvalidCode)
}

// verificationPolicy resolves the issuance and attempt policy for a strategy.
func (a *Auth) verificationPolicy(verification Verification) VerificationPolicy {
	if provider, ok := verification.(VerificationPolicyProvider); ok {
		policy := provider.VerificationPolicy()
		if policy.MaxAttempts <= 0 {
			policy.MaxAttempts = a.maxVerificationAttempts
		}
		return policy
	}
	return VerificationPolicy{MaxAttempts: a.maxVerificationAttempts, Supersede: true}
}

// StartVerification generates, stores, and sends a verification challenge. It
// returns the public challenge key the client must submit with the proof.
func (a *Auth) StartVerification(ctx context.Context, method Method, purpose Purpose, identifier string) (ChallengeKey, error) {
	verification, ok := a.verifications[method]
	if !ok {
		return "", ErrUnsupportedMethod
	}
	if !slices.Contains(verification.Purposes(), purpose) {
		return "", ErrUnsupportedPurpose
	}
	normalized, err := a.normalize(identifier)
	if err != nil {
		return "", err
	}
	if err := a.allow(ctx, verificationStartOperation(method, purpose), normalized); err != nil {
		return "", err
	}
	record, delivery, err := verification.Start(ctx, Target{Kind: a.kind, Identifier: normalized}, purpose)
	if err != nil {
		return "", err
	}
	if delivery == nil {
		return "", errors.New("auth: verification did not return a delivery")
	}
	id, err := newID("ver_")
	if err != nil {
		return "", fmt.Errorf("auth: generate verification id: %w", err)
	}
	key, err := newID("ch_")
	if err != nil {
		return "", fmt.Errorf("auth: generate challenge key: %w", err)
	}
	now := a.now().UTC()
	record.ID = id
	record.ChallengeKey = ChallengeKey(key)
	record.Kind = a.kind
	record.Identifier = normalized
	record.Method = method
	record.Purpose = purpose
	record.Attempts = 0
	record.CreatedAt = now
	record.UsedAt = nil
	manager, ok := a.store.(VerificationManager)
	if !ok {
		return "", ErrUnsupportedCapability
	}
	if err := manager.IssueVerification(ctx, record, a.verificationPolicy(verification), now); err != nil {
		return "", err
	}
	if err := delivery(ctx, record.ChallengeKey); err != nil {
		_ = a.store.DeleteVerification(ctx, record.ID)
		return "", fmt.Errorf("auth: send verification: %w", err)
	}
	return record.ChallengeKey, nil
}

// CompleteVerification loads a verification by its public challenge key, checks
// the proof, and applies the verification's purpose.
func (a *Auth) CompleteVerification(ctx context.Context, challenge ChallengeKey, proof string) (Result, error) {
	if challenge == "" {
		return Result{}, ErrInvalidToken
	}
	record, err := a.store.GetVerificationByChallenge(ctx, challenge)
	if errors.Is(err, ErrNotFound) {
		return Result{}, ErrInvalidToken
	}
	if err != nil {
		return Result{}, err
	}
	if record.Kind != a.kind || record.Used() {
		return Result{}, ErrInvalidToken
	}
	verification, ok := a.verifications[record.Method]
	if !ok {
		return Result{}, ErrUnsupportedMethod
	}
	if !slices.Contains(verification.Purposes(), record.Purpose) {
		return Result{}, ErrUnsupportedPurpose
	}
	if err := a.allow(ctx, verificationCompleteOperation(record.Method, record.Purpose), record.Identifier); err != nil {
		return Result{}, err
	}
	now := a.now().UTC()
	manager, ok := a.store.(VerificationManager)
	if !ok {
		return Result{}, ErrUnsupportedCapability
	}
	current, err := manager.BeginVerificationAttempt(ctx, record.ID, a.verificationPolicy(verification).MaxAttempts, now)
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, ErrConflict) || errors.Is(err, ErrInvalidToken) || errors.Is(err, ErrSessionExpired) {
			return Result{}, ErrInvalidToken
		}
		return Result{}, err
	}
	if current.Kind != a.kind || current.Used() || current.Purpose != record.Purpose || current.Method != record.Method {
		return Result{}, ErrInvalidToken
	}
	matched, err := verification.Verify(ctx, current, proof)
	if err != nil {
		return Result{}, err
	}
	if !matched {
		return Result{}, ErrInvalidCode
	}
	tx, ok := a.store.(Transactor)
	if !ok {
		return Result{}, ErrUnsupportedCapability
	}
	var identity Identity
	err = tx.WithTx(ctx, func(store Store) error {
		txManager, ok := store.(VerificationManager)
		if !ok {
			return ErrUnsupportedCapability
		}
		if err := txManager.ConsumeVerification(ctx, current.ID, now); err != nil {
			if errors.Is(err, ErrNotFound) || errors.Is(err, ErrInvalidToken) {
				return ErrInvalidToken
			}
			return err
		}
		switch current.Purpose {
		case PurposeLogin:
			var err error
			identity, err = a.getOrCreateVerified(ctx, store, current.Identifier)
			return err
		case PurposeVerifyIdentifier, PurposeResetPassword:
			var err error
			identity, err = store.GetIdentityByIdentifier(ctx, a.kind, current.Identifier)
			if errors.Is(err, ErrNotFound) {
				return ErrInvalidToken
			}
			if err != nil {
				return err
			}
			if !identity.Active() {
				return ErrIdentitySuspended
			}
			if !identity.Verified {
				if err := store.SetIdentityVerified(ctx, identity.ID, true); err != nil {
					return err
				}
				identity.Verified = true
			}
			if current.Purpose == PurposeResetPassword {
				return store.DeleteSessionsByIdentity(ctx, identity.ID)
			}
			return nil
		default:
			return ErrUnsupportedPurpose
		}
	})
	if err != nil {
		return Result{}, err
	}
	if !identity.Active() {
		return Result{}, ErrIdentitySuspended
	}
	return Result{
		Identity: identity,
		AMR:      AMR{current.Method},
	}, nil
}

// StepUpSession verifies a credential and adds it to an existing session.
func (a *Auth) StepUpSession(ctx context.Context, bearer string, method Method, proof string) (Session, error) {
	return a.stepUpSession(ctx, bearer, "", false, method, proof)
}

// StepUpSessionForAudience is the audience-aware form of StepUpSession.
func (a *Auth) StepUpSessionForAudience(ctx context.Context, bearer string, expected Audience, method Method, proof string) (Session, error) {
	return a.stepUpSession(ctx, bearer, expected, true, method, proof)
}

func (a *Auth) stepUpSession(ctx context.Context, bearer string, expected Audience, audienceAware bool, method Method, proof string) (Session, error) {
	identity, session, err := a.verifySession(ctx, bearer, expected, audienceAware)
	if err != nil {
		return Session{}, err
	}
	if err := a.allow(ctx, OperationStepUp, identity.ID); err != nil {
		return Session{}, err
	}
	credential, ok := a.credentials[method]
	if !ok {
		return Session{}, ErrUnsupportedMethod
	}
	record, err := a.store.GetCredential(ctx, identity.ID, method)
	if errors.Is(err, ErrNotFound) {
		return Session{}, ErrInvalidCredentials
	}
	if err != nil {
		return Session{}, err
	}
	if err := a.verifyCredential(ctx, credential, identity, record, proof); err != nil {
		return Session{}, err
	}
	merged := session.AMR.Merge(method)
	if len(merged) == len(session.AMR) {
		return session, nil
	}
	if managed, ok := a.store.(ManagedSessionStore); ok {
		tokenHash := HashToken(bearer)
		for i := 0; i < 4; i++ {
			current, err := a.store.GetSessionByTokenHash(ctx, tokenHash)
			if errors.Is(err, ErrNotFound) {
				return Session{}, ErrSessionNotFound
			}
			if err != nil {
				return Session{}, err
			}
			merged = current.AMR.Merge(method)
			if len(merged) == len(current.AMR) {
				return current, nil
			}
			current.AMR = merged
			updated, err := managed.UpdateSession(ctx, current, current.Version)
			if errors.Is(err, ErrConflict) {
				continue
			}
			if errors.Is(err, ErrNotFound) {
				return Session{}, ErrSessionNotFound
			}
			if err != nil {
				return Session{}, err
			}
			return updated, nil
		}
		return Session{}, ErrConflict
	}
	if a.audienceRequired || a.idleTimeout > 0 {
		return Session{}, ErrUnsupportedCapability
	}
	if err := a.store.UpdateSessionAMR(ctx, session.ID, merged); err != nil {
		if errors.Is(err, ErrNotFound) {
			return Session{}, ErrSessionNotFound
		}
		return Session{}, err
	}
	session.AMR = merged
	return session, nil
}
