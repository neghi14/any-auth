package auth

import (
	"context"
	"errors"
	"fmt"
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
	store                   Store
	kind                    Kind
	phoneRegion             string
	credentials             map[Method]Credential
	verifications           map[Method]Verification
	oauth                   map[string]OAuth
	sessionTTL              time.Duration
	maxVerificationAttempts int
	limiter                 Limiter
	oauthStateKey           []byte
	now                     func() time.Time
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
	if len(a.oauth) > 0 && len(a.oauthStateKey) == 0 {
		return nil, errors.New("auth: oauth state key is required when oauth providers are configured")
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

func (a *Auth) createIdentity(ctx context.Context, normalized string, verified bool) (Identity, error) {
	id, err := newID("id_")
	if err != nil {
		return Identity{}, fmt.Errorf("auth: generate identity id: %w", err)
	}
	identity := Identity{
		ID:         id,
		Kind:       a.kind,
		Identifier: normalized,
		Verified:   verified,
		Status:     StatusActive,
		CreatedAt:  a.now().UTC(),
	}
	if err := a.store.CreateIdentity(ctx, identity); err != nil {
		return Identity{}, err
	}
	return identity, nil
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

func (a *Auth) getOrCreateVerified(ctx context.Context, identifier string) (Identity, error) {
	identity, err := a.store.GetIdentityByIdentifier(ctx, a.kind, identifier)
	if err == nil {
		return a.markVerified(ctx, identity)
	}
	if !errors.Is(err, ErrNotFound) {
		return Identity{}, err
	}
	created, err := a.createIdentity(ctx, identifier, true)
	if errors.Is(err, ErrIdentifierTaken) {
		existing, getErr := a.store.GetIdentityByIdentifier(ctx, a.kind, identifier)
		if getErr != nil {
			return Identity{}, getErr
		}
		return a.markVerified(ctx, existing)
	}
	if err != nil {
		return Identity{}, err
	}
	return created, nil
}

func (a *Auth) markVerified(ctx context.Context, identity Identity) (Identity, error) {
	if identity.Verified {
		return identity, nil
	}
	if err := a.store.SetIdentityVerified(ctx, identity.ID, true); err != nil {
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
	if err := Allow(ctx, a.limiter, "credential:"+string(method)+":"+normalized); err != nil {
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
	if !identity.Active() {
		return Result{}, ErrIdentitySuspended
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
	if err := Allow(ctx, a.limiter, "credential:secret:"+string(method)+":"+stored); err != nil {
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
	if !identity.Active() {
		return Result{}, ErrIdentitySuspended
	}
	if err := a.verifyCredential(ctx, credential, identity, record, secret); err != nil {
		return Result{}, err
	}
	return Result{
		Identity: identity,
		AMR:      AMR{method},
	}, nil
}

func (a *Auth) verifyCredential(ctx context.Context, credential Credential, identity Identity, record CredentialRecord, proof string) error {
	record, matched, err := credential.Verify(ctx, identity, record, proof)
	if err != nil {
		return err
	}
	if !matched {
		return ErrInvalidCredentials
	}
	return a.store.SaveCredential(ctx, record)
}

// RegisterIdentity creates an identity with its first credential. The
// credential is enrolled before the identity is created, so a rejected password
// or invalid credential cannot leave an orphan identity behind.
func (a *Auth) RegisterIdentity(ctx context.Context, identifier string, method Method, input string) (Identity, Setup, error) {
	normalized, err := a.normalize(identifier)
	if err != nil {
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
	provisional := Identity{Kind: a.kind, Identifier: normalized}
	record, setup, err := credential.Enroll(ctx, provisional, input)
	if err != nil {
		return Identity{}, Setup{}, err
	}
	identity, err := a.createIdentity(ctx, normalized, false)
	if err != nil {
		return Identity{}, Setup{}, err
	}
	id, err := newID("cred_")
	if err != nil {
		return Identity{}, Setup{}, fmt.Errorf("auth: generate credential id: %w", err)
	}
	record.ID = id
	record.IdentityID = identity.ID
	record.Method = method
	if record.CreatedAt.IsZero() {
		record.CreatedAt = a.now().UTC()
	}
	if err := a.store.SaveCredential(ctx, record); err != nil {
		return Identity{}, Setup{}, err
	}
	return identity, setup, nil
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
	} else {
		id, idErr := newID("cred_")
		if idErr != nil {
			return Setup{}, fmt.Errorf("auth: generate credential id: %w", idErr)
		}
		record.ID = id
	}
	record.IdentityID = identityID
	record.Method = method
	if record.CreatedAt.IsZero() {
		record.CreatedAt = a.now().UTC()
	}
	if err := a.store.SaveCredential(ctx, record); err != nil {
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
	record, err = credential.Confirm(ctx, identity, record, proof)
	if err != nil {
		return err
	}
	return a.store.SaveCredential(ctx, record)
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
	if err := Allow(ctx, a.limiter, "verification:start:"+string(method)+":"+normalized); err != nil {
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
	record.ID = id
	record.ChallengeKey = ChallengeKey(key)
	record.Kind = a.kind
	record.Identifier = normalized
	record.Method = method
	record.Purpose = purpose
	record.Attempts = 0
	record.CreatedAt = a.now().UTC()
	record.UsedAt = nil
	if err := a.store.SaveVerification(ctx, record); err != nil {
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
	now := a.now().UTC()
	if record.Expired(now) {
		_ = a.store.DeleteVerification(ctx, record.ID)
		return Result{}, ErrInvalidToken
	}
	if record.Attempts >= a.maxVerificationAttempts {
		_ = a.store.DeleteVerification(ctx, record.ID)
		return Result{}, ErrInvalidCode
	}
	verification, ok := a.verifications[record.Method]
	if !ok {
		return Result{}, ErrUnsupportedMethod
	}
	if !slices.Contains(verification.Purposes(), record.Purpose) {
		return Result{}, ErrUnsupportedPurpose
	}
	if err := Allow(ctx, a.limiter, "verification:complete:"+string(record.Method)+":"+record.Identifier); err != nil {
		return Result{}, err
	}
	matched, err := verification.Verify(ctx, record, proof)
	if err != nil {
		return Result{}, err
	}
	if !matched {
		if record.Attempts+1 >= a.maxVerificationAttempts {
			_ = a.store.DeleteVerification(ctx, record.ID)
		} else if err := a.store.IncrementVerificationAttempts(ctx, record.ID); err != nil && !errors.Is(err, ErrNotFound) {
			return Result{}, err
		}
		return Result{}, ErrInvalidCode
	}
	record.UsedAt = &now
	if err := a.store.SaveVerification(ctx, record); err != nil {
		return Result{}, err
	}
	var identity Identity
	switch record.Purpose {
	case PurposeLogin:
		identity, err = a.getOrCreateVerified(ctx, record.Identifier)
		if err != nil {
			return Result{}, err
		}
	case PurposeVerifyIdentifier, PurposeResetPassword:
		identity, err = a.store.GetIdentityByIdentifier(ctx, a.kind, record.Identifier)
		if errors.Is(err, ErrNotFound) {
			return Result{}, ErrInvalidToken
		}
		if err != nil {
			return Result{}, err
		}
		if !identity.Active() {
			return Result{}, ErrIdentitySuspended
		}
		identity, err = a.markVerified(ctx, identity)
		if err != nil {
			return Result{}, err
		}
	default:
		return Result{}, ErrUnsupportedPurpose
	}
	if !identity.Active() {
		return Result{}, ErrIdentitySuspended
	}
	if record.Purpose == PurposeResetPassword {
		if err := a.RevokeAllSessions(ctx, identity.ID); err != nil {
			return Result{}, err
		}
	}
	return Result{
		Identity: identity,
		AMR:      AMR{record.Method},
	}, nil
}

// StepUpSession verifies a credential and adds it to an existing session.
func (a *Auth) StepUpSession(ctx context.Context, bearer string, method Method, proof string) (Session, error) {
	identity, session, err := a.VerifySession(ctx, bearer)
	if err != nil {
		return Session{}, err
	}
	if err := Allow(ctx, a.limiter, "stepup:"+string(method)+":"+identity.ID); err != nil {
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
	if err := a.store.UpdateSessionAMR(ctx, session.ID, merged); err != nil {
		if errors.Is(err, ErrNotFound) {
			return Session{}, ErrSessionNotFound
		}
		return Session{}, err
	}
	session.AMR = merged
	return session, nil
}

// IssueSession creates a session for an identity obtained from this package.
func (a *Auth) IssueSession(ctx context.Context, identity Identity, amr AMR, ttl time.Duration) (string, Session, error) {
	if identity.ID == "" {
		return "", Session{}, ErrNotFound
	}
	if !identity.Active() {
		return "", Session{}, ErrIdentitySuspended
	}
	if ttl <= 0 {
		ttl = a.sessionTTL
	}
	bearer, err := NewToken()
	if err != nil {
		return "", Session{}, fmt.Errorf("auth: generate session token: %w", err)
	}
	id, err := newID("ses_")
	if err != nil {
		return "", Session{}, fmt.Errorf("auth: generate session id: %w", err)
	}
	now := a.now().UTC()
	session := Session{
		ID:         id,
		IdentityID: identity.ID,
		AMR:        amr.Merge(),
		CreatedAt:  now,
		ExpiresAt:  now.Add(ttl),
	}
	if err := a.store.CreateSession(ctx, session, HashToken(bearer)); err != nil {
		return "", Session{}, err
	}
	return bearer, session, nil
}

func (a *Auth) VerifySession(ctx context.Context, bearer string) (Identity, Session, error) {
	if bearer == "" {
		return Identity{}, Session{}, ErrSessionNotFound
	}
	tokenHash := HashToken(bearer)
	session, err := a.store.GetSessionByTokenHash(ctx, tokenHash)
	if errors.Is(err, ErrNotFound) {
		return Identity{}, Session{}, ErrSessionNotFound
	}
	if err != nil {
		return Identity{}, Session{}, err
	}
	now := a.now().UTC()
	if session.Expired(now) {
		_ = a.store.DeleteSessionByTokenHash(ctx, tokenHash)
		return Identity{}, Session{}, ErrSessionExpired
	}
	identity, err := a.store.GetIdentityByID(ctx, session.IdentityID)
	if errors.Is(err, ErrNotFound) {
		return Identity{}, Session{}, ErrSessionNotFound
	}
	if err != nil {
		return Identity{}, Session{}, err
	}
	if !identity.Active() {
		return Identity{}, Session{}, ErrIdentitySuspended
	}
	return identity, session, nil
}

func (a *Auth) RevokeSession(ctx context.Context, bearer string) error {
	if bearer == "" {
		return nil
	}
	return a.store.DeleteSessionByTokenHash(ctx, HashToken(bearer))
}

func (a *Auth) RevokeAllSessions(ctx context.Context, identityID string) error {
	if identityID == "" {
		return ErrNotFound
	}
	return a.store.DeleteSessionsByIdentity(ctx, identityID)
}
