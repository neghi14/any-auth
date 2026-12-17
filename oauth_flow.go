package auth

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
)

const oauthStateTTL = 10 * time.Minute

// StartOAuth stores opaque server-side state and returns the provider URL.
func (a *Auth) StartOAuth(ctx context.Context, provider, redirectURI string) (state, url string, err error) {
	return a.beginOAuth(ctx, provider, redirectURI, "", OAuthStateLogin)
}

// StartOAuthLink begins an authenticated flow that adds a provider link to the
// caller's current identity.
func (a *Auth) StartOAuthLink(ctx context.Context, bearer, provider, redirectURI string) (state, url string, err error) {
	if !a.oauthPolicy.AllowExplicitLinking {
		return "", "", ErrAccountLinkingRequired
	}
	identity, _, err := a.VerifySession(ctx, bearer)
	if err != nil {
		return "", "", err
	}
	return a.beginOAuth(ctx, provider, redirectURI, identity.ID, OAuthStateLink)
}

// StartOAuthLinkForAudience is the audience-aware form of StartOAuthLink.
func (a *Auth) StartOAuthLinkForAudience(ctx context.Context, bearer string, expected Audience, provider, redirectURI string) (state, url string, err error) {
	if !a.oauthPolicy.AllowExplicitLinking {
		return "", "", ErrAccountLinkingRequired
	}
	identity, _, err := a.VerifySessionForAudience(ctx, bearer, expected)
	if err != nil {
		return "", "", err
	}
	return a.beginOAuth(ctx, provider, redirectURI, identity.ID, OAuthStateLink)
}

func (a *Auth) beginOAuth(ctx context.Context, providerName, redirectURI, identityID string, purpose OAuthStatePurpose) (state, url string, err error) {
	provider, ok := a.oauth[providerName]
	if !ok {
		return "", "", ErrUnsupportedMethod
	}
	if err := a.allow(ctx, OperationOAuthStart, providerName); err != nil {
		return "", "", err
	}
	store, ok := a.store.(OAuthStateStore)
	if !ok {
		return "", "", ErrUnsupportedCapability
	}
	state, err = NewToken()
	if err != nil {
		return "", "", fmt.Errorf("auth: generate oauth state: %w", err)
	}
	now := a.now().UTC()
	record := OAuthStateRecord{
		StateHash:   HashToken(state),
		Provider:    providerName,
		RedirectURI: redirectURI,
		Purpose:     purpose,
		IdentityID:  identityID,
		CreatedAt:   now,
		ExpiresAt:   now.Add(oauthStateTTL),
	}
	if pkce, ok := provider.(OAuthPKCE); ok {
		verifier, verifierErr := NewToken()
		if verifierErr != nil {
			return "", "", fmt.Errorf("auth: generate pkce verifier: %w", verifierErr)
		}
		sum := sha256.Sum256([]byte(verifier))
		challenge := base64.RawURLEncoding.EncodeToString(sum[:])
		sealed, sealErr := a.sealOAuthVerifier(verifier, record)
		if sealErr != nil {
			return "", "", sealErr
		}
		record.PKCEVerifier = sealed
		url, err = pkce.AuthorizeURLWithPKCE(ctx, state, redirectURI, challenge, "S256")
	} else {
		url, err = provider.AuthorizeURL(ctx, state, redirectURI)
	}
	if err != nil {
		return "", "", err
	}
	if err := store.SaveOAuthState(ctx, record); err != nil {
		if errors.Is(err, ErrConflict) {
			return "", "", ErrOAuthState
		}
		return "", "", err
	}
	return state, url, nil
}

// CompleteOAuth consumes state, exchanges the code, and logs in or creates an
// identity according to the configured linking policy.
func (a *Auth) CompleteOAuth(ctx context.Context, provider, state, code, redirectURI string) (Result, error) {
	if err := a.allow(ctx, OperationOAuthComplete, provider); err != nil {
		return Result{}, err
	}
	return a.completeOAuth(ctx, provider, state, code, redirectURI)
}

func (a *Auth) completeOAuth(ctx context.Context, providerName, state, code, redirectURI string) (Result, error) {
	external, err := a.exchangeOAuthState(ctx, providerName, state, code, redirectURI, OAuthStateLogin, "")
	if err != nil {
		return Result{}, err
	}
	method := Method("oauth:" + providerName)
	link, err := a.store.GetCredentialBySecret(ctx, method, external.Subject)
	if err == nil {
		return a.oauthLogin(ctx, method, link)
	}
	if !errors.Is(err, ErrNotFound) {
		return Result{}, err
	}
	if !a.oauthPolicy.AllowSignup {
		return Result{}, ErrAccountLinkingRequired
	}
	if a.oauthPolicy.RequireVerified && !external.Verified {
		return Result{}, ErrInvalidCredentials
	}
	normalized, err := a.normalize(external.Identifier)
	if err != nil {
		return Result{}, err
	}
	_, err = a.store.GetIdentityByIdentifier(ctx, a.kind, normalized)
	if err == nil {
		// Automatic linking is never performed: the caller must authenticate
		// and use the explicit linking flow.
		return Result{}, ErrAccountLinkingRequired
	}
	if !errors.Is(err, ErrNotFound) {
		return Result{}, err
	}
	now := a.now().UTC()
	id, err := newID("id_")
	if err != nil {
		return Result{}, fmt.Errorf("auth: generate identity id: %w", err)
	}
	linkID, err := newID("cred_")
	if err != nil {
		return Result{}, fmt.Errorf("auth: generate oauth link id: %w", err)
	}
	identity := a.identityWithID(id, normalized, external.Verified)
	link = CredentialRecord{
		ID:         linkID,
		IdentityID: identity.ID,
		Method:     method,
		Secret:     external.Subject,
		Confirmed:  true,
		CreatedAt:  now,
	}
	tx, ok := a.store.(Transactor)
	if !ok {
		return Result{}, ErrUnsupportedCapability
	}
	err = tx.WithTx(ctx, func(store Store) error {
		if err := a.createIdentityIn(ctx, store, identity); err != nil {
			return err
		}
		return a.createCredentialIn(ctx, store, link)
	})
	if errors.Is(err, ErrIdentifierTaken) {
		return Result{}, ErrAccountLinkingRequired
	}
	if errors.Is(err, ErrConflict) {
		existing, getErr := a.store.GetCredentialBySecret(ctx, method, external.Subject)
		if getErr == nil {
			return a.oauthLogin(ctx, method, existing)
		}
		return Result{}, ErrConflict
	}
	if err != nil {
		return Result{}, err
	}
	return Result{Identity: identity, AMR: AMR{method}}, nil
}

// CompleteOAuthLink finishes an authenticated linking flow.
func (a *Auth) CompleteOAuthLink(ctx context.Context, bearer, provider, state, code, redirectURI string) (Result, error) {
	if !a.oauthPolicy.AllowExplicitLinking {
		return Result{}, ErrAccountLinkingRequired
	}
	identity, _, err := a.VerifySession(ctx, bearer)
	if err != nil {
		return Result{}, err
	}
	return a.completeOAuthLink(ctx, identity, provider, state, code, redirectURI)
}

// CompleteOAuthLinkForAudience is the audience-aware form of CompleteOAuthLink.
func (a *Auth) CompleteOAuthLinkForAudience(ctx context.Context, bearer string, expected Audience, provider, state, code, redirectURI string) (Result, error) {
	if !a.oauthPolicy.AllowExplicitLinking {
		return Result{}, ErrAccountLinkingRequired
	}
	identity, _, err := a.VerifySessionForAudience(ctx, bearer, expected)
	if err != nil {
		return Result{}, err
	}
	return a.completeOAuthLink(ctx, identity, provider, state, code, redirectURI)
}

func (a *Auth) completeOAuthLink(ctx context.Context, identity Identity, providerName, state, code, redirectURI string) (Result, error) {
	if err := a.allow(ctx, OperationOAuthComplete, providerName); err != nil {
		return Result{}, err
	}
	external, err := a.exchangeOAuthState(ctx, providerName, state, code, redirectURI, OAuthStateLink, identity.ID)
	if err != nil {
		return Result{}, err
	}
	if a.oauthPolicy.RequireVerified && !external.Verified {
		return Result{}, ErrInvalidCredentials
	}
	method := Method("oauth:" + providerName)
	result := Result{Identity: identity, AMR: AMR{method}}
	existing, err := a.store.GetCredentialBySecret(ctx, method, external.Subject)
	if err == nil {
		if existing.IdentityID != identity.ID {
			return Result{}, ErrOAuthAccountLinked
		}
		return result, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return Result{}, err
	}
	link := CredentialRecord{
		IdentityID: identity.ID,
		Method:     method,
		Secret:     external.Subject,
		Confirmed:  true,
		CreatedAt:  a.now().UTC(),
	}
	// A store allows one link per identity and provider, so re-linking to a
	// different external subject updates the existing record in place.
	if current, getErr := a.store.GetCredential(ctx, identity.ID, method); getErr == nil {
		link.ID = current.ID
	} else if !errors.Is(getErr, ErrNotFound) {
		return Result{}, getErr
	}
	if err := a.createCredentialIn(ctx, a.store, link); err != nil {
		if errors.Is(err, ErrConflict) {
			current, getErr := a.store.GetCredentialBySecret(ctx, method, external.Subject)
			if getErr == nil {
				if current.IdentityID != identity.ID {
					return Result{}, ErrOAuthAccountLinked
				}
				return result, nil
			}
			return Result{}, ErrConflict
		}
		return Result{}, err
	}
	return result, nil
}

// exchangeOAuthState atomically consumes the state and exchanges the code. It
// enforces the provider, redirect, purpose and identity bindings on the state.
func (a *Auth) exchangeOAuthState(ctx context.Context, providerName, state, code, redirectURI string, purpose OAuthStatePurpose, identityID string) (OAuthIdentity, error) {
	provider, ok := a.oauth[providerName]
	if !ok {
		return OAuthIdentity{}, ErrUnsupportedMethod
	}
	store, ok := a.store.(OAuthStateStore)
	if !ok {
		return OAuthIdentity{}, ErrUnsupportedCapability
	}
	if state == "" {
		return OAuthIdentity{}, ErrOAuthState
	}
	record, err := store.ConsumeOAuthState(ctx, HashToken(state), providerName, redirectURI, purpose, identityID, a.now().UTC())
	if err != nil {
		if purpose == OAuthStateLink {
			return OAuthIdentity{}, fmt.Errorf("%w: %w", ErrInvalidLinkState, ErrOAuthState)
		}
		return OAuthIdentity{}, ErrOAuthState
	}
	var external OAuthIdentity
	if pkce, ok := provider.(OAuthPKCE); ok {
		verifier, openErr := a.openOAuthVerifier(record.PKCEVerifier, record)
		if openErr != nil {
			return OAuthIdentity{}, openErr
		}
		external, err = pkce.ExchangeWithPKCE(ctx, code, redirectURI, verifier)
	} else {
		external, err = provider.Exchange(ctx, code, redirectURI)
	}
	if err != nil {
		return OAuthIdentity{}, err
	}
	if external.Provider != "" && external.Provider != providerName {
		return OAuthIdentity{}, ErrOAuthState
	}
	if external.Subject == "" {
		return OAuthIdentity{}, ErrOAuthState
	}
	if external.Kind != a.kind {
		return OAuthIdentity{}, ErrInvalidKind
	}
	return external, nil
}

func (a *Auth) oauthVerifierKey() [32]byte {
	label := append([]byte("any-auth/oauth/pkce/v1\x00"), a.oauthStateKey...)
	return sha256.Sum256(label)
}

func oauthStateAAD(record OAuthStateRecord) []byte {
	return []byte(strings.Join([]string{
		record.StateHash,
		record.Provider,
		record.RedirectURI,
		string(record.Purpose),
		record.IdentityID,
	}, "\x00"))
}

func (a *Auth) sealOAuthVerifier(verifier string, record OAuthStateRecord) (string, error) {
	key := a.oauthVerifierKey()
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", fmt.Errorf("auth: oauth verifier cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("auth: oauth verifier gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("auth: oauth verifier nonce: %w", err)
	}
	sealed := gcm.Seal(nonce, nonce, []byte(verifier), oauthStateAAD(record))
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (a *Auth) openOAuthVerifier(sealed string, record OAuthStateRecord) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil {
		return "", ErrOAuthState
	}
	key := a.oauthVerifierKey()
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", ErrOAuthState
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", ErrOAuthState
	}
	if len(raw) < gcm.NonceSize() {
		return "", ErrOAuthState
	}
	verifier, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], oauthStateAAD(record))
	if err != nil {
		return "", ErrOAuthState
	}
	return string(verifier), nil
}

func (a *Auth) oauthLogin(ctx context.Context, method Method, link CredentialRecord) (Result, error) {
	if !link.Confirmed || link.Method != method || link.Secret == "" {
		return Result{}, ErrInvalidCredentials
	}
	identity, err := a.store.GetIdentityByID(ctx, link.IdentityID)
	if errors.Is(err, ErrNotFound) {
		return Result{}, ErrInvalidCredentials
	}
	if err != nil {
		return Result{}, err
	}
	if !identity.Active() {
		return Result{}, ErrIdentitySuspended
	}
	return Result{Identity: identity, AMR: AMR{method}}, nil
}
