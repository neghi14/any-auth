package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

type oauthState struct {
	Provider    string `json:"provider"`
	RedirectURI string `json:"redirect_uri"`
	ExpiresAt   int64  `json:"expires_at"`
}

func (a *Auth) StartOAuth(ctx context.Context, provider, redirectURI string) (state, url string, err error) {
	oauthProvider, ok := a.oauth[provider]
	if !ok {
		return "", "", ErrUnsupportedMethod
	}
	state, err = a.signOAuthState(oauthState{
		Provider:    provider,
		RedirectURI: redirectURI,
		ExpiresAt:   a.now().UTC().Add(10 * time.Minute).Unix(),
	})
	if err != nil {
		return "", "", err
	}
	url, err = oauthProvider.AuthorizeURL(ctx, state, redirectURI)
	if err != nil {
		return "", "", err
	}
	return state, url, nil
}

func (a *Auth) CompleteOAuth(ctx context.Context, provider, state, code, redirectURI string) (Result, error) {
	oauthProvider, ok := a.oauth[provider]
	if !ok {
		return Result{}, ErrUnsupportedMethod
	}
	claims, err := a.verifyOAuthState(state)
	if err != nil {
		return Result{}, err
	}
	if claims.Provider != provider || claims.RedirectURI != redirectURI {
		return Result{}, ErrOAuthState
	}
	external, err := oauthProvider.Exchange(ctx, code, redirectURI)
	if err != nil {
		return Result{}, err
	}
	if external.Provider != "" && external.Provider != provider {
		return Result{}, ErrOAuthState
	}
	if external.Subject == "" {
		return Result{}, ErrOAuthState
	}
	if external.Kind != a.kind {
		return Result{}, ErrInvalidKind
	}
	method := Method("oauth:" + provider)
	link, err := a.store.GetCredentialBySecret(ctx, method, external.Subject)
	if err == nil {
		return a.oauthLogin(ctx, method, link)
	}
	if !errors.Is(err, ErrNotFound) {
		return Result{}, err
	}
	if !external.Verified {
		return Result{}, ErrInvalidCredentials
	}
	normalized, err := a.normalize(external.Identifier)
	if err != nil {
		return Result{}, err
	}
	identity, err := a.store.GetIdentityByIdentifier(ctx, a.kind, normalized)
	if errors.Is(err, ErrNotFound) {
		identity, err = a.createIdentity(ctx, normalized, true)
		if errors.Is(err, ErrIdentifierTaken) {
			identity, err = a.store.GetIdentityByIdentifier(ctx, a.kind, normalized)
		}
	}
	if err != nil {
		return Result{}, err
	}
	if !identity.Active() {
		return Result{}, ErrIdentitySuspended
	}
	if !identity.Verified {
		identity, err = a.markVerified(ctx, identity)
		if err != nil {
			return Result{}, err
		}
	}
	id, err := newID("cred_")
	if err != nil {
		return Result{}, fmt.Errorf("auth: generate oauth link id: %w", err)
	}
	link = CredentialRecord{
		ID:         id,
		IdentityID: identity.ID,
		Method:     method,
		Secret:     external.Subject,
		Confirmed:  true,
		CreatedAt:  a.now().UTC(),
	}
	if err := a.store.SaveCredential(ctx, link); err != nil {
		if errors.Is(err, ErrConflict) {
			existing, getErr := a.store.GetCredentialBySecret(ctx, method, external.Subject)
			if getErr == nil {
				return a.oauthLogin(ctx, method, existing)
			}
		}
		return Result{}, err
	}
	return Result{Identity: identity, AMR: AMR{method}}, nil
}

func (a *Auth) oauthLogin(ctx context.Context, method Method, link CredentialRecord) (Result, error) {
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
	identity, err = a.markVerified(ctx, identity)
	if err != nil {
		return Result{}, err
	}
	return Result{Identity: identity, AMR: AMR{method}}, nil
}

func (a *Auth) signOAuthState(state oauthState) (string, error) {
	payload, err := json.Marshal(state)
	if err != nil {
		return "", fmt.Errorf("auth: encode oauth state: %w", err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, a.oauthStateKey)
	_, _ = mac.Write([]byte(encoded))
	signature := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return encoded + "." + signature, nil
}

func (a *Auth) verifyOAuthState(raw string) (oauthState, error) {
	var state oauthState
	idx := strings.LastIndexByte(raw, '.')
	if idx <= 0 || idx == len(raw)-1 {
		return state, ErrOAuthState
	}
	payload, signature := raw[:idx], raw[idx+1:]
	mac := hmac.New(sha256.New, a.oauthStateKey)
	_, _ = mac.Write([]byte(payload))
	expected := mac.Sum(nil)
	actual, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil || !hmac.Equal(expected, actual) {
		return state, ErrOAuthState
	}
	decoded, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return state, ErrOAuthState
	}
	if err := json.Unmarshal(decoded, &state); err != nil {
		return state, ErrOAuthState
	}
	if !a.now().UTC().Before(time.Unix(state.ExpiresAt, 0)) {
		return oauthState{}, ErrOAuthState
	}
	return state, nil
}
