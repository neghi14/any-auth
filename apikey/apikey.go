// Package apikey implements a generated API key credential.
package apikey

import (
	"context"
	"crypto/subtle"

	"github.com/neghi14/any-auth"
)

var _ auth.SecretLookup = (*Credential)(nil)

type Credential struct{}

func New() *Credential {
	return &Credential{}
}

func (c *Credential) Method() auth.Method {
	return auth.MethodAPIKey
}

func (c *Credential) Enroll(_ context.Context, _ auth.Identity, _ string) (auth.CredentialRecord, auth.Setup, error) {
	token, err := auth.NewToken()
	if err != nil {
		return auth.CredentialRecord{}, auth.Setup{}, err
	}
	return auth.CredentialRecord{
			Method:    auth.MethodAPIKey,
			Secret:    auth.HashToken(token),
			Confirmed: true,
		},
		auth.Setup{Secret: token},
		nil
}

func (c *Credential) Confirm(_ context.Context, _ auth.Identity, record auth.CredentialRecord, _ string) (auth.CredentialRecord, error) {
	record.Confirmed = true
	return record, nil
}

func (c *Credential) Verify(_ context.Context, _ auth.Identity, record auth.CredentialRecord, proof string) (auth.CredentialRecord, bool, error) {
	if !record.Confirmed || record.Secret == "" {
		return record, false, nil
	}
	want := auth.HashToken(proof)
	return record, subtle.ConstantTimeCompare([]byte(want), []byte(record.Secret)) == 1, nil
}

// Lookup returns the stored value for a presented key. API keys use a
// deterministic hash, so the credential can be found without an identifier.
func (c *Credential) Lookup(proof string) (string, error) {
	return auth.HashToken(proof), nil
}
