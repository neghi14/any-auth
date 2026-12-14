// Package password implements the password credential.
package password

import (
	"context"
	"errors"
	"fmt"

	"github.com/alexedwards/argon2id"

	"github.com/neghi14/any-auth"
)

type Option func(*Credential) error

func WithPolicy(policy Policy) Option {
	return func(c *Credential) error {
		c.policy = policy
		return nil
	}
}

type Credential struct {
	policy Policy
}

func New(opts ...Option) (*Credential, error) {
	c := &Credential{policy: DefaultPolicy()}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(c); err != nil {
			return nil, err
		}
	}
	if c.policy.MinLength <= 0 {
		c.policy = DefaultPolicy()
	}
	if c.policy.MaxLength <= 0 {
		c.policy.MaxLength = 128
	}
	return c, nil
}

func (c *Credential) Method() auth.Method {
	return auth.MethodPassword
}

func (c *Credential) Enroll(_ context.Context, _ auth.Identity, input string) (auth.CredentialRecord, auth.Setup, error) {
	if err := c.policy.Validate(input); err != nil {
		return auth.CredentialRecord{}, auth.Setup{}, err
	}
	hash, err := argon2id.CreateHash(input, argon2id.DefaultParams)
	if err != nil {
		return auth.CredentialRecord{}, auth.Setup{}, fmt.Errorf("password: hash: %w", err)
	}
	return auth.CredentialRecord{
		Method:    auth.MethodPassword,
		Secret:    hash,
		Confirmed: true,
	}, auth.Setup{}, nil
}

func (c *Credential) Confirm(_ context.Context, _ auth.Identity, record auth.CredentialRecord, _ string) (auth.CredentialRecord, error) {
	if record.Secret == "" {
		return auth.CredentialRecord{}, errors.New("password: credential is empty")
	}
	record.Confirmed = true
	return record, nil
}

func (c *Credential) Verify(_ context.Context, _ auth.Identity, record auth.CredentialRecord, proof string) (auth.CredentialRecord, bool, error) {
	if !record.Confirmed || record.Secret == "" {
		return record, false, nil
	}
	match, err := argon2id.ComparePasswordAndHash(proof, record.Secret)
	if err != nil {
		return record, false, fmt.Errorf("password: compare: %w", err)
	}
	return record, match, nil
}
