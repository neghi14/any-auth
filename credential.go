package auth

import (
	"context"
	"time"
)

// CredentialRecord is a stored, local proof for an identity.
type CredentialRecord struct {
	ID         string
	IdentityID string
	Method     Method
	Secret     string
	Metadata   map[string]string
	Confirmed  bool
	CreatedAt  time.Time
	Version    uint64
}

// ReplayProtectedCredential is implemented by credentials whose successful
// verification must atomically consume mutable replay state. The core requires
// an AtomicCredentialStore before such a credential can verify or confirm.
type ReplayProtectedCredential interface {
	ReplayProtected()
}

// Setup is returned when a credential needs to be shown to the user, such as a
// TOTP secret/URL or a newly generated API key.
type Setup struct {
	Secret string
	URL    string
}

// Credential is a local authentication strategy: password, TOTP, API key.
// Implementations do not own storage; the auth core persists records.
type Credential interface {
	Method() Method
	Enroll(ctx context.Context, identity Identity, input string) (CredentialRecord, Setup, error)
	Confirm(ctx context.Context, identity Identity, record CredentialRecord, proof string) (CredentialRecord, error)
	Verify(ctx context.Context, identity Identity, record CredentialRecord, proof string) (CredentialRecord, bool, error)
}

// SecretLookup is implemented by credentials that can derive their stored
// lookup secret from a presented proof, such as deterministic API-key hashes.
// Credentials with salted hashes do not implement this.
type SecretLookup interface {
	Lookup(proof string) (string, error)
}
