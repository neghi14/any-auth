// Package memstore is an in-memory auth.Store for tests and local development.
package memstore

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/neghi14/any-auth"
)

var _ auth.Store = (*Store)(nil)

type Store struct {
	mu sync.RWMutex

	identities    map[string]auth.Identity
	identityIndex map[string]string

	credentials       map[string]auth.CredentialRecord
	credentialIndex   map[string]string
	credentialSecrets map[string]string

	verifications map[string]auth.VerificationRecord
	challengeKeys map[auth.ChallengeKey]string

	sessions         map[string]auth.Session
	sessionIDs       map[string]string
	identitySessions map[string]map[string]struct{}
}

func New() *Store {
	return &Store{
		identities:        make(map[string]auth.Identity),
		identityIndex:     make(map[string]string),
		credentials:       make(map[string]auth.CredentialRecord),
		credentialIndex:   make(map[string]string),
		credentialSecrets: make(map[string]string),
		verifications:     make(map[string]auth.VerificationRecord),
		challengeKeys:     make(map[auth.ChallengeKey]string),
		sessions:          make(map[string]auth.Session),
		sessionIDs:        make(map[string]string),
		identitySessions:  make(map[string]map[string]struct{}),
	}
}

func indexKey(parts ...string) string {
	return strings.Join(parts, "\x00")
}

func cloneCredential(record auth.CredentialRecord) auth.CredentialRecord {
	if record.Metadata != nil {
		metadata := make(map[string]string, len(record.Metadata))
		for key, value := range record.Metadata {
			metadata[key] = value
		}
		record.Metadata = metadata
	}
	return record
}

func cloneSession(session auth.Session) auth.Session {
	session.AMR = append(auth.AMR(nil), session.AMR...)
	return session
}

func (s *Store) CreateIdentity(_ context.Context, identity auth.Identity) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := indexKey(string(identity.Kind), identity.Identifier)
	if _, exists := s.identityIndex[key]; exists {
		return auth.ErrIdentifierTaken
	}
	if _, exists := s.identities[identity.ID]; exists {
		return fmt.Errorf("memstore: identity %q already exists", identity.ID)
	}
	s.identities[identity.ID] = identity
	s.identityIndex[key] = identity.ID
	return nil
}

func (s *Store) GetIdentityByID(_ context.Context, id string) (auth.Identity, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	identity, ok := s.identities[id]
	if !ok {
		return auth.Identity{}, auth.ErrNotFound
	}
	return identity, nil
}

func (s *Store) GetIdentityByIdentifier(_ context.Context, kind auth.Kind, identifier string) (auth.Identity, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.identityIndex[indexKey(string(kind), identifier)]
	if !ok {
		return auth.Identity{}, auth.ErrNotFound
	}
	identity, ok := s.identities[id]
	if !ok {
		return auth.Identity{}, auth.ErrNotFound
	}
	return identity, nil
}

func (s *Store) SetIdentityVerified(_ context.Context, id string, verified bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	identity, ok := s.identities[id]
	if !ok {
		return auth.ErrNotFound
	}
	identity.Verified = verified
	s.identities[id] = identity
	return nil
}

func (s *Store) SetIdentityStatus(_ context.Context, id string, status auth.Status) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	identity, ok := s.identities[id]
	if !ok {
		return auth.ErrNotFound
	}
	identity.Status = status
	s.identities[id] = identity
	return nil
}

func (s *Store) SaveCredential(_ context.Context, record auth.CredentialRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if record.ID == "" {
		return fmt.Errorf("memstore: credential id is required")
	}
	identityKey := indexKey(record.IdentityID, string(record.Method))
	if id, ok := s.credentialIndex[identityKey]; ok && id != record.ID {
		return auth.ErrConflict
	}
	secretKey := indexKey(string(record.Method), record.Secret)
	if id, ok := s.credentialSecrets[secretKey]; ok && id != record.ID {
		return auth.ErrConflict
	}
	if existing, ok := s.credentials[record.ID]; ok {
		oldIdentityKey := indexKey(existing.IdentityID, string(existing.Method))
		if oldIdentityKey != identityKey {
			delete(s.credentialIndex, oldIdentityKey)
		}
		oldSecretKey := indexKey(string(existing.Method), existing.Secret)
		if oldSecretKey != secretKey {
			delete(s.credentialSecrets, oldSecretKey)
		}
	}
	record = cloneCredential(record)
	s.credentials[record.ID] = record
	s.credentialIndex[identityKey] = record.ID
	s.credentialSecrets[secretKey] = record.ID
	return nil
}

func (s *Store) GetCredential(_ context.Context, identityID string, method auth.Method) (auth.CredentialRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.credentialIndex[indexKey(identityID, string(method))]
	if !ok {
		return auth.CredentialRecord{}, auth.ErrNotFound
	}
	record, ok := s.credentials[id]
	if !ok {
		return auth.CredentialRecord{}, auth.ErrNotFound
	}
	return cloneCredential(record), nil
}

func (s *Store) GetCredentialBySecret(_ context.Context, method auth.Method, secret string) (auth.CredentialRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.credentialSecrets[indexKey(string(method), secret)]
	if !ok {
		return auth.CredentialRecord{}, auth.ErrNotFound
	}
	record, ok := s.credentials[id]
	if !ok {
		return auth.CredentialRecord{}, auth.ErrNotFound
	}
	return cloneCredential(record), nil
}

func (s *Store) DeleteCredential(_ context.Context, identityID string, method auth.Method) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.credentialIndex[indexKey(identityID, string(method))]
	if !ok {
		return nil
	}
	record := s.credentials[id]
	delete(s.credentials, id)
	delete(s.credentialIndex, indexKey(record.IdentityID, string(record.Method)))
	delete(s.credentialSecrets, indexKey(string(record.Method), record.Secret))
	return nil
}

func cloneVerification(verification auth.VerificationRecord) auth.VerificationRecord {
	if verification.UsedAt != nil {
		usedAt := *verification.UsedAt
		verification.UsedAt = &usedAt
	}
	return verification
}

func (s *Store) SaveVerification(_ context.Context, verification auth.VerificationRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if verification.ID == "" {
		return fmt.Errorf("memstore: verification id is required")
	}
	if verification.ChallengeKey == "" {
		return fmt.Errorf("memstore: verification challenge key is required")
	}
	if id, ok := s.challengeKeys[verification.ChallengeKey]; ok && id != verification.ID {
		return auth.ErrConflict
	}
	if existing, ok := s.verifications[verification.ID]; ok && existing.ChallengeKey != verification.ChallengeKey {
		delete(s.challengeKeys, existing.ChallengeKey)
	}
	s.verifications[verification.ID] = cloneVerification(verification)
	s.challengeKeys[verification.ChallengeKey] = verification.ID
	return nil
}

func (s *Store) GetVerificationByChallenge(_ context.Context, challenge auth.ChallengeKey) (auth.VerificationRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.challengeKeys[challenge]
	if !ok {
		return auth.VerificationRecord{}, auth.ErrNotFound
	}
	verification, ok := s.verifications[id]
	if !ok {
		return auth.VerificationRecord{}, auth.ErrNotFound
	}
	return cloneVerification(verification), nil
}

func (s *Store) IncrementVerificationAttempts(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	verification, ok := s.verifications[id]
	if !ok {
		return auth.ErrNotFound
	}
	verification.Attempts++
	s.verifications[id] = verification
	return nil
}

func (s *Store) DeleteVerification(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	verification, ok := s.verifications[id]
	if !ok {
		return nil
	}
	delete(s.verifications, id)
	delete(s.challengeKeys, verification.ChallengeKey)
	return nil
}

func (s *Store) CreateSession(_ context.Context, session auth.Session, tokenHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sessions[tokenHash]; ok {
		return auth.ErrConflict
	}
	s.sessions[tokenHash] = cloneSession(session)
	s.sessionIDs[session.ID] = tokenHash
	if s.identitySessions[session.IdentityID] == nil {
		s.identitySessions[session.IdentityID] = make(map[string]struct{})
	}
	s.identitySessions[session.IdentityID][tokenHash] = struct{}{}
	return nil
}

func (s *Store) GetSessionByTokenHash(_ context.Context, tokenHash string) (auth.Session, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	session, ok := s.sessions[tokenHash]
	if !ok {
		return auth.Session{}, auth.ErrNotFound
	}
	return cloneSession(session), nil
}

func (s *Store) UpdateSessionAMR(_ context.Context, sessionID string, amr auth.AMR) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tokenHash, ok := s.sessionIDs[sessionID]
	if !ok {
		return auth.ErrNotFound
	}
	session := s.sessions[tokenHash]
	session.AMR = append(auth.AMR(nil), amr...)
	s.sessions[tokenHash] = session
	return nil
}

func (s *Store) DeleteSessionByTokenHash(_ context.Context, tokenHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.sessions[tokenHash]
	if !ok {
		return nil
	}
	delete(s.sessions, tokenHash)
	delete(s.sessionIDs, session.ID)
	if set := s.identitySessions[session.IdentityID]; set != nil {
		delete(set, tokenHash)
		if len(set) == 0 {
			delete(s.identitySessions, session.IdentityID)
		}
	}
	return nil
}

func (s *Store) DeleteSessionsByIdentity(_ context.Context, identityID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for tokenHash := range s.identitySessions[identityID] {
		if session, ok := s.sessions[tokenHash]; ok {
			delete(s.sessionIDs, session.ID)
			delete(s.sessions, tokenHash)
		}
	}
	delete(s.identitySessions, identityID)
	return nil
}
