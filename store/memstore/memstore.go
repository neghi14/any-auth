// Package memstore is an in-memory auth.Store for tests and local development.
package memstore

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/neghi14/any-auth"
)

var (
	_ auth.Store                 = (*Store)(nil)
	_ auth.Transactor            = (*Store)(nil)
	_ auth.VerificationManager   = (*Store)(nil)
	_ auth.AtomicCredentialStore = (*Store)(nil)
	_ auth.ManagedSessionStore   = (*Store)(nil)
	_ auth.RefreshSessionStore   = (*Store)(nil)
	_ auth.OAuthStateStore       = (*Store)(nil)
)

type Store struct {
	mu sync.RWMutex
	// tx marks a transaction-bound handle: it works on a private snapshot and
	// must not re-lock the mutex already held by WithTx.
	tx bool

	identities    map[string]auth.Identity
	identityIndex map[string]string

	credentials       map[string]auth.CredentialRecord
	credentialIndex   map[string]string
	credentialSecrets map[string]string

	verifications      map[string]auth.VerificationRecord
	challengeKeys      map[auth.ChallengeKey]string
	verificationIssues map[string][]time.Time // target tuple -> issuance timestamps for cooldown/frequency

	sessions         map[string]auth.Session
	sessionIDs       map[string]string
	identitySessions map[string]map[string]struct{}

	refreshTokens  map[string]auth.RefreshSessionRecord // token hash -> record (consumed records are tombstones)
	sessionRefresh map[string]map[string]struct{}       // session ID -> refresh token hashes

	oauthStates   map[string]auth.OAuthStateRecord
	oauthConsumed map[string]struct{}
}

func New() *Store {
	return &Store{
		identities:         make(map[string]auth.Identity),
		identityIndex:      make(map[string]string),
		credentials:        make(map[string]auth.CredentialRecord),
		credentialIndex:    make(map[string]string),
		credentialSecrets:  make(map[string]string),
		verifications:      make(map[string]auth.VerificationRecord),
		challengeKeys:      make(map[auth.ChallengeKey]string),
		verificationIssues: make(map[string][]time.Time),
		sessions:           make(map[string]auth.Session),
		sessionIDs:         make(map[string]string),
		identitySessions:   make(map[string]map[string]struct{}),
		refreshTokens:      make(map[string]auth.RefreshSessionRecord),
		sessionRefresh:     make(map[string]map[string]struct{}),
		oauthStates:        make(map[string]auth.OAuthStateRecord),
		oauthConsumed:      make(map[string]struct{}),
	}
}

// lock/rlock are no-ops on a transaction handle; the outer store already holds
// the write mutex for the whole callback.
func (s *Store) lock() {
	if !s.tx {
		s.mu.Lock()
	}
}

func (s *Store) unlock() {
	if !s.tx {
		s.mu.Unlock()
	}
}

func (s *Store) rlock() {
	if !s.tx {
		s.mu.RLock()
	}
}

func (s *Store) runlock() {
	if !s.tx {
		s.mu.RUnlock()
	}
}

func indexKey(parts ...string) string {
	return strings.Join(parts, "\x00")
}

func identityCopy[T any](value T) T { return value }

func cloneMap[K comparable, V any](src map[K]V, clone func(V) V) map[K]V {
	dst := make(map[K]V, len(src))
	for key, value := range src {
		dst[key] = clone(value)
	}
	return dst
}

func cloneSetMap(src map[string]map[string]struct{}) map[string]map[string]struct{} {
	dst := make(map[string]map[string]struct{}, len(src))
	for key, set := range src {
		copied := make(map[string]struct{}, len(set))
		for value := range set {
			copied[value] = struct{}{}
		}
		dst[key] = copied
	}
	return dst
}

// snapshot makes a deep copy of every state map for a transaction handle.
func (s *Store) snapshot() *Store {
	return &Store{
		tx:                 true,
		identities:         cloneMap[string, auth.Identity](s.identities, identityCopy[auth.Identity]),
		identityIndex:      cloneMap[string, string](s.identityIndex, identityCopy[string]),
		credentials:        cloneMap[string, auth.CredentialRecord](s.credentials, cloneCredential),
		credentialIndex:    cloneMap[string, string](s.credentialIndex, identityCopy[string]),
		credentialSecrets:  cloneMap[string, string](s.credentialSecrets, identityCopy[string]),
		verifications:      cloneMap[string, auth.VerificationRecord](s.verifications, cloneVerification),
		challengeKeys:      cloneMap[auth.ChallengeKey, string](s.challengeKeys, identityCopy[string]),
		verificationIssues: cloneMap[string, []time.Time](s.verificationIssues, cloneTimes),
		sessions:           cloneMap[string, auth.Session](s.sessions, cloneSession),
		sessionIDs:         cloneMap[string, string](s.sessionIDs, identityCopy[string]),
		identitySessions:   cloneSetMap(s.identitySessions),
		refreshTokens:      cloneMap[string, auth.RefreshSessionRecord](s.refreshTokens, cloneRefresh),
		sessionRefresh:     cloneSetMap(s.sessionRefresh),
		oauthStates:        cloneMap[string, auth.OAuthStateRecord](s.oauthStates, identityCopy[auth.OAuthStateRecord]),
		oauthConsumed:      cloneMap[string, struct{}](s.oauthConsumed, identityCopy[struct{}]),
	}
}

// replaceFrom swaps all committed state in from a successful transaction.
func (s *Store) replaceFrom(tx *Store) {
	s.identities = tx.identities
	s.identityIndex = tx.identityIndex
	s.credentials = tx.credentials
	s.credentialIndex = tx.credentialIndex
	s.credentialSecrets = tx.credentialSecrets
	s.verifications = tx.verifications
	s.challengeKeys = tx.challengeKeys
	s.verificationIssues = tx.verificationIssues
	s.sessions = tx.sessions
	s.sessionIDs = tx.sessionIDs
	s.identitySessions = tx.identitySessions
	s.refreshTokens = tx.refreshTokens
	s.sessionRefresh = tx.sessionRefresh
	s.oauthStates = tx.oauthStates
	s.oauthConsumed = tx.oauthConsumed
}

// WithTx runs fn against a deep snapshot and commits it only on success.
func (s *Store) WithTx(_ context.Context, fn func(auth.Store) error) error {
	if s.tx {
		return errors.New("memstore: nested transactions are not supported")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx := s.snapshot()
	if err := fn(tx); err != nil {
		return err
	}
	s.replaceFrom(tx)
	return nil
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

func cloneVerification(verification auth.VerificationRecord) auth.VerificationRecord {
	if verification.UsedAt != nil {
		usedAt := *verification.UsedAt
		verification.UsedAt = &usedAt
	}
	return verification
}

func cloneTimes(values []time.Time) []time.Time {
	return append([]time.Time(nil), values...)
}

func cloneRefresh(record auth.RefreshSessionRecord) auth.RefreshSessionRecord {
	if record.ConsumedAt != nil {
		consumedAt := *record.ConsumedAt
		record.ConsumedAt = &consumedAt
	}
	return record
}

func (s *Store) CreateIdentity(_ context.Context, identity auth.Identity) error {
	s.lock()
	defer s.unlock()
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
	s.rlock()
	defer s.runlock()
	identity, ok := s.identities[id]
	if !ok {
		return auth.Identity{}, auth.ErrNotFound
	}
	return identity, nil
}

func (s *Store) GetIdentityByIdentifier(_ context.Context, kind auth.Kind, identifier string) (auth.Identity, error) {
	s.rlock()
	defer s.runlock()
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
	s.lock()
	defer s.unlock()
	identity, ok := s.identities[id]
	if !ok {
		return auth.ErrNotFound
	}
	identity.Verified = verified
	s.identities[id] = identity
	return nil
}

func (s *Store) SetIdentityStatus(_ context.Context, id string, status auth.Status) error {
	s.lock()
	defer s.unlock()
	identity, ok := s.identities[id]
	if !ok {
		return auth.ErrNotFound
	}
	identity.Status = status
	s.identities[id] = identity
	return nil
}

// saveCredentialLocked upserts a credential with an explicit version while
// enforcing the identity+method and method+secret uniqueness constraints.
func (s *Store) saveCredentialLocked(record auth.CredentialRecord, version uint64) error {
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
	record.Version = version
	record = cloneCredential(record)
	s.credentials[record.ID] = record
	s.credentialIndex[identityKey] = record.ID
	s.credentialSecrets[secretKey] = record.ID
	return nil
}

func (s *Store) SaveCredential(_ context.Context, record auth.CredentialRecord) error {
	s.lock()
	defer s.unlock()
	version := uint64(1)
	if existing, ok := s.credentials[record.ID]; ok {
		version = existing.Version + 1
	}
	return s.saveCredentialLocked(record, version)
}

func (s *Store) CompareAndSwapCredential(_ context.Context, record auth.CredentialRecord, expectedVersion uint64) (auth.CredentialRecord, error) {
	s.lock()
	defer s.unlock()
	existing, ok := s.credentials[record.ID]
	if !ok {
		return auth.CredentialRecord{}, auth.ErrNotFound
	}
	if existing.Version != expectedVersion {
		return auth.CredentialRecord{}, auth.ErrConflict
	}
	if err := s.saveCredentialLocked(record, expectedVersion+1); err != nil {
		return auth.CredentialRecord{}, err
	}
	return cloneCredential(s.credentials[record.ID]), nil
}

func (s *Store) GetCredential(_ context.Context, identityID string, method auth.Method) (auth.CredentialRecord, error) {
	s.rlock()
	defer s.runlock()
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
	s.rlock()
	defer s.runlock()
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
	s.lock()
	defer s.unlock()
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

func verificationTuple(verification auth.VerificationRecord) string {
	return indexKey(string(verification.Kind), verification.Identifier, string(verification.Method), string(verification.Purpose))
}

func (s *Store) deleteVerificationLocked(id string) {
	verification, ok := s.verifications[id]
	if !ok {
		return
	}
	delete(s.verifications, id)
	if s.challengeKeys[verification.ChallengeKey] == id {
		delete(s.challengeKeys, verification.ChallengeKey)
	}
}

func (s *Store) SaveVerification(_ context.Context, verification auth.VerificationRecord) error {
	s.lock()
	defer s.unlock()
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

// IssueVerification applies cooldown, per-window limits and supersession
// atomically before inserting the record.
func (s *Store) IssueVerification(_ context.Context, record auth.VerificationRecord, policy auth.VerificationPolicy, now time.Time) error {
	s.lock()
	defer s.unlock()
	if record.ID == "" {
		return fmt.Errorf("memstore: verification id is required")
	}
	if record.ChallengeKey == "" {
		return fmt.Errorf("memstore: verification challenge key is required")
	}
	tuple := verificationTuple(record)
	history := s.verificationIssues[tuple]
	retention := policy.Window
	if policy.Cooldown > retention {
		retention = policy.Cooldown
	}
	if retention > 0 {
		kept := history[:0]
		for _, issuedAt := range history {
			if now.Sub(issuedAt) < retention {
				kept = append(kept, issuedAt)
			}
		}
		history = kept
	}
	if policy.Cooldown > 0 && len(history) > 0 {
		latest := history[0]
		for _, issuedAt := range history[1:] {
			if issuedAt.After(latest) {
				latest = issuedAt
			}
		}
		if now.Sub(latest) < policy.Cooldown {
			s.verificationIssues[tuple] = history
			return auth.ErrRateLimited
		}
	}
	if policy.MaxPerWindow > 0 {
		cutoff := now.Add(-policy.Window)
		count := 0
		for _, issuedAt := range history {
			if !issuedAt.Before(cutoff) {
				count++
			}
		}
		if count >= policy.MaxPerWindow {
			s.verificationIssues[tuple] = history
			return auth.ErrRateLimited
		}
	}
	if id, ok := s.challengeKeys[record.ChallengeKey]; ok && id != record.ID {
		if retention > 0 {
			s.verificationIssues[tuple] = history
		}
		return auth.ErrConflict
	}
	if policy.Supersede {
		for id, existing := range s.verifications {
			if verificationTuple(existing) == tuple && !existing.Used() {
				s.deleteVerificationLocked(id)
			}
		}
	}
	if existing, ok := s.verifications[record.ID]; ok && existing.ChallengeKey != record.ChallengeKey {
		delete(s.challengeKeys, existing.ChallengeKey)
	}
	s.verifications[record.ID] = cloneVerification(record)
	s.challengeKeys[record.ChallengeKey] = record.ID
	if retention > 0 {
		s.verificationIssues[tuple] = append(history, now)
	}
	return nil
}

// BeginVerificationAttempt reserves one attempt on a live verification.
func (s *Store) BeginVerificationAttempt(_ context.Context, id string, maxAttempts int, now time.Time) (auth.VerificationRecord, error) {
	s.lock()
	defer s.unlock()
	verification, ok := s.verifications[id]
	if !ok {
		return auth.VerificationRecord{}, auth.ErrNotFound
	}
	if verification.Used() {
		return auth.VerificationRecord{}, auth.ErrInvalidToken
	}
	if verification.Expired(now) {
		s.deleteVerificationLocked(id)
		return auth.VerificationRecord{}, auth.ErrInvalidToken
	}
	if verification.Attempts >= maxAttempts {
		// Keep the exhausted record so an attempt that was already reserved can
		// still complete its consume instead of racing with deletion.
		return auth.VerificationRecord{}, auth.ErrInvalidToken
	}
	verification.Attempts++
	s.verifications[id] = cloneVerification(verification)
	return cloneVerification(verification), nil
}

func (s *Store) ConsumeVerification(_ context.Context, id string, now time.Time) error {
	s.lock()
	defer s.unlock()
	verification, ok := s.verifications[id]
	if !ok || verification.Used() {
		return auth.ErrInvalidToken
	}
	if verification.Expired(now) {
		s.deleteVerificationLocked(id)
		return auth.ErrInvalidToken
	}
	usedAt := now
	verification.UsedAt = &usedAt
	s.verifications[id] = cloneVerification(verification)
	return nil
}

func (s *Store) GetVerificationByChallenge(_ context.Context, challenge auth.ChallengeKey) (auth.VerificationRecord, error) {
	s.rlock()
	defer s.runlock()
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
	s.lock()
	defer s.unlock()
	verification, ok := s.verifications[id]
	if !ok {
		return auth.ErrNotFound
	}
	verification.Attempts++
	s.verifications[id] = verification
	return nil
}

func (s *Store) DeleteVerification(_ context.Context, id string) error {
	s.lock()
	defer s.unlock()
	s.deleteVerificationLocked(id)
	return nil
}

// createSessionLocked inserts a session and its indexes, defaulting Version to 1.
func (s *Store) createSessionLocked(session auth.Session, tokenHash string) error {
	if _, ok := s.sessions[tokenHash]; ok {
		return auth.ErrConflict
	}
	if _, ok := s.sessionIDs[session.ID]; ok {
		return auth.ErrConflict
	}
	if session.Version == 0 {
		session.Version = 1
	}
	s.sessions[tokenHash] = cloneSession(session)
	s.sessionIDs[session.ID] = tokenHash
	if s.identitySessions[session.IdentityID] == nil {
		s.identitySessions[session.IdentityID] = make(map[string]struct{})
	}
	s.identitySessions[session.IdentityID][tokenHash] = struct{}{}
	return nil
}

// revokeSessionFamilyLocked removes a session and every refresh token in its
// rotation family, including consumed tombstones.
func (s *Store) revokeSessionFamilyLocked(sessionID string) {
	if tokenHash, ok := s.sessionIDs[sessionID]; ok {
		if session, ok := s.sessions[tokenHash]; ok {
			delete(s.sessions, tokenHash)
			if set := s.identitySessions[session.IdentityID]; set != nil {
				delete(set, tokenHash)
				if len(set) == 0 {
					delete(s.identitySessions, session.IdentityID)
				}
			}
		}
		delete(s.sessionIDs, sessionID)
	}
	for hash := range s.sessionRefresh[sessionID] {
		delete(s.refreshTokens, hash)
	}
	delete(s.sessionRefresh, sessionID)
}

func (s *Store) removeSessionLocked(tokenHash string) {
	session, ok := s.sessions[tokenHash]
	if !ok {
		return
	}
	s.revokeSessionFamilyLocked(session.ID)
}

func (s *Store) CreateSession(_ context.Context, session auth.Session, tokenHash string) error {
	s.lock()
	defer s.unlock()
	return s.createSessionLocked(session, tokenHash)
}

func (s *Store) GetSessionByTokenHash(_ context.Context, tokenHash string) (auth.Session, error) {
	s.rlock()
	defer s.runlock()
	session, ok := s.sessions[tokenHash]
	if !ok {
		return auth.Session{}, auth.ErrNotFound
	}
	return cloneSession(session), nil
}

func (s *Store) GetSessionByID(_ context.Context, id string) (auth.Session, error) {
	s.rlock()
	defer s.runlock()
	tokenHash, ok := s.sessionIDs[id]
	if !ok {
		return auth.Session{}, auth.ErrSessionNotFound
	}
	session, ok := s.sessions[tokenHash]
	if !ok {
		return auth.Session{}, auth.ErrSessionNotFound
	}
	return cloneSession(session), nil
}

func (s *Store) ListSessionsByIdentity(_ context.Context, identityID string) ([]auth.Session, error) {
	s.rlock()
	defer s.runlock()
	sessions := make([]auth.Session, 0, len(s.identitySessions[identityID]))
	for tokenHash := range s.identitySessions[identityID] {
		if session, ok := s.sessions[tokenHash]; ok {
			sessions = append(sessions, cloneSession(session))
		}
	}
	slices.SortFunc(sessions, func(a, b auth.Session) int {
		if cmp := a.CreatedAt.Compare(b.CreatedAt); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.ID, b.ID)
	})
	return sessions, nil
}

func (s *Store) UpdateSessionAMR(_ context.Context, sessionID string, amr auth.AMR) error {
	s.lock()
	defer s.unlock()
	tokenHash, ok := s.sessionIDs[sessionID]
	if !ok {
		return auth.ErrNotFound
	}
	session, ok := s.sessions[tokenHash]
	if !ok {
		return auth.ErrNotFound
	}
	session.AMR = append(auth.AMR(nil), amr...)
	session.Version++
	s.sessions[tokenHash] = session
	return nil
}

// UpdateSession applies mutable fields without changing the token hash.
func (s *Store) UpdateSession(_ context.Context, session auth.Session, expectedVersion uint64) (auth.Session, error) {
	s.lock()
	defer s.unlock()
	tokenHash, ok := s.sessionIDs[session.ID]
	if !ok {
		return auth.Session{}, auth.ErrNotFound
	}
	stored, ok := s.sessions[tokenHash]
	if !ok {
		return auth.Session{}, auth.ErrNotFound
	}
	if stored.Version != expectedVersion {
		return auth.Session{}, auth.ErrConflict
	}
	updated := cloneSession(stored)
	updated.AMR = append(auth.AMR(nil), session.AMR...)
	updated.Metadata = session.Metadata
	updated.ExpiresAt = session.ExpiresAt
	updated.IdleExpiresAt = session.IdleExpiresAt
	updated.LastActivityAt = session.LastActivityAt
	updated.Version = expectedVersion + 1
	s.sessions[tokenHash] = cloneSession(updated)
	return cloneSession(updated), nil
}

func (s *Store) RotateSessionToken(_ context.Context, sessionID, oldTokenHash, newTokenHash string, now time.Time) (auth.Session, error) {
	s.lock()
	defer s.unlock()
	currentHash, ok := s.sessionIDs[sessionID]
	if !ok || currentHash != oldTokenHash {
		return auth.Session{}, auth.ErrSessionNotFound
	}
	session, ok := s.sessions[oldTokenHash]
	if !ok {
		return auth.Session{}, auth.ErrSessionNotFound
	}
	if session.Expired(now) {
		return auth.Session{}, auth.ErrSessionExpired
	}
	if newTokenHash != oldTokenHash {
		if _, exists := s.sessions[newTokenHash]; exists {
			return auth.Session{}, auth.ErrConflict
		}
		delete(s.sessions, oldTokenHash)
		s.sessionIDs[sessionID] = newTokenHash
		if set := s.identitySessions[session.IdentityID]; set != nil {
			delete(set, oldTokenHash)
			set[newTokenHash] = struct{}{}
		}
		oldTokenHash = newTokenHash
	}
	session.Version++
	s.sessions[oldTokenHash] = cloneSession(session)
	return cloneSession(session), nil
}

func (s *Store) DeleteSessionByTokenHash(_ context.Context, tokenHash string) error {
	s.lock()
	defer s.unlock()
	s.removeSessionLocked(tokenHash)
	return nil
}

func (s *Store) DeleteSessionsByIdentity(_ context.Context, identityID string) error {
	s.lock()
	defer s.unlock()
	for tokenHash := range s.identitySessions[identityID] {
		s.removeSessionLocked(tokenHash)
	}
	return nil
}

func (s *Store) DeleteSessionByIdentityAndID(_ context.Context, identityID, sessionID string) error {
	s.lock()
	defer s.unlock()
	tokenHash, ok := s.sessionIDs[sessionID]
	if !ok {
		return nil
	}
	session, ok := s.sessions[tokenHash]
	if !ok || session.IdentityID != identityID {
		return nil
	}
	s.removeSessionLocked(tokenHash)
	return nil
}

func (s *Store) DeleteExpiredSessions(_ context.Context, now time.Time) (int, error) {
	s.lock()
	defer s.unlock()
	count := 0
	for tokenHash, session := range s.sessions {
		if session.Ended(now) {
			s.removeSessionLocked(tokenHash)
			count++
		}
	}
	return count, nil
}

func (s *Store) CreateSessionWithRefresh(_ context.Context, session auth.Session, sessionTokenHash, refreshTokenHash string, refreshExpiresAt time.Time) error {
	s.lock()
	defer s.unlock()
	if _, ok := s.refreshTokens[refreshTokenHash]; ok {
		return auth.ErrConflict
	}
	if err := s.createSessionLocked(session, sessionTokenHash); err != nil {
		return err
	}
	record := auth.RefreshSessionRecord{
		SessionID: session.ID,
		TokenHash: refreshTokenHash,
		CreatedAt: session.CreatedAt,
		ExpiresAt: refreshExpiresAt,
	}
	s.refreshTokens[refreshTokenHash] = cloneRefresh(record)
	if s.sessionRefresh[session.ID] == nil {
		s.sessionRefresh[session.ID] = make(map[string]struct{})
	}
	s.sessionRefresh[session.ID][refreshTokenHash] = struct{}{}
	return nil
}

func (s *Store) GetRefreshSessionByTokenHash(_ context.Context, refreshTokenHash string) (auth.Session, auth.RefreshSessionRecord, error) {
	s.rlock()
	defer s.runlock()
	record, ok := s.refreshTokens[refreshTokenHash]
	if !ok {
		return auth.Session{}, auth.RefreshSessionRecord{}, auth.ErrNotFound
	}
	tokenHash, ok := s.sessionIDs[record.SessionID]
	if !ok {
		return auth.Session{}, auth.RefreshSessionRecord{}, auth.ErrNotFound
	}
	session, ok := s.sessions[tokenHash]
	if !ok {
		return auth.Session{}, auth.RefreshSessionRecord{}, auth.ErrNotFound
	}
	return cloneSession(session), cloneRefresh(record), nil
}

func (s *Store) ExchangeRefreshToken(_ context.Context, exchange auth.RefreshExchange) (auth.Session, error) {
	s.lock()
	defer s.unlock()
	old, ok := s.refreshTokens[exchange.OldTokenHash]
	if !ok {
		return auth.Session{}, auth.ErrInvalidToken
	}
	if old.ConsumedAt != nil {
		s.revokeSessionFamilyLocked(old.SessionID)
		return auth.Session{}, auth.ErrRefreshReplay
	}
	now := exchange.Now
	if !now.Before(old.ExpiresAt) {
		return auth.Session{}, auth.ErrSessionExpired
	}
	tokenHash, ok := s.sessionIDs[old.SessionID]
	if !ok {
		return auth.Session{}, auth.ErrSessionNotFound
	}
	session, ok := s.sessions[tokenHash]
	if !ok {
		return auth.Session{}, auth.ErrSessionNotFound
	}
	// The access token is expected to be expired here, so use AbsoluteExpiry
	// and idle expiry rather than Session.Expired.
	if !now.Before(session.AbsoluteExpiry()) {
		return auth.Session{}, auth.ErrSessionExpired
	}
	if !session.IdleExpiresAt.IsZero() && !now.Before(session.IdleExpiresAt) {
		return auth.Session{}, auth.ErrSessionExpired
	}
	if exchange.RequireAudience && session.Audience == "" {
		return auth.Session{}, auth.ErrAudienceRequired
	}
	if exchange.ExpectedAudience != "" && session.Audience != exchange.ExpectedAudience {
		return auth.Session{}, auth.ErrAudienceMismatch
	}
	if _, exists := s.refreshTokens[exchange.NewRefreshTokenHash]; exists {
		return auth.Session{}, auth.ErrConflict
	}
	newTokenHash := exchange.NewSessionTokenHash
	if newTokenHash != tokenHash {
		if _, exists := s.sessions[newTokenHash]; exists {
			return auth.Session{}, auth.ErrConflict
		}
	}

	consumedAt := now
	old.ConsumedAt = &consumedAt
	s.refreshTokens[exchange.OldTokenHash] = cloneRefresh(old)
	newRecord := auth.RefreshSessionRecord{
		SessionID: old.SessionID,
		TokenHash: exchange.NewRefreshTokenHash,
		CreatedAt: now,
		ExpiresAt: exchange.RefreshExpiresAt,
	}
	s.refreshTokens[exchange.NewRefreshTokenHash] = cloneRefresh(newRecord)
	if s.sessionRefresh[old.SessionID] == nil {
		s.sessionRefresh[old.SessionID] = make(map[string]struct{})
	}
	s.sessionRefresh[old.SessionID][exchange.NewRefreshTokenHash] = struct{}{}

	session.ExpiresAt = exchange.ExpiresAt
	session.IdleExpiresAt = exchange.IdleExpiresAt
	session.LastActivityAt = now
	session.Version++
	if newTokenHash != tokenHash {
		delete(s.sessions, tokenHash)
		s.sessionIDs[old.SessionID] = newTokenHash
		if set := s.identitySessions[session.IdentityID]; set != nil {
			delete(set, tokenHash)
			set[newTokenHash] = struct{}{}
		}
	}
	s.sessions[newTokenHash] = cloneSession(session)
	return cloneSession(session), nil
}

func (s *Store) RevokeRefreshSession(_ context.Context, refreshTokenHash string) error {
	s.lock()
	defer s.unlock()
	record, ok := s.refreshTokens[refreshTokenHash]
	if !ok {
		return nil
	}
	s.revokeSessionFamilyLocked(record.SessionID)
	return nil
}

func (s *Store) SaveOAuthState(_ context.Context, record auth.OAuthStateRecord) error {
	s.lock()
	defer s.unlock()
	if record.StateHash == "" {
		return fmt.Errorf("memstore: oauth state hash is required")
	}
	if _, ok := s.oauthStates[record.StateHash]; ok {
		return auth.ErrConflict
	}
	s.oauthStates[record.StateHash] = record
	return nil
}

func (s *Store) ConsumeOAuthState(_ context.Context, stateHash, provider, redirectURI string, purpose auth.OAuthStatePurpose, identityID string, now time.Time) (auth.OAuthStateRecord, error) {
	s.lock()
	defer s.unlock()
	record, ok := s.oauthStates[stateHash]
	if !ok {
		return auth.OAuthStateRecord{}, auth.ErrOAuthState
	}
	if _, consumed := s.oauthConsumed[stateHash]; consumed {
		return auth.OAuthStateRecord{}, auth.ErrOAuthState
	}
	if !now.Before(record.ExpiresAt) {
		return auth.OAuthStateRecord{}, auth.ErrOAuthState
	}
	if record.Provider != provider || record.RedirectURI != redirectURI || record.Purpose != purpose || record.IdentityID != identityID {
		return auth.OAuthStateRecord{}, auth.ErrOAuthState
	}
	s.oauthConsumed[stateHash] = struct{}{}
	return record, nil
}

func (s *Store) DeleteExpiredOAuthStates(_ context.Context, now time.Time) (int, error) {
	s.lock()
	defer s.unlock()
	count := 0
	for hash, record := range s.oauthStates {
		_, consumed := s.oauthConsumed[hash]
		if consumed || !now.Before(record.ExpiresAt) {
			delete(s.oauthStates, hash)
			delete(s.oauthConsumed, hash)
			count++
		}
	}
	return count, nil
}
