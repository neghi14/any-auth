// Package totp implements the TOTP credential. Secrets are encrypted before
// storage; this package only returns ciphertext.
package totp

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	potp "github.com/pquerna/otp"
	ptotp "github.com/pquerna/otp/totp"

	"github.com/neghi14/any-auth"
)

var (
	// ErrNotEnabled means the identity has no confirmed TOTP credential.
	ErrNotEnabled = errors.New("totp: not enabled")
	// ErrReenrollRequired means the stored record carries legacy replay state
	// that cannot be mapped to a TOTP time step (fail closed; re-enroll).
	ErrReenrollRequired = errors.New("totp: re-enrollment required")
	// ErrSecretUnreadable means the secret cannot be opened with the configured
	// keys, or is bound to a different identity or method.
	ErrSecretUnreadable = errors.New("totp: secret unreadable")
)

const (
	formatVersion = 2
	keyIDDefault  = "default"
	maxSkew       = 10
	stepKey       = "totp_last_step"
	periodKey     = "totp_period"
	legacyCodeKey = "last_code"
	keySize       = 32
)

var (
	// magic distinguishes v2 blobs from legacy unversioned nonces.
	magic        = []byte("AAT2")
	keyIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
)

// Key is one AES-GCM key in the credential's key ring.
type Key struct {
	ID  string
	Key []byte
}

// Option configures a Credential.
type Option func(*Credential) error

// WithIssuer sets the issuer shown in provisioning URLs.
func WithIssuer(issuer string) Option {
	return func(c *Credential) error {
		c.issuer = issuer
		return nil
	}
}

// WithKey configures a single active key under the ID "default".
func WithKey(key []byte) Option {
	return WithKeyRing(keyIDDefault, Key{ID: keyIDDefault, Key: key})
}

// WithKeyRing configures all keys and selects the active key by ID. The active
// key is used for new secrets and re-encryption; the others are retained so
// secrets sealed with a retired key stay readable.
func WithKeyRing(activeID string, keys ...Key) Option {
	return func(c *Credential) error {
		c.activeID = activeID
		c.keys = make(map[string][]byte, len(keys))
		for _, k := range keys {
			if len(k.ID) > 64 || !keyIDPattern.MatchString(k.ID) {
				return errors.New("totp: key id must be 1-64 letters, digits, '-' or '_'")
			}
			if _, exists := c.keys[k.ID]; exists {
				return fmt.Errorf("totp: duplicate key id")
			}
			if len(k.Key) != keySize {
				return errors.New("totp: key must be 32 bytes")
			}
			c.keys[k.ID] = append([]byte(nil), k.Key...)
		}
		return nil
	}
}

// WithPeriod sets the TOTP period in seconds.
func WithPeriod(period uint) Option {
	return func(c *Credential) error {
		if period == 0 {
			return errors.New("totp: period must be positive")
		}
		c.period = period
		return nil
	}
}

// WithDigits sets the number of TOTP digits (6 or 8).
func WithDigits(digits int) Option {
	return func(c *Credential) error {
		switch digits {
		case 6:
			c.digits = potp.DigitsSix
		case 8:
			c.digits = potp.DigitsEight
		default:
			return errors.New("totp: digits must be 6 or 8")
		}
		return nil
	}
}

// WithSkew sets how many steps before and after the current one are accepted.
func WithSkew(skew uint) Option {
	return func(c *Credential) error {
		if skew > maxSkew {
			return errors.New("totp: skew is too large")
		}
		c.skew = skew
		return nil
	}
}

// WithClock overrides the clock (useful for tests).
func WithClock(now func() time.Time) Option {
	return func(c *Credential) error {
		if now == nil {
			return errors.New("totp: clock is required")
		}
		c.now = now
		return nil
	}
}

// Credential is a TOTP credential. It does not store records; the auth core
// persists the records it returns.
type Credential struct {
	issuer   string
	activeID string
	keys     map[string][]byte
	period   uint
	digits   potp.Digits
	skew     uint
	now      func() time.Time
}

var _ auth.ReplayProtectedCredential = (*Credential)(nil)

// ReplayProtected marks this credential as needing atomic replay-state updates.
func (c *Credential) ReplayProtected() {}

// New builds a Credential from the supplied options.
func New(opts ...Option) (*Credential, error) {
	c := &Credential{period: 30, digits: potp.DigitsSix, skew: 1, now: time.Now}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(c); err != nil {
			return nil, err
		}
	}
	if c.issuer == "" {
		return nil, errors.New("totp: issuer is required")
	}
	if len(c.keys) == 0 {
		return nil, errors.New("totp: key is required")
	}
	if _, ok := c.keys[c.activeID]; !ok {
		return nil, errors.New("totp: active key not found")
	}
	return c, nil
}

// Method returns auth.MethodTOTP.
func (c *Credential) Method() auth.Method {
	return auth.MethodTOTP
}

// Enroll generates and seals a new TOTP secret. identity.ID is required because
// it is bound into the ciphertext.
func (c *Credential) Enroll(_ context.Context, identity auth.Identity, _ string) (auth.CredentialRecord, auth.Setup, error) {
	if identity.ID == "" {
		return auth.CredentialRecord{}, auth.Setup{}, errors.New("totp: identity id is required")
	}
	key, err := ptotp.Generate(ptotp.GenerateOpts{
		Issuer:      c.issuer,
		AccountName: identity.Identifier,
		Period:      c.period,
		Digits:      c.digits,
		Algorithm:   potp.AlgorithmSHA1,
	})
	if err != nil {
		return auth.CredentialRecord{}, auth.Setup{}, fmt.Errorf("totp: generate: %w", err)
	}
	sealed, err := c.seal(key.Secret(), identity.ID, auth.MethodTOTP)
	if err != nil {
		return auth.CredentialRecord{}, auth.Setup{}, err
	}
	return auth.CredentialRecord{
			Method:    auth.MethodTOTP,
			Secret:    sealed,
			Confirmed: false,
		},
		auth.Setup{Secret: key.Secret(), URL: key.URL()},
		nil
}

// Confirm validates the first code, consumes its time step, and marks the
// credential confirmed. The returned record carries the updated replay state
// (and a re-encrypted secret when rotation is needed).
func (c *Credential) Confirm(_ context.Context, identity auth.Identity, record auth.CredentialRecord, proof string) (auth.CredentialRecord, error) {
	secret, reencrypt, err := c.open(record.Secret, identity.ID, record.Method)
	if err != nil {
		return record, err
	}
	step, ok, err := c.matchStep(strings.TrimSpace(proof), secret)
	if err != nil {
		return record, err
	}
	if !ok {
		return record, auth.ErrInvalidCode
	}
	stale, err := c.consumeStep(&record, step)
	if err != nil {
		return record, err
	}
	if stale {
		return record, auth.ErrInvalidCode
	}
	if reencrypt {
		sealed, err := c.seal(secret, identity.ID, record.Method)
		if err != nil {
			return auth.CredentialRecord{}, err
		}
		record.Secret = sealed
	}
	record.Confirmed = true
	return record, nil
}

// Verify validates a code and consumes its time step. Replayed or invalid
// codes leave the record unchanged and report matched=false.
func (c *Credential) Verify(_ context.Context, identity auth.Identity, record auth.CredentialRecord, proof string) (auth.CredentialRecord, bool, error) {
	if !record.Confirmed {
		return record, false, ErrNotEnabled
	}
	secret, reencrypt, err := c.open(record.Secret, identity.ID, record.Method)
	if err != nil {
		return record, false, err
	}
	step, ok, err := c.matchStep(strings.TrimSpace(proof), secret)
	if err != nil {
		return record, false, err
	}
	if !ok {
		return record, false, nil
	}
	stale, err := c.consumeStep(&record, step)
	if err != nil {
		return record, false, err
	}
	if stale {
		return record, false, nil
	}
	if reencrypt {
		sealed, err := c.seal(secret, identity.ID, record.Method)
		if err != nil {
			return auth.CredentialRecord{}, false, err
		}
		record.Secret = sealed
	}
	return record, true, nil
}

// consumeStep rejects replay and commits the new high-water mark. It never
// mutates the record on failure.
func (c *Credential) consumeStep(record *auth.CredentialRecord, step int64) (bool, error) {
	if raw, hasStep := record.Metadata[stepKey]; hasStep {
		stored, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return false, ErrReenrollRequired
		}
		if period, hasPeriod := record.Metadata[periodKey]; hasPeriod && period != strconv.FormatUint(uint64(c.period), 10) {
			return false, ErrReenrollRequired
		}
		if step <= stored {
			return true, nil
		}
	} else if _, hasLegacy := record.Metadata[legacyCodeKey]; hasLegacy {
		// Legacy records stored only the last code; the step is unknowable.
		return false, ErrReenrollRequired
	}
	if record.Metadata == nil {
		record.Metadata = make(map[string]string)
	}
	record.Metadata[stepKey] = strconv.FormatInt(step, 10)
	record.Metadata[periodKey] = strconv.FormatUint(uint64(c.period), 10)
	return false, nil
}

// matchStep returns the highest allowed step whose TOTP code equals code,
// using a constant-time comparison. The highest matching step wins so that a
// colliding lower step cannot be replayed later.
func (c *Credential) matchStep(code, secret string) (int64, bool, error) {
	if code == "" {
		return 0, false, nil
	}
	current := c.now().UTC().Unix() / int64(c.period)
	var matched int64
	found := false
	opts := ptotp.ValidateOpts{Period: c.period, Digits: c.digits, Algorithm: potp.AlgorithmSHA1}
	for step := current - int64(c.skew); step <= current+int64(c.skew); step++ {
		if step < 0 {
			continue
		}
		candidate, err := ptotp.GenerateCodeCustom(secret, time.Unix(step*int64(c.period), 0).UTC(), opts)
		if err != nil {
			return 0, false, fmt.Errorf("totp: generate: %w", err)
		}
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(code)) == 1 {
			matched = step
			found = true
		}
	}
	return matched, found, nil
}

// seal encrypts a secret with the active key into a versioned, AAD-bound blob.
func (c *Credential) seal(secret, identityID string, method auth.Method) (string, error) {
	gcm, err := newGCM(c.keys[c.activeID])
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("totp: nonce: %w", err)
	}
	blob := make([]byte, 0, len(magic)+1+len(c.activeID)+len(nonce)+len(secret)+gcm.Overhead())
	blob = append(blob, magic...)
	blob = append(blob, byte(len(c.activeID)))
	blob = append(blob, c.activeID...)
	blob = append(blob, nonce...)
	blob = gcm.Seal(blob, nonce, []byte(secret), c.aad(c.activeID, identityID, method))
	return base64.RawURLEncoding.EncodeToString(blob), nil
}

// open decrypts a versioned blob or a legacy unversioned blob. The second
// return value reports whether the secret should be re-sealed with the active
// key. Plaintext is returned to callers only for in-memory verification.
func (c *Credential) open(encoded, identityID string, method auth.Method) (string, bool, error) {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return "", false, ErrSecretUnreadable
	}
	if bytes.HasPrefix(raw, magic) {
		return c.openV2(raw, identityID, method)
	}
	return c.openLegacy(raw)
}

func (c *Credential) openV2(raw []byte, identityID string, method auth.Method) (string, bool, error) {
	if len(raw) < len(magic)+1 {
		return "", false, ErrSecretUnreadable
	}
	idLen := int(raw[len(magic)])
	start := len(magic) + 1
	if len(raw) < start+idLen {
		return "", false, ErrSecretUnreadable
	}
	keyID := string(raw[start : start+idLen])
	key, ok := c.keys[keyID]
	if !ok {
		return "", false, ErrSecretUnreadable
	}
	gcm, err := newGCM(key)
	if err != nil {
		return "", false, ErrSecretUnreadable
	}
	rest := raw[start+idLen:]
	if len(rest) < gcm.NonceSize() {
		return "", false, ErrSecretUnreadable
	}
	nonce, ciphertext := rest[:gcm.NonceSize()], rest[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ciphertext, c.aad(keyID, identityID, method))
	if err != nil {
		return "", false, ErrSecretUnreadable
	}
	return string(plain), keyID != c.activeID, nil
}

func (c *Credential) openLegacy(raw []byte) (string, bool, error) {
	for _, key := range c.keys {
		gcm, err := newGCM(key)
		if err != nil {
			continue
		}
		if len(raw) < gcm.NonceSize() {
			continue
		}
		nonce, ciphertext := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
		plain, err := gcm.Open(nil, nonce, ciphertext, nil)
		if err == nil {
			return string(plain), true, nil
		}
	}
	return "", false, ErrSecretUnreadable
}

func (c *Credential) aad(keyID, identityID string, method auth.Method) []byte {
	var b bytes.Buffer
	b.Write(magic)
	b.WriteByte(formatVersion)
	writeField(&b, keyID)
	writeField(&b, identityID)
	writeField(&b, string(method))
	return b.Bytes()
}

func writeField(b *bytes.Buffer, value string) {
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(value)))
	b.Write(length[:])
	b.WriteString(value)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("totp: cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("totp: gcm: %w", err)
	}
	return gcm, nil
}
