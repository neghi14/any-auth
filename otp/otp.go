// Package otp implements email or SMS one-time codes as a verification.
package otp

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
	"time"

	"github.com/neghi14/any-auth"
)

var _ auth.VerificationPolicyProvider = (*Verification)(nil)

const (
	hashVersion = "v1"
	hashDomain  = "any-auth/otp/v1"
	minKeyBytes = 32
)

// HashKey is a server-side HMAC key. ID is stored alongside the MAC so a
// verifier can select the right key without trying every key.
type HashKey struct {
	ID     string
	Secret []byte
}

type Notify func(ctx context.Context, target auth.Target, challenge auth.ChallengeKey, code string) error

type Option func(*Verification) error

// WithHashKey sets the primary key used to issue and verify OTPs. It is required.
func WithHashKey(id string, secret []byte) Option {
	return func(v *Verification) error {
		if !validKeyID(id) {
			return fmt.Errorf("otp: invalid hash key id %q", id)
		}
		if len(secret) < minKeyBytes {
			return fmt.Errorf("otp: hash key secret must be at least %d bytes", minKeyBytes)
		}
		v.primary = HashKey{ID: id, Secret: append([]byte(nil), secret...)}
		return nil
	}
}

// WithPreviousHashKeys adds verification-only keys for rotation. They are never
// used to issue new OTPs.
func WithPreviousHashKeys(keys ...HashKey) Option {
	return func(v *Verification) error {
		for _, key := range keys {
			if !validKeyID(key.ID) {
				return fmt.Errorf("otp: invalid hash key id %q", key.ID)
			}
			if len(key.Secret) < minKeyBytes {
				return fmt.Errorf("otp: hash key secret must be at least %d bytes", minKeyBytes)
			}
			v.previous = append(v.previous, HashKey{ID: key.ID, Secret: append([]byte(nil), key.Secret...)})
		}
		return nil
	}
}

func WithTTL(ttl time.Duration) Option {
	return func(v *Verification) error {
		if ttl <= 0 {
			return errors.New("otp: ttl must be positive")
		}
		v.ttl = ttl
		return nil
	}
}

func WithLength(length int) Option {
	return func(v *Verification) error {
		if length < 4 || length > 10 {
			return errors.New("otp: length must be between 4 and 10")
		}
		v.length = length
		return nil
	}
}

func WithNotify(notify Notify) Option {
	return func(v *Verification) error {
		if notify == nil {
			return errors.New("otp: notify is required")
		}
		v.notify = notify
		return nil
	}
}

func WithClock(now func() time.Time) Option {
	return func(v *Verification) error {
		if now == nil {
			return errors.New("otp: clock is required")
		}
		v.now = now
		return nil
	}
}

// WithMaxAttempts sets the per-verification attempt limit. Zero keeps the core
// default.
func WithMaxAttempts(n int) Option {
	return func(v *Verification) error {
		if n < 0 {
			return errors.New("otp: max attempts must not be negative")
		}
		v.maxAttempts = n
		return nil
	}
}

// WithCooldown sets the delay before a new verification may be issued. Zero
// disables it.
func WithCooldown(d time.Duration) Option {
	return func(v *Verification) error {
		if d < 0 {
			return errors.New("otp: cooldown must not be negative")
		}
		v.cooldown = d
		return nil
	}
}

// WithMaxPerWindow limits issuances to count within window. Zero values disable
// the limit.
func WithMaxPerWindow(count int, window time.Duration) Option {
	return func(v *Verification) error {
		if count < 0 {
			return errors.New("otp: max per window count must not be negative")
		}
		if window < 0 {
			return errors.New("otp: window must not be negative")
		}
		v.maxPerWindow = count
		v.window = window
		return nil
	}
}

type Verification struct {
	ttl          time.Duration
	length       int
	notify       Notify
	now          func() time.Time
	primary      HashKey
	previous     []HashKey
	maxAttempts  int
	cooldown     time.Duration
	maxPerWindow int
	window       time.Duration
}

func New(opts ...Option) (*Verification, error) {
	v := &Verification{ttl: 5 * time.Minute, length: 6, now: time.Now}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(v); err != nil {
			return nil, err
		}
	}
	if v.notify == nil {
		return nil, errors.New("otp: notify is required")
	}
	if v.primary.ID == "" || v.primary.Secret == nil {
		return nil, errors.New("otp: primary hash key is required")
	}
	seen := map[string]bool{v.primary.ID: true}
	for _, key := range v.previous {
		if seen[key.ID] {
			return nil, fmt.Errorf("otp: duplicate hash key id %q", key.ID)
		}
		seen[key.ID] = true
	}
	return v, nil
}

func (v *Verification) Method() auth.Method {
	return auth.MethodOTP
}

func (v *Verification) Purposes() []auth.Purpose {
	return []auth.Purpose{auth.PurposeLogin, auth.PurposeVerifyIdentifier, auth.PurposeResetPassword}
}

// VerificationPolicy reports the issuance and attempt policy to the core.
func (v *Verification) VerificationPolicy() auth.VerificationPolicy {
	return auth.VerificationPolicy{
		MaxAttempts:  v.maxAttempts,
		Cooldown:     v.cooldown,
		MaxPerWindow: v.maxPerWindow,
		Window:       v.window,
		Supersede:    true,
	}
}

func (v *Verification) Start(_ context.Context, target auth.Target, purpose auth.Purpose) (auth.VerificationRecord, auth.Delivery, error) {
	code, err := v.code()
	if err != nil {
		return auth.VerificationRecord{}, nil, fmt.Errorf("otp: generate code: %w", err)
	}
	// Truncate so the expiry bound into the MAC survives timestamp precision
	// differences in persistent stores.
	expiresAt := v.now().UTC().Add(v.ttl).Truncate(time.Second)
	mac := computeMAC(v.primary.Secret, target.Identifier, purpose, expiresAt, code)
	verification := auth.VerificationRecord{
		SecretHash: hashVersion + "." + v.primary.ID + "." + base64.RawURLEncoding.EncodeToString(mac),
		ExpiresAt:  expiresAt,
	}
	delivery := auth.Delivery(func(ctx context.Context, challenge auth.ChallengeKey) error {
		return v.notify(ctx, target, challenge, code)
	})
	return verification, delivery, nil
}

func (v *Verification) Verify(_ context.Context, verification auth.VerificationRecord, proof string) (bool, error) {
	id, storedMAC, ok := parseStoredHash(verification.SecretHash)
	if !ok {
		return false, nil
	}
	key, ok := v.keyFor(id)
	if !ok {
		return false, nil
	}
	want := computeMAC(key.Secret, verification.Identifier, verification.Purpose, verification.ExpiresAt, proof)
	return hmac.Equal(want, storedMAC), nil
}

// keyFor selects exactly one key by its ID: the primary or a previous key. It
// never tries every key.
func (v *Verification) keyFor(id string) (HashKey, bool) {
	if id == v.primary.ID {
		return v.primary, true
	}
	for _, key := range v.previous {
		if key.ID == id {
			return key, true
		}
	}
	return HashKey{}, false
}

func parseStoredHash(stored string) (string, []byte, bool) {
	parts := strings.Split(stored, ".")
	if len(parts) != 3 || parts[0] != hashVersion || !validKeyID(parts[1]) {
		return "", nil, false
	}
	mac, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(mac) != sha256.Size {
		return "", nil, false
	}
	return parts[1], mac, true
}

// computeMAC binds the code to the identifier, purpose and expiry with domain
// separation and length-prefixed fields so no two inputs can collide.
func computeMAC(key []byte, identifier string, purpose auth.Purpose, expiresAt time.Time, code string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(hashDomain))
	writeField(mac, []byte(identifier))
	writeField(mac, []byte(purpose))
	var exp [8]byte
	binary.BigEndian.PutUint64(exp[:], uint64(expiresAt.UTC().UnixNano()))
	writeField(mac, exp[:])
	writeField(mac, []byte(code))
	return mac.Sum(nil)
}

func writeField(w io.Writer, field []byte) {
	var prefix [4]byte
	binary.BigEndian.PutUint32(prefix[:], uint32(len(field)))
	_, _ = w.Write(prefix[:])
	_, _ = w.Write(field)
}

func validKeyID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

func (v *Verification) code() (string, error) {
	limit := int64(1)
	for range v.length {
		limit *= 10
	}
	n, err := rand.Int(rand.Reader, big.NewInt(limit))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%0*d", v.length, n.Int64()), nil
}
