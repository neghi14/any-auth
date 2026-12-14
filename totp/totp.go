// Package totp implements the TOTP credential. Secrets are encrypted before
// storage; this package only returns ciphertext.
package totp

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	potp "github.com/pquerna/otp"
	ptotp "github.com/pquerna/otp/totp"

	"github.com/neghi14/any-auth"
)

// ErrNotEnabled means the identity has no confirmed TOTP credential.
var ErrNotEnabled = errors.New("totp: not enabled")

type Option func(*Credential) error

func WithIssuer(issuer string) Option {
	return func(c *Credential) error {
		c.issuer = issuer
		return nil
	}
}

func WithKey(key []byte) Option {
	return func(c *Credential) error {
		c.key = append([]byte(nil), key...)
		return nil
	}
}

func WithPeriod(period uint) Option {
	return func(c *Credential) error {
		if period == 0 {
			return errors.New("totp: period must be positive")
		}
		c.period = period
		return nil
	}
}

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

func WithSkew(skew uint) Option {
	return func(c *Credential) error {
		c.skew = skew
		return nil
	}
}

func WithClock(now func() time.Time) Option {
	return func(c *Credential) error {
		if now == nil {
			return errors.New("totp: clock is required")
		}
		c.now = now
		return nil
	}
}

type Credential struct {
	issuer string
	key    []byte
	period uint
	digits potp.Digits
	skew   uint
	now    func() time.Time
}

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
	if len(c.key) != 32 {
		return nil, errors.New("totp: key must be 32 bytes")
	}
	return c, nil
}

func (c *Credential) Method() auth.Method {
	return auth.MethodTOTP
}

func (c *Credential) Enroll(_ context.Context, identity auth.Identity, _ string) (auth.CredentialRecord, auth.Setup, error) {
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
	sealed, err := c.seal(key.Secret())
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

func (c *Credential) Confirm(_ context.Context, _ auth.Identity, record auth.CredentialRecord, proof string) (auth.CredentialRecord, error) {
	secret, err := c.open(record.Secret)
	if err != nil {
		return auth.CredentialRecord{}, err
	}
	proof = strings.TrimSpace(proof)
	ok, err := c.validate(proof, secret)
	if err != nil {
		return auth.CredentialRecord{}, err
	}
	if !ok {
		return auth.CredentialRecord{}, auth.ErrInvalidCode
	}
	record.Confirmed = true
	if record.Metadata == nil {
		record.Metadata = make(map[string]string)
	}
	record.Metadata["last_code"] = proof
	return record, nil
}

func (c *Credential) Verify(_ context.Context, _ auth.Identity, record auth.CredentialRecord, proof string) (auth.CredentialRecord, bool, error) {
	if !record.Confirmed {
		return record, false, ErrNotEnabled
	}
	secret, err := c.open(record.Secret)
	if err != nil {
		return record, false, err
	}
	proof = strings.TrimSpace(proof)
	ok, err := c.validate(proof, secret)
	if err != nil {
		return record, false, err
	}
	if !ok || (record.Metadata != nil && proof == record.Metadata["last_code"]) {
		return record, false, nil
	}
	if record.Metadata == nil {
		record.Metadata = make(map[string]string)
	}
	record.Metadata["last_code"] = proof
	return record, true, nil
}

func (c *Credential) validate(code, secret string) (bool, error) {
	ok, err := ptotp.ValidateCustom(code, secret, c.now().UTC(), ptotp.ValidateOpts{
		Period:    c.period,
		Skew:      c.skew,
		Digits:    c.digits,
		Algorithm: potp.AlgorithmSHA1,
	})
	if err != nil {
		return false, fmt.Errorf("totp: validate: %w", err)
	}
	return ok, nil
}

func (c *Credential) seal(secret string) (string, error) {
	block, err := aes.NewCipher(c.key)
	if err != nil {
		return "", fmt.Errorf("totp: cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("totp: gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("totp: nonce: %w", err)
	}
	sealed := gcm.Seal(nonce, nonce, []byte(secret), nil)
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (c *Credential) open(encoded string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return "", fmt.Errorf("totp: decode secret: %w", err)
	}
	block, err := aes.NewCipher(c.key)
	if err != nil {
		return "", fmt.Errorf("totp: cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("totp: gcm: %w", err)
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("totp: secret is malformed")
	}
	nonce, ciphertext := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", fmt.Errorf("totp: open secret: %w", err)
	}
	return string(plain), nil
}
