package auth

import (
	"strings"
	"time"

	"github.com/nyaruka/phonenumbers"
)

// Kind is the configured login identifier kind.
type Kind string

const (
	Email Kind = "email"
	Phone Kind = "phone"
)

func (k Kind) Valid() bool {
	return k == Email || k == Phone
}

// Status is the lifecycle state of an identity.
type Status string

const (
	StatusActive    Status = "active"
	StatusSuspended Status = "suspended"
)

// Identity is the authentication record. The ID is internal; the identifier is
// the public email or phone used to find the account.
type Identity struct {
	ID         string
	Kind       Kind
	Identifier string
	Verified   bool
	Status     Status
	CreatedAt  time.Time
}

func (i Identity) Active() bool {
	return i.Status == StatusActive
}

// NormalizeIdentifier normalizes an email or phone for the configured kind.
// Phone numbers without a country code need a default region.
func NormalizeIdentifier(kind Kind, raw, phoneRegion string) (string, error) {
	switch kind {
	case Email:
		return normalizeEmail(raw)
	case Phone:
		return normalizePhone(raw, phoneRegion)
	default:
		return "", ErrInvalidKind
	}
}

func normalizeEmail(raw string) (string, error) {
	email := strings.ToLower(strings.TrimSpace(raw))
	if email == "" || len(email) > 254 || strings.ContainsAny(email, " \t\r\n") {
		return "", ErrInvalidIdentifier
	}
	at := strings.IndexByte(email, '@')
	if at <= 0 || at != strings.LastIndexByte(email, '@') || at == len(email)-1 {
		return "", ErrInvalidIdentifier
	}
	domain := email[at+1:]
	if !strings.Contains(domain, ".") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return "", ErrInvalidIdentifier
	}
	return email, nil
}

func normalizePhone(raw, region string) (string, error) {
	number, err := phonenumbers.Parse(strings.TrimSpace(raw), region)
	if err != nil || !phonenumbers.IsValidNumber(number) {
		return "", ErrInvalidIdentifier
	}
	return phonenumbers.Format(number, phonenumbers.E164), nil
}
