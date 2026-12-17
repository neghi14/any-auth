package auth

import (
	"slices"
	"time"
)

// AMR records how an identity proved itself. Roles and permissions do not
// belong here; they live with profiles.
type AMR []Method

func (a AMR) Contains(required ...Method) bool {
	for _, want := range required {
		if !slices.Contains(a, want) {
			return false
		}
	}
	return true
}

// Merge returns a normalized copy with extra methods appended, no duplicates.
func (a AMR) Merge(extra ...Method) AMR {
	merged := make(AMR, 0, len(a)+len(extra))
	seen := make(map[Method]struct{}, len(a)+len(extra))
	for _, value := range a {
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		merged = append(merged, value)
	}
	for _, value := range extra {
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		merged = append(merged, value)
	}
	return merged
}

// Audience is an application-defined authentication context. The library
// treats it as an opaque value and never assigns meaning to it.
type Audience string

// SessionMode identifies which credentials were issued for a session.
type SessionMode string

const (
	SessionModeStandard SessionMode = "session"
	SessionModeRefresh  SessionMode = "refresh"
)

// SessionMetadata is optional, non-authoritative context about a session.
type SessionMetadata struct {
	Device    string
	IPAddress string
	UserAgent string
}

// Session is a server-side session. The bearer token itself is never stored.
// AbsoluteExpiresAt is the hard lifetime cap; zero means ExpiresAt is the cap.
type Session struct {
	ID                string
	IdentityID        string
	Audience          Audience
	AMR               AMR
	Mode              SessionMode
	Metadata          SessionMetadata
	CreatedAt         time.Time
	ExpiresAt         time.Time
	AbsoluteExpiresAt time.Time
	IdleExpiresAt     time.Time
	LastActivityAt    time.Time
	Version           uint64
}

// Expired reports whether the current access credential or idle deadline has
// expired. Refresh-capable sessions can still be refreshable after this is true.
func (s Session) Expired(now time.Time) bool {
	if !now.Before(s.ExpiresAt) {
		return true
	}
	if !now.Before(s.AbsoluteExpiry()) {
		return true
	}
	return !s.IdleExpiresAt.IsZero() && !now.Before(s.IdleExpiresAt)
}

// Ended reports whether the whole session, including any refresh family, has
// reached its absolute or idle lifetime.
func (s Session) Ended(now time.Time) bool {
	if !now.Before(s.AbsoluteExpiry()) {
		return true
	}
	return !s.IdleExpiresAt.IsZero() && !now.Before(s.IdleExpiresAt)
}

// AbsoluteExpiry returns the non-extendable expiration bound.
func (s Session) AbsoluteExpiry() time.Time {
	if s.AbsoluteExpiresAt.IsZero() {
		return s.ExpiresAt
	}
	return s.AbsoluteExpiresAt
}

// SessionOptions controls optional session issuance fields. TTL zero uses the
// configured session TTL.
type SessionOptions struct {
	Audience Audience
	TTL      time.Duration
	Metadata SessionMetadata
}

// SessionTokens is returned when a session is issued or refreshed with a
// refresh token.
type SessionTokens struct {
	SessionToken string
	RefreshToken string
}

// RefreshPolicy configures refresh-token sessions. Session token lifetime is
// the Auth session TTL; MaxLifetime caps the entire session.
type RefreshPolicy struct {
	TokenTTL    time.Duration
	MaxLifetime time.Duration
}
