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

// Session is a server-side session. The bearer token itself is never stored.
type Session struct {
	ID         string
	IdentityID string
	AMR        AMR
	CreatedAt  time.Time
	ExpiresAt  time.Time
}

func (s Session) Expired(now time.Time) bool {
	return !now.Before(s.ExpiresAt)
}
