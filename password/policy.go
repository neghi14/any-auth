package password

import (
	"errors"
	"fmt"
	"unicode"
	"unicode/utf8"
)

// ErrWeakPassword is returned when a password does not satisfy the policy.
var ErrWeakPassword = errors.New("password: does not meet policy")

// Policy describes password requirements. A zero Policy is replaced by
// DefaultPolicy at construction time.
type Policy struct {
	MinLength     int
	MaxLength     int
	RequireUpper  bool
	RequireLower  bool
	RequireDigit  bool
	RequireSymbol bool
}

// DefaultPolicy is a sane baseline: at least 10 characters with upper, lower,
// and digit. Symbol requirements are opt-in because they push users toward
// predictable substitutions.
func DefaultPolicy() Policy {
	return Policy{
		MinLength:    10,
		MaxLength:    128,
		RequireUpper: true,
		RequireLower: true,
		RequireDigit: true,
	}
}

func (p Policy) Validate(plain string) error {
	length := utf8.RuneCountInString(plain)
	if p.MinLength > 0 && length < p.MinLength {
		return fmt.Errorf("%w: must be at least %d characters", ErrWeakPassword, p.MinLength)
	}
	if p.MaxLength > 0 && length > p.MaxLength {
		return fmt.Errorf("%w: must be at most %d characters", ErrWeakPassword, p.MaxLength)
	}
	var upper, lower, digit, symbol bool
	for _, r := range plain {
		switch {
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsLower(r):
			lower = true
		case unicode.IsDigit(r):
			digit = true
		case !unicode.IsSpace(r):
			symbol = true
		}
	}
	switch {
	case p.RequireUpper && !upper:
		return fmt.Errorf("%w: must include an uppercase letter", ErrWeakPassword)
	case p.RequireLower && !lower:
		return fmt.Errorf("%w: must include a lowercase letter", ErrWeakPassword)
	case p.RequireDigit && !digit:
		return fmt.Errorf("%w: must include a digit", ErrWeakPassword)
	case p.RequireSymbol && !symbol:
		return fmt.Errorf("%w: must include a symbol", ErrWeakPassword)
	}
	return nil
}
