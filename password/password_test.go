package password_test

import (
	"errors"
	"testing"

	"github.com/neghi14/any-auth/password"
)

func TestPolicy(t *testing.T) {
	policy := password.DefaultPolicy()
	for _, tc := range []struct {
		name string
		pass string
		ok   bool
	}{
		{"short", "Ab1", false},
		{"no upper", "abcdefgh12", false},
		{"no lower", "ABCDEFGH12", false},
		{"no digit", "Abcdefghij", false},
		{"valid", "Abcdefgh12", true},
	} {
		err := policy.Validate(tc.pass)
		if tc.ok && err != nil {
			t.Errorf("%s: unexpected error: %v", tc.name, err)
		}
		if !tc.ok && !errors.Is(err, password.ErrWeakPassword) {
			t.Errorf("%s: expected ErrWeakPassword, got %v", tc.name, err)
		}
	}
}
