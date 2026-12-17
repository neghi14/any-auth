package password

import (
	"fmt"

	"github.com/alexedwards/argon2id"
)

const (
	// minMemory is 19 MiB, a commonly recommended Argon2id baseline.
	minMemory = 19 * 1024
	// maxMemory caps a single hash at 4 GiB so a typo cannot exhaust memory.
	maxMemory = 4 * 1024 * 1024
	// maxIterations bounds the cost of a single hash.
	maxIterations = 20
	minSaltLength = 16
	minKeyLength  = 32
)

// Params configures Argon2id hashing. Fields mirror argon2id.Params; a zero
// field means "use the corresponding value from DefaultParams".
type Params struct {
	Memory      uint32
	Iterations  uint32
	Parallelism uint8
	SaltLength  uint32
	KeyLength   uint32
}

// DefaultParams returns the package defaults, mirroring argon2id.DefaultParams
// exactly so existing hashes keep verifying without an upgrade.
func DefaultParams() Params {
	d := argon2id.DefaultParams
	return Params{
		Memory:      d.Memory,
		Iterations:  d.Iterations,
		Parallelism: d.Parallelism,
		SaltLength:  d.SaltLength,
		KeyLength:   d.KeyLength,
	}
}

// WithParams configures the Argon2id parameters used when hashing and the
// desired parameters used to decide whether a verified hash needs upgrading.
// Out-of-bounds values are rejected rather than silently lowered.
func WithParams(p Params) Option {
	return func(c *Credential) error {
		normalized, err := normalizeParams(p)
		if err != nil {
			return err
		}
		c.params = normalized
		return nil
	}
}

func normalizeParams(p Params) (Params, error) {
	d := DefaultParams()
	if p.Memory == 0 {
		p.Memory = d.Memory
	}
	if p.Iterations == 0 {
		p.Iterations = d.Iterations
	}
	if p.Parallelism == 0 {
		p.Parallelism = d.Parallelism
	}
	if p.SaltLength == 0 {
		p.SaltLength = d.SaltLength
	}
	if p.KeyLength == 0 {
		p.KeyLength = d.KeyLength
	}

	switch {
	case p.Memory < minMemory || p.Memory > maxMemory:
		return Params{}, fmt.Errorf("password: memory %d KiB out of range [%d,%d]", p.Memory, minMemory, maxMemory)
	case p.Iterations < 1 || p.Iterations > maxIterations:
		return Params{}, fmt.Errorf("password: iterations %d out of range [1,%d]", p.Iterations, maxIterations)
	case p.Parallelism < 1:
		return Params{}, fmt.Errorf("password: parallelism must be at least 1")
	case p.SaltLength < minSaltLength:
		return Params{}, fmt.Errorf("password: salt length %d must be at least %d", p.SaltLength, minSaltLength)
	case p.KeyLength < minKeyLength:
		return Params{}, fmt.Errorf("password: key length %d must be at least %d", p.KeyLength, minKeyLength)
	}
	return p, nil
}

func (p Params) argon2idParams() *argon2id.Params {
	return &argon2id.Params{
		Memory:      p.Memory,
		Iterations:  p.Iterations,
		Parallelism: p.Parallelism,
		SaltLength:  p.SaltLength,
		KeyLength:   p.KeyLength,
	}
}

func (p Params) differs(other Params) bool {
	return p.Memory != other.Memory || p.Iterations != other.Iterations ||
		p.Parallelism != other.Parallelism || p.SaltLength != other.SaltLength ||
		p.KeyLength != other.KeyLength
}

// strongerOrEqual reports whether p is at least as costly as other in every
// security-relevant parameter, so refreshing a hash never weakens it.
func (p Params) strongerOrEqual(other Params) bool {
	return p.Memory >= other.Memory && p.Iterations >= other.Iterations &&
		p.Parallelism >= other.Parallelism &&
		p.SaltLength >= other.SaltLength && p.KeyLength >= other.KeyLength
}
