package postgres

import (
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

// The lockout mutation state accepts each bound at its limit and refuses
// each value past it or missing, alone.
func TestNewLockoutMutationStateBounds(t *testing.T) {
	config := lockoutMutationConfig(t)
	repository, err := NewRepository(config)
	if err != nil {
		t.Fatal(err)
	}
	base := func() LockoutMutationConfig {
		c := *config.LockoutMutations
		c.SigningKeys = map[uint32][32]byte{1: {1}}
		return c
	}
	keys := func(n int) map[uint32][32]byte {
		out := make(map[uint32][32]byte, n)
		for i := 1; i <= n; i++ {
			out[uint32(i)] = [32]byte{byte(i)}
		}
		return out
	}
	for name, tc := range map[string]struct {
		change func(*LockoutMutationConfig)
		ok     bool
	}{
		"the fixture":                     {func(*LockoutMutationConfig) {}, true},
		"a missing authorization":         {func(c *LockoutMutationConfig) { c.Authorization = nil }, false},
		"a nil authorization pointer":     {func(c *LockoutMutationConfig) { c.Authorization = (*lockoutTestPolicy)(nil) }, false},
		"an invalid policy id":            {func(c *LockoutMutationConfig) { c.PolicyID = "" }, false},
		"an invalid namespace":            {func(c *LockoutMutationConfig) { c.AuthorityNamespace = "" }, false},
		"policy revision 0":               {func(c *LockoutMutationConfig) { c.PolicyRevision = 0 }, false},
		"a 20s admission":                 {func(c *LockoutMutationConfig) { c.AdmissionTTL = 20 * time.Second }, true},
		"an admission over 20s":           {func(c *LockoutMutationConfig) { c.AdmissionTTL = 20*time.Second + time.Microsecond }, false},
		"a sub-microsecond admission":     {func(c *LockoutMutationConfig) { c.AdmissionTTL = 10*time.Second + time.Nanosecond }, false},
		"a 5s duration":                   {func(c *LockoutMutationConfig) { c.MaximumDuration = 5 * time.Second }, true},
		"a duration over 5s":              {func(c *LockoutMutationConfig) { c.MaximumDuration = 5*time.Second + time.Microsecond }, false},
		"duration 0":                      {func(c *LockoutMutationConfig) { c.MaximumDuration = 0 }, false},
		"a duration equal to admission":   {func(c *LockoutMutationConfig) { c.AdmissionTTL, c.MaximumDuration = time.Second, time.Second }, true},
		"a duration over admission":       {func(c *LockoutMutationConfig) { c.AdmissionTTL, c.MaximumDuration = time.Second, 2*time.Second }, false},
		"no signing keys":                 {func(c *LockoutMutationConfig) { c.SigningKeys = nil }, false},
		"16 signing keys":                 {func(c *LockoutMutationConfig) { c.SigningKeys = keys(16) }, true},
		"17 signing keys":                 {func(c *LockoutMutationConfig) { c.SigningKeys = keys(17) }, false},
		"current version 0":               {func(c *LockoutMutationConfig) { c.CurrentSigningKeyVersion = 0 }, false},
		"a signing key version 0":         {func(c *LockoutMutationConfig) { c.SigningKeys = map[uint32][32]byte{0: {2}, 1: {1}} }, false},
		"a zero signing key":              {func(c *LockoutMutationConfig) { c.SigningKeys = map[uint32][32]byte{1: {1}, 2: {}} }, false},
		"a current version without a key": {func(c *LockoutMutationConfig) { c.CurrentSigningKeyVersion = 2 }, false},
	} {
		c := base()
		tc.change(&c)
		_, err := newLockoutMutationState(c, repository.counterPolicy)
		if tc.ok != (err == nil) || err != nil && !errors.Is(err, risk.ErrInvalidPolicy) {
			t.Fatal("lockout mutation state", name, err)
		}
	}
}
