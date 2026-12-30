package postgres

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	database "github.com/faustbrian/go-postgres"
)

// lazyPool is a pool that never connects, for constructors that validate
// without IO.
func lazyPool(t *testing.T) *database.Pool {
	t.Helper()
	pool, err := database.Connect(context.Background(), database.Config{DSN: "postgres://127.0.0.1:1/unused?sslmode=disable", StartupPolicy: database.StartupLazy})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Shutdown(context.Background()) })
	return pool
}

// The velocity journal accepts each bound at its limit and refuses each
// missing dependency on its own.
func TestNewVelocityJournalBounds(t *testing.T) {
	pool := lazyPool(t)
	keys := make([]risk.CounterDigestKey, 5)
	for i := range keys {
		key, err := risk.NewCounterDigestKey(uint32(9-i), bytes.Repeat([]byte{byte(0x31 + i)}, 32))
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = key
	}
	base := func() VelocityJournalConfig {
		return VelocityJournalConfig{Pool: pool, Schema: "risk_store", Namespace: "journal", JournalKey: bytes.Repeat([]byte{7}, 32), Policy: protectedConfig(t).CommandCounters.Policy, Keys: keys[:1], Timeout: time.Second}
	}
	for name, tc := range map[string]struct {
		change func(*VelocityJournalConfig)
		ok     bool
	}{
		"the base":                 {func(*VelocityJournalConfig) {}, true},
		"a one-minute timeout":     {func(c *VelocityJournalConfig) { c.Timeout = time.Minute }, true},
		"a timeout past a minute":  {func(c *VelocityJournalConfig) { c.Timeout = time.Minute + 1 }, false},
		"a zero timeout":           {func(c *VelocityJournalConfig) { c.Timeout = 0 }, false},
		"four keys":                {func(c *VelocityJournalConfig) { c.Keys = keys[:4] }, true},
		"five keys":                {func(c *VelocityJournalConfig) { c.Keys = keys }, false},
		"no keys":                  {func(c *VelocityJournalConfig) { c.Keys = nil }, false},
		"no pool":                  {func(c *VelocityJournalConfig) { c.Pool = nil }, false},
		"a pool without a backend": {func(c *VelocityJournalConfig) { c.Pool = &database.Pool{} }, false},
		"an invalid schema":        {func(c *VelocityJournalConfig) { c.Schema = "public" }, false},
	} {
		c := base()
		tc.change(&c)
		if _, err := NewVelocityJournal(c); tc.ok != (err == nil) || !tc.ok && !errors.Is(err, risk.ErrInvalidPolicy) {
			t.Fatal("a velocity journal bound moved", name, err)
		}
	}
}

// The user anonymize contributor accepts each bound at its limit and
// refuses a zero version or a zero key on its own.
func TestNewUserAnonymizeContributorBounds(t *testing.T) {
	pool := lazyPool(t)
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{5})
	if err != nil {
		t.Fatal(err)
	}
	many := make(map[uint32]identity.LifecycleAcknowledgementEvidenceKey, 64)
	for version := uint32(1); version <= 64; version++ {
		k, err := identity.NewLifecycleAcknowledgementEvidenceKey(version, [32]byte{byte(version)})
		if err != nil {
			t.Fatal(err)
		}
		many[version] = k
	}
	base := func() UserAnonymizeConfig {
		return UserAnonymizeConfig{Schema: "risk_store", VelocityWindow: time.Hour, MaximumDuration: time.Second,
			ConsumerContract: identitypostgres.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}}, RetentionPolicyVersion: 1,
			CurrentKeyVersion: 5, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: key}}
	}
	for name, tc := range map[string]struct {
		change func(*UserAnonymizeConfig)
		ok     bool
	}{
		"a one-second window":      {func(c *UserAnonymizeConfig) { c.VelocityWindow = time.Second }, true},
		"the maximum window":       {func(c *UserAnonymizeConfig) { c.VelocityWindow = MaximumUserAnonymizeVelocityWindow }, true},
		"a one-millisecond bound":  {func(c *UserAnonymizeConfig) { c.MaximumDuration = time.Millisecond }, true},
		"a five-second bound":      {func(c *UserAnonymizeConfig) { c.MaximumDuration = 5 * time.Second }, true},
		"sixty-four retained keys": {func(c *UserAnonymizeConfig) { c.RetainedKeys = many }, true},
		"a retained key at zero": {func(c *UserAnonymizeConfig) {
			c.RetainedKeys = map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: key, 0: key}
		}, false},
		"a zero retained key": {func(c *UserAnonymizeConfig) {
			c.RetainedKeys = map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: key, 6: {}}
		}, false},
	} {
		c := base()
		tc.change(&c)
		var invalid identity.InvalidInputError
		_, err := NewUserAnonymizeContributor(pool, c)
		if tc.ok != (err == nil) || !tc.ok && (!errors.As(err, &invalid) || invalid.Field != "risk_user_anonymize") {
			t.Fatal("a user anonymize bound moved", name, err)
		}
	}
}
