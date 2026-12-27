package postgres

import (
	"context"
	"testing"
)

type testCompromiseConsumer struct {
	descriptor ContributorDescriptor
	consumer   string
}

func (c *testCompromiseConsumer) Descriptor() ContributorDescriptor  { return c.descriptor }
func (c *testCompromiseConsumer) PasswordCompromiseConsumer() string { return c.consumer }
func (*testCompromiseConsumer) ApplyPasswordCompromiseConsumer(context.Context, Work) (StatusConsumerOutcome, error) {
	return StatusConsumerApplied, nil
}
func (*testCompromiseConsumer) RecoverParticipant(context.Context, RecoveryWork) (RecoveryStatus, error) {
	return RecoveryNotCommitted, nil
}

// Plans carry as many consumers as the registry composes; each is checked by
// name, so a fourth consumer is refused for its name, never for a count.
func TestPasswordCompromiseConsumersAreCheckedByName(t *testing.T) {
	feature := ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}
	consumer := func(contract, name string) *testCompromiseConsumer {
		return &testCompromiseConsumer{ContributorDescriptor{Owner: "test/consumer", ContractID: contract, Version: 1}, name}
	}
	base := []Contributor{consumer("session", "identity/session"), consumer("mfa", "identity/mfa"), consumer("capability", "capability/postgres")}
	for name, test := range map[string]struct {
		extra []Contributor
		valid bool
	}{
		"every synchronous consumer":  {valid: true},
		"a duplicate fourth consumer": {extra: []Contributor{consumer("session-again", "identity/session")}},
		"an asynchronous fourth":      {extra: []Contributor{consumer("audit", "audit")}},
		"an unknown fourth and fifth": {extra: []Contributor{consumer("x", "identity/unknown"), consumer("y", "identity/other")}},
	} {
		r, err := NewContributorRegistry(append(append([]Contributor(nil), base...), test.extra...))
		if err != nil {
			t.Fatal(name, err)
		}
		entries, err := r.selectContributors(r.Descriptors())
		if err != nil {
			t.Fatal(name, err)
		}
		if got := validatePasswordCompromiseConsumers(r, feature, entries) == nil; got != test.valid {
			t.Fatal(name, "admitted", got)
		}
	}
}
