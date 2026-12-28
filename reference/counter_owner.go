package reference

import (
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
)

// selectedCounterOwner is the counter schema and policy the graph selected:
// the PostgreSQL-only durable admission when present, otherwise Velocity.
func selectedCounterOwner(c StoreConfiguration) (string, risk.Policy) {
	if c.DurableAdmission != nil {
		return c.DurableAdmission.Schema, c.DurableAdmission.Policy
	}
	return c.Velocity.Schema, c.Velocity.Native.Policy
}

// countersMatchSelectedOwner requires command counters on the selected
// counter owner's schema and exact policy.
func countersMatchSelectedOwner(c StoreConfiguration, counters riskpg.Config) bool {
	schema, policy := selectedCounterOwner(c)
	return counters.Schema == schema && counters.CommandCounters != nil && counters.CommandCounters.Policy == policy
}
