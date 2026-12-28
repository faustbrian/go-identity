package reference

import (
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
)

func counterOwnerTestPolicy(t *testing.T, version uint64) risk.Policy {
	t.Helper()
	p, err := risk.NewPolicy(risk.PolicyConfig{Version: version, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}, Profiles: []risk.Profile{
		{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: 5 * time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: 5 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
		{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: 15 * time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
		{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Hour, Limit: 20, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
		{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2, RequiredSignals: []string{"velocity"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// MFA enrollment's counters must be on the selected counter owner: Velocity,
// or the PostgreSQL-only durable admission that replaces it. A mismatched
// schema or policy is refused under either.
func TestMFAEnrollmentCountersFollowTheSelectedCounterOwner(t *testing.T) {
	selected, other := counterOwnerTestPolicy(t, 9), counterOwnerTestPolicy(t, 9)
	counters := func(schema string, p risk.Policy) riskpg.Config {
		return riskpg.Config{Schema: schema, CommandCounters: &risk.CommandCounterPolicyConfig{Policy: p}}
	}
	var velocity StoreConfiguration
	velocity.Velocity.Schema, velocity.Velocity.Native.Policy = "risk_store", selected
	durable := StoreConfiguration{DurableAdmission: &DurableAdmissionConfiguration{Schema: "risk_store", Policy: selected}}
	for name, c := range map[string]StoreConfiguration{"velocity": velocity, "durable": durable} {
		if !countersMatchSelectedOwner(c, counters("risk_store", selected)) {
			t.Fatal(name, "refused counters on its selected owner")
		}
		if countersMatchSelectedOwner(c, counters("risk_store", other)) {
			t.Fatal(name, "accepted a mismatched counter policy")
		}
		if countersMatchSelectedOwner(c, counters("other_store", selected)) {
			t.Fatal(name, "accepted a mismatched counter schema")
		}
		if countersMatchSelectedOwner(c, riskpg.Config{Schema: "risk_store"}) {
			t.Fatal(name, "accepted missing command counters")
		}
	}
	// A durable graph clears Velocity: its zero Velocity policy must not be
	// the one enrollment is held to.
	if countersMatchSelectedOwner(durable, counters("", risk.Policy{})) {
		t.Fatal("durable admission matched the cleared Velocity owner")
	}
}
