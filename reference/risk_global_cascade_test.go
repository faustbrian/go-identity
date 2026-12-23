package reference

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpostgres "github.com/faustbrian/go-identity/risk/postgres"
)

// The risk global cascade consumer exists only over an ephemeral velocity
// graph's own journal and native owner.
func TestRiskGlobalCascadeRequiresTheVelocityGraph(t *testing.T) {
	config := RiskGlobalCascadeConfiguration{Contract: kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}}, RiskSchemas: []string{"risk_store"}, Freshness: time.Minute}
	var forbidden identity.ForbiddenError
	if g, err := (StoreSet{}).RiskGlobalCascade(config); !errors.As(err, &forbidden) || g != nil {
		t.Fatal("zero store set composed a risk global cascade", err)
	}
	// A durable PostgreSQL-only store set has no velocity owner to observe.
	_, deps, _ := serverFixture(t)
	policy, key := durableRiskGlobalFixturePolicy(t)
	durable, err := ComposeStores(StoreConfiguration{DurableAdmission: &DurableAdmissionConfiguration{Schema: "risk_store", Namespace: "reference", Policy: policy, Keys: []risk.CounterDigestKey{key}, ReplayKey: bytes.Repeat([]byte{10}, 32), Tenants: []string{"tenant"}, MaximumRecords: 1000, Timeout: time.Second}}, deps)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = durable.Close(ctx)
	})
	if g, err := durable.RiskGlobalCascade(config); !errors.As(err, &forbidden) || g != nil {
		t.Fatal("durable store set composed a risk global cascade", err)
	}
	var g *RiskGlobalCascade
	if err := g.Checkpoint(t.Context(), riskpostgres.GlobalCompromiseCascade, kernel.RiskGlobalConsumerScope{}); err == nil {
		t.Fatal("nil consumer checkpointed")
	}
	if _, err := g.Acknowledge(t.Context(), riskpostgres.GlobalCompromiseCascade, kernel.RiskGlobalConsumerScope{}); err == nil {
		t.Fatal("nil consumer acknowledged")
	}
	if g.Contract() != (kernel.StatusConsumerContract{}) {
		t.Fatal("nil consumer reported a contract")
	}
	if s := fmt.Sprintf("%v", &RiskGlobalCascade{}); s != "reference.RiskGlobalCascade(redacted)" {
		t.Fatal("consumer formatting not redacted", s)
	}
}

func durableRiskGlobalFixturePolicy(t *testing.T) (risk.Policy, risk.CounterDigestKey) {
	t.Helper()
	policy, err := risk.NewPolicy(risk.PolicyConfig{Version: 3, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}, Profiles: []risk.Profile{
		{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: 5 * time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: 5 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
		{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: 15 * time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
		{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Hour, Limit: 20, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
		{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2, RequiredSignals: []string{"velocity"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	key, err := risk.NewCounterDigestKey(1, bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return policy, key
}
