package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
)

func TestRiskPolicySelectionBindsNativeActualPolicyAndSameKeys(t *testing.T) {
	cfg := policyChangeConfig(t)
	a, err := NewRiskPolicyChangeAuthority(cfg)
	if err != nil {
		t.Fatal(err)
	}
	selection, err := a.SelectPolicy(cfg.Current)
	if err != nil {
		t.Fatal(err)
	}
	native := protectedConfig(t)
	native.ManagedPolicy = &selection
	if _, err := NewRepository(native); err != nil {
		t.Fatal("actual current selection rejected", err)
	}
	for _, edit := range []func(*Config){
		func(c *Config) { selected, _ := a.SelectPolicy(cfg.Next); c.ManagedPolicy = &selected },
		func(c *Config) {
			policy, _ := c.CommandCounters.Policy.WithSSODomainChallenge()
			c.CommandCounters.Policy = policy
		},
		func(c *Config) {
			key, _ := risk.NewEvidenceKey(1, bytes.Repeat([]byte{0x61}, 32), bytes.Repeat([]byte{0x62}, 32))
			c.EvidenceKeys = []risk.EvidenceKey{key}
		},
	} {
		invalid := protectedConfig(t)
		invalid.ManagedPolicy = &selection
		edit(&invalid)
		if _, err := NewRepository(invalid); !errors.Is(err, risk.ErrInvalidPolicy) {
			t.Fatal("foreign native definition/key custody accepted", err)
		}
	}
}

func policyChangeConfig(t *testing.T) RiskPolicyChangeConfig {
	t.Helper()
	base := protectedConfig(t)
	current := base.CommandCounters.Policy
	next, err := current.TightenAuthenticationLimit(9)
	if err != nil {
		t.Fatal(err)
	}
	return RiskPolicyChangeConfig{Schema: "risk_store", TenantID: "AgICAgICAgICAgICAgICAg", RiskPolicyID: "BAQEBAQEBAQEBAQEBAQEBA", PolicyID: "risk-policy", PolicyVersion: 1, AuthorityNamespace: "risk-policy-service", MaximumDuration: 2 * time.Second, Current: current, Next: next, Generation: 1, DigestKeyReference: "evidence-linkage-v1", DigestKeyGeneration: 1, EvidenceKeys: base.EvidenceKeys}
}

func policyChangeBinding(c RiskPolicyChangeConfig) identity.CommandBinding {
	op := identity.RiskPolicyChangeOperation()
	id := identity.CommandID("AQEBAQEBAQEBAQEBAQEBAQ")
	return identity.CommandBinding{CommandID: id, TenantID: c.TenantID, ActorID: "AwMDAwMDAwMDAwMDAwMDAw", ActorKind: authorization.SubjectServiceAccount, RecordID: string(c.RiskPolicyID), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: c.PolicyID, PolicyVersion: c.PolicyVersion, CorrelationID: string(id)}
}

func TestRiskPolicyChangeExecutorRequiresActualRuntime(t *testing.T) {
	if _, err := NewRiskPolicyChangeExecutor(RiskPolicyChangeExecutorConfig{}); !errors.Is(err, risk.ErrInvalidPolicy) {
		t.Fatal("unbound policy runtime admitted", err)
	}
}

func TestRiskCurrentPolicyZeroHasNoObservation(t *testing.T) {
	if (RiskCurrentPolicy{}).Valid() {
		t.Fatal("zero metadata acquired native currentness")
	}
	if _, err := (&RiskPolicyChangeExecutor{}).CurrentPolicy(context.Background()); err == nil {
		t.Fatal("unbound runtime returned current selection")
	}
}

func TestRiskPolicyChangeBindsActualSuccessorAndOriginalAuthority(t *testing.T) {
	config := policyChangeConfig(t)
	a, err := NewRiskPolicyChangeAuthority(config)
	if err != nil {
		t.Fatal(err)
	}
	binding := policyChangeBinding(config)
	command, err := a.PrepareChange(binding, 1, 7)
	if err != nil {
		t.Fatal(err)
	}
	spec, event, epoch, before, err := a.decode(command)
	if err != nil || spec.Binding != binding || event == "" || string(event) == string(binding.CommandID) || epoch != 7 || before != 1 {
		t.Fatal("original authority/change intent lost", err)
	}
	for _, policy := range []risk.Policy{config.Current, config.Next} {
		selection, err := a.SelectPolicy(policy)
		if err != nil || !selection.Valid() || selection.Binding() != policy.Binding() {
			t.Fatal("concrete configured policy selection lost", err)
		}
	}
	foreign := protectedConfig(t).CommandCounters.Policy
	foreign, err = foreign.WithSSODomainChallenge()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.SelectPolicy(foreign); !errors.Is(err, risk.ErrInvalidPolicy) {
		t.Fatal("foreign same-version definition selected", err)
	}
	reg := kernel.RiskPolicyChangeRegistration()
	plan := kernel.CommandPlan{Feature: &reg, SubjectType: "risk_policy", Lifecycle: &kernel.LifecyclePlan{EventType: string(identity.LifecycleRiskPolicyChangedV1), BeforeVersion: 1, AfterVersion: 2, CanonicalEventID: event}, Audits: []kernel.AuditPlan{{EventType: spec.Operation.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, RetentionClass: "protected", RetentionPolicyVersion: 1}}}
	if err := a.ValidateFeatureCommand(command, plan); err != nil {
		t.Fatal(err)
	}
	plan.Lifecycle.CanonicalEventID = ""
	if a.ValidateFeatureCommand(command, plan) == nil {
		t.Fatal("policy change lost original canonical event")
	}
	if _, err := a.ApplyFeature(context.Background(), kernel.Work{}, command); err == nil {
		t.Fatal("policy change escaped original Work")
	}
}

func TestRiskPolicyChangeRejectsForeignScopeAndUnboundedGeneration(t *testing.T) {
	for _, edit := range []func(*RiskPolicyChangeConfig){
		func(c *RiskPolicyChangeConfig) { c.Next = c.Current },
		func(c *RiskPolicyChangeConfig) { c.Generation = 0 },
		func(c *RiskPolicyChangeConfig) { c.Generation = ^uint64(0) },
		func(c *RiskPolicyChangeConfig) { c.DigestKeyReference = "" },
		func(c *RiskPolicyChangeConfig) { c.DigestKeyGeneration = 0 },
		func(c *RiskPolicyChangeConfig) { c.EvidenceKeys = nil },
		func(c *RiskPolicyChangeConfig) { c.RiskPolicyID = "foreign" },
	} {
		invalid := policyChangeConfig(t)
		edit(&invalid)
		if _, err := NewRiskPolicyChangeAuthority(invalid); !errors.Is(err, risk.ErrInvalidPolicy) {
			t.Fatal("invalid policy authority admitted", err)
		}
	}
	config := policyChangeConfig(t)
	a, _ := NewRiskPolicyChangeAuthority(config)
	for _, edit := range []func(*identity.CommandBinding){
		func(b *identity.CommandBinding) { b.TenantID = "BQUFBQUFBQUFBQUFBQUFBQ" },
		func(b *identity.CommandBinding) { b.RecordID = "BQUFBQUFBQUFBQUFBQUFBQ" },
		func(b *identity.CommandBinding) { b.PolicyVersion++ },
		func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectUser },
	} {
		binding := policyChangeBinding(config)
		edit(&binding)
		if _, err := a.PrepareChange(binding, 1, 7); err == nil {
			t.Fatal("foreign authority prepared change")
		}
	}
	for _, value := range []any{config, a} {
		if text := fmt.Sprintf("%#v", value); !strings.Contains(text, "redacted") {
			t.Fatal("startup custody exposed")
		}
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("startup custody serialized")
		}
	}
}
