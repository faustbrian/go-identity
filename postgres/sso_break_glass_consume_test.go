package postgres

import (
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func breakGlassConsumeFixture(t testing.TB) (identity.CommandBinding, SSOBreakGlassConsumeIntent) {
	t.Helper()
	commandID := func() identity.CommandID {
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	op := SSOBreakGlassConsumeOperation()
	c := commandID()
	binding := identity.CommandBinding{CommandID: c, TenantID: "tenant-a", UserID: "named-recipient",
		ActorID: "native-sso-recovery", ActorKind: authorization.SubjectServiceAccount, RecordID: "organization-a",
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		PolicyID: "authorization-policy", PolicyVersion: 9, CorrelationID: string(c)}
	return binding, SSOBreakGlassConsumeIntent{PolicyVersion: 7, IssuanceCommandID: commandID(),
		PreAuthID: identity.PreAuthTransactionID(commandID()), CapabilityID: string(commandID()), SessionID: commandID()}
}

func breakGlassConsumePlanFixture(t testing.TB) (identity.CommandBinding, SSOBreakGlassConsumeIntent, identity.Command, CommandPlan) {
	t.Helper()
	b, intent := breakGlassConsumeFixture(t)
	fields, err := SSOBreakGlassConsumeFields(intent)
	if err != nil {
		t.Fatal(err)
	}
	op, owner := SSOBreakGlassConsumeOperation(), SSOBreakGlassConsumeDescriptor()
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields})
	if err != nil {
		t.Fatal(err)
	}
	proofOwner := ContributorDescriptor{Owner: "capability/postgres", ContractID: "capability.one-use", Version: 1}
	plan := CommandPlan{SubjectType: "organization", SSOBreakGlassPolicyVersion: intent.PolicyVersion, SSOBreakGlassConsumption: &intent,
		Feature: &FeatureRegistration{Contributor: owner, Operation: op},
		Contributors: []ContributorDescriptor{
			{Owner: "identity/postgres", ContractID: "identity.domain", Version: 1},
			{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1}, owner, proofOwner},
		Audits: []AuditPlan{{EventType: "identity.sso.use_break_glass", SchemaVersion: 1, BindingDigest: [32]byte{1}, RetentionClass: "protected",
			RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 1024, MaxAggregateBytes: 1024, Required: true}},
		Capability: &CapabilityPlan{CapabilityID: intent.CapabilityID, Purpose: "identity.sso.break-glass.consume", ExpiresAt: time.Date(2026, 11, 29, 12, 15, 0, 0, time.UTC),
			MaxUses: 1, ReplayDigest: [32]byte{2}, ReplayKeyVersion: 1, ProofFingerprint: [32]byte{3}},
	}
	return b, intent, command, plan
}

func TestSSOBreakGlassConsumePlanIsUseAuditOnly(t *testing.T) {
	b, _, command, plan := breakGlassConsumePlanFixture(t)
	wire, err := encodeFeaturePlan(b, [32]byte{1}, plan)
	if err != nil {
		t.Fatal("closed consume declaration rejected", err)
	}
	restored, err := decodeFeaturePlan(b, [32]byte{1}, wire)
	if err != nil || restored.Lifecycle != nil || restored.Capability == nil || *restored.Capability != *plan.Capability ||
		!validSSOBreakGlassConsumeCommand(command, restored) {
		t.Fatal("retained plan lost one-use proof, use-only audit or unchanged enforcement version", err)
	}
	for _, tt := range []struct {
		name   string
		mutate func(*CommandPlan)
	}{
		{"missing proof", func(p *CommandPlan) { p.Capability = nil }},
		{"issuance audit", func(p *CommandPlan) {
			p.Audits = append([]AuditPlan(nil), p.Audits...)
			p.Audits[0].EventType = "identity.sso.issue_break_glass"
		}},
		{"policy transition", func(p *CommandPlan) {
			p.Lifecycle = &LifecyclePlan{EventType: "sso.policy.changed", BeforeVersion: 7, AfterVersion: 8}
		}},
		{"wrong purpose", func(p *CommandPlan) {
			wrong := *p.Capability
			wrong.Purpose = "identity.magic-link.consume"
			p.Capability = &wrong
		}},
		{"unsigned expiry precision", func(p *CommandPlan) {
			wrong := *p.Capability
			wrong.ExpiresAt = wrong.ExpiresAt.Add(time.Microsecond)
			p.Capability = &wrong
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			candidate := plan
			tt.mutate(&candidate)
			if _, err := encodeFeaturePlan(b, [32]byte{1}, candidate); err == nil {
				t.Fatal("foreign effect or missing custody entered the consume wire profile")
			}
		})
	}
	plan.SSOBreakGlassPolicyVersion++
	if validSSOBreakGlassConsumeCommand(command, plan) {
		t.Fatal("declaration substituted another original enforcement revision")
	}
}

func TestSSOBreakGlassRecoveryEffectCannotExtendOriginalExpiry(t *testing.T) {
	issued := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	original := SSOBreakGlassRecoveryEffect{IssuedAt: issued, ExpiresAt: issued.Add(4 * time.Minute), PreAuthExpiresAt: issued.Add(4 * time.Minute)}
	capExpiry := issued.Add(4 * time.Minute)
	if !validSSOBreakGlassEffectLifetime(original, capExpiry) {
		t.Fatal("exact earliest deadline denied")
	}
	extended := original
	extended.ExpiresAt = extended.ExpiresAt.Add(time.Microsecond)
	if validSSOBreakGlassEffectLifetime(extended, capExpiry.Add(time.Second)) ||
		validSSOBreakGlassEffectLifetime(original, capExpiry.Add(-time.Microsecond)) {
		t.Fatal("recovery effect renewed original pre-auth or grant lifetime")
	}
	tooLong := SSOBreakGlassRecoveryEffect{IssuedAt: issued, ExpiresAt: issued.Add(5*time.Minute + time.Microsecond), PreAuthExpiresAt: issued.Add(6 * time.Minute)}
	if validSSOBreakGlassEffectLifetime(tooLong, issued.Add(6*time.Minute)) {
		t.Fatal("recovery effect exceeded its independent fixed ceiling")
	}
}

func TestSSOBreakGlassRecoveryEffectPreservesBrowserNanoseconds(t *testing.T) {
	issued := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	browser := issued.Add(4*time.Minute + 831*time.Nanosecond)
	grant := issued.Add(5 * time.Minute)
	effect := SSOBreakGlassRecoveryEffect{IssuedAt: issued, ExpiresAt: browser, PreAuthExpiresAt: browser}
	if !validSSOBreakGlassEffectLifetime(effect, grant) {
		t.Fatal("original nanosecond browser deadline was rejected")
	}
	effect.ExpiresAt = effect.ExpiresAt.Add(time.Nanosecond)
	if validSSOBreakGlassEffectLifetime(effect, grant) {
		t.Fatal("recovery effect extended the original deadline by one nanosecond")
	}
}

func TestSSOBreakGlassConsumeBindsOriginalGrantBrowserAndNewSession(t *testing.T) {
	binding, intent := breakGlassConsumeFixture(t)
	fields, err := SSOBreakGlassConsumeFields(intent)
	if err != nil {
		t.Fatal(err)
	}
	op := SSOBreakGlassConsumeOperation()
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: fields})
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := decodeSSOBreakGlassConsume(command); !ok || got != intent {
		t.Fatal("lost original issue, flow, recipient-bound capability or recovery session identity")
	}
	if binding.PolicyVersion == intent.PolicyVersion || binding.UserID == identity.UserID(binding.ActorID) {
		t.Fatal("fixture collapsed distinct authorization and enforcement scopes")
	}
}

func TestSSOBreakGlassConsumeRejectsForeignActorsAndFlows(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*identity.CommandBinding, *SSOBreakGlassConsumeIntent)
	}{
		{"human actor", func(b *identity.CommandBinding, _ *SSOBreakGlassConsumeIntent) {
			b.ActorKind = authorization.SubjectUser
		}},
		{"user as acting service", func(b *identity.CommandBinding, _ *SSOBreakGlassConsumeIntent) {
			b.ActorID = identity.ActorID(b.UserID)
		}},
		{"different correlation", func(b *identity.CommandBinding, _ *SSOBreakGlassConsumeIntent) { b.CorrelationID = "other" }},
		{"current command as issuer", func(b *identity.CommandBinding, i *SSOBreakGlassConsumeIntent) { i.IssuanceCommandID = b.CommandID }},
		{"using the browser flow as a session", func(_ *identity.CommandBinding, i *SSOBreakGlassConsumeIntent) {
			i.SessionID = identity.CommandID(i.PreAuthID)
		}},
		{"invalid original flow", func(_ *identity.CommandBinding, i *SSOBreakGlassConsumeIntent) { i.PreAuthID = "noncanonical" }},
		{"invalid capability", func(_ *identity.CommandBinding, i *SSOBreakGlassConsumeIntent) { i.CapabilityID = "noncanonical" }},
		{"zero policy", func(_ *identity.CommandBinding, i *SSOBreakGlassConsumeIntent) { i.PolicyVersion = 0 }},
		{"no policy successor", func(_ *identity.CommandBinding, i *SSOBreakGlassConsumeIntent) { i.PolicyVersion = ^uint64(0) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, i := breakGlassConsumeFixture(t)
			tc.mutate(&b, &i)
			fields, err := SSOBreakGlassConsumeFields(i)
			if err != nil {
				return
			}
			command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: SSOBreakGlassConsumeOperation(), Fields: fields})
			if err != nil {
				return
			}
			if _, ok := decodeSSOBreakGlassConsume(command); ok {
				t.Fatal("accepted a foreign recovery consumption command")
			}
		})
	}
}
