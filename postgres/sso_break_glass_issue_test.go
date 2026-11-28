package postgres

import (
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

func breakGlassIssueFixture(t testing.TB) (identity.CommandBinding, SSOBreakGlassIssueIntent, identity.Command, CommandPlan) {
	t.Helper()
	op, descriptor := SSOBreakGlassIssueOperation(), SSOBreakGlassIssueDescriptor()
	binding := identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant-a",
		UserID: "named-recipient", ActorID: "issuing-owner", ActorKind: authorization.SubjectUser, RecordID: "organization-a",
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: "org-sso-break-glass",
		PolicyVersion: 9, CorrelationID: "original-correlation"}
	intent := SSOBreakGlassIssueIntent{PolicyVersion: 7, IssuedAt: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC), ReasonDigest: [32]byte{1}}
	fields, err := SSOBreakGlassIssueFields(intent)
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: fields})
	if err != nil {
		t.Fatal(err)
	}
	issuer := ContributorDescriptor{Owner: "capability/postgres", ContractID: "capability.issuance", Version: 1}
	plan := CommandPlan{
		Feature: &FeatureRegistration{Contributor: descriptor, Operation: op}, SubjectType: "organization",
		Contributors: []ContributorDescriptor{{Owner: "identity/postgres", ContractID: "identity.domain", Version: 1}, descriptor,
			{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1}, issuer},
		Audits: []AuditPlan{{EventType: "identity.sso.issue_break_glass", SchemaVersion: 1, BindingDigest: [32]byte{1}, RetentionClass: "protected", RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 1024, MaxAggregateBytes: 1024, Required: true}},
		CapabilityIssuance: &CapabilityIssuancePlan{Contributor: issuer, Grants: []CapabilityPlan{{CapabilityID: "capability-a", Purpose: "identity.sso.break-glass.consume",
			ExpiresAt: intent.IssuedAt.Add(15 * time.Minute), MaxUses: 1, ReplayDigest: [32]byte{2}, ReplayKeyVersion: 1, ProofFingerprint: [32]byte{3}}}},
	}
	return binding, intent, command, plan
}

func TestSSOBreakGlassIssuePlanIsExactAuditOnly(t *testing.T) {
	b, _, command, plan := breakGlassIssueFixture(t)
	fingerprint := [32]byte{1}
	if !validSSOBreakGlassIssuePlan(b, plan) || !validSSOBreakGlassIssueCommand(command, plan) {
		t.Fatal("exact scope, audit and named grant denied")
	}
	encoded, err := encodeFeaturePlan(b, fingerprint, plan)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := decodeFeaturePlan(b, fingerprint, encoded)
	if err != nil || restored.Lifecycle != nil || !validSSOBreakGlassIssuePlan(b, restored) {
		t.Fatal("stored plan lost its issuance-only shape", err)
	}
	for name, mutate := range map[string]func(*CommandPlan){
		"consume audit": func(p *CommandPlan) { p.Audits[0].EventType = "identity.sso.use_break_glass" },
		"lifecycle effect": func(p *CommandPlan) {
			p.Lifecycle = &LifecyclePlan{EventType: "sso.policy.changed", BeforeVersion: 7, AfterVersion: 8}
		},
		"shorter grant": func(p *CommandPlan) {
			p.CapabilityIssuance.Grants[0].ExpiresAt = p.CapabilityIssuance.Grants[0].ExpiresAt.Add(-time.Second)
		},
		"another purpose": func(p *CommandPlan) { p.CapabilityIssuance.Grants[0].Purpose = "identity.password.reset-complete" },
	} {
		t.Run(name, func(t *testing.T) {
			_, _, cmd, candidate := breakGlassIssueFixture(t)
			mutate(&candidate)
			if validSSOBreakGlassIssueCommand(cmd, candidate) {
				t.Fatal("changed plan treated as original issuance")
			}
		})
	}
}

func TestSSOBreakGlassIssueGrantPreservesTheNamedOriginalAuthority(t *testing.T) {
	b, intent, _, _ := breakGlassIssueFixture(t)
	original := capability.Payload{Version: 1, Tenant: string(b.TenantID), Subject: string(b.UserID), Resource: b.RecordID,
		Audiences: []string{"identity.sso.break-glass"}, Operation: "identity.sso.break-glass.consume", CorrelationID: b.CorrelationID,
		IssuedAt: intent.IssuedAt, NotBefore: intent.IssuedAt, ExpiresAt: intent.IssuedAt.Add(15 * time.Minute),
		MaxUses: 1, Caveats: map[string]string{"sso.break-glass.policy-version": "7"}}
	if !validSSOBreakGlassIssueGrant(b, intent, original) {
		t.Fatal("named original grant denied")
	}
	for name, mutate := range map[string]func(*capability.Payload){
		"another signed version":                      func(p *capability.Payload) { p.Version++ },
		"another tenant":                              func(p *capability.Payload) { p.Tenant = "tenant-b" },
		"issuer as recipient":                         func(p *capability.Payload) { p.Subject = string(b.ActorID) },
		"another organization":                        func(p *capability.Payload) { p.Resource = "organization-b" },
		"ordinary audience":                           func(p *capability.Payload) { p.Audiences = []string{"identity"} },
		"authorization policy instead of enforcement": func(p *capability.Payload) { p.Caveats = map[string]string{"sso.break-glass.policy-version": "9"} },
		"bearer":     func(p *capability.Payload) { p.Bearer = true },
		"replayable": func(p *capability.Payload) { p.MaxUses = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := original
			mutate(&candidate)
			if validSSOBreakGlassIssueGrant(b, intent, candidate) {
				t.Fatal("scope substitution accepted")
			}
		})
	}
}
