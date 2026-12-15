package postgres

import (
	"encoding/base64"
	"strings"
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
		SSOBreakGlassPolicyVersion: intent.PolicyVersion,
		Feature:                    &FeatureRegistration{Contributor: descriptor, Operation: op}, SubjectType: "organization",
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
	if err != nil || restored.Lifecycle != nil || restored.SSOBreakGlassPolicyVersion != plan.SSOBreakGlassPolicyVersion || !validSSOBreakGlassIssuePlan(b, restored) {
		t.Fatal("stored plan lost its issuance-only shape", err)
	}
	for name, mutate := range map[string]func(*CommandPlan){
		"another policy revision": func(p *CommandPlan) { p.SSOBreakGlassPolicyVersion++ },
		"consume audit":           func(p *CommandPlan) { p.Audits[0].EventType = "identity.sso.use_break_glass" },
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

func TestSSOBreakGlassIssueObservationBindsOriginalPolicyVersion(t *testing.T) {
	b, intent, command, plan := breakGlassIssueFixture(t)
	claim, err := prepareClaim(command, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := claimFingerprint([32]byte{1}, claim.canonical)
	wire, err := encodeFeaturePlan(b, fingerprint, plan)
	if err != nil {
		t.Fatal(err)
	}
	now := intent.IssuedAt
	until := now.Add(time.Second)
	state, class, resultVersion := "committed", "committed", int32(1)
	base := commandObservation{tenant: string(b.TenantID), purpose: b.OperationID, scope: claim.safeFields,
		state: &state, now: now, until: &until, plan: wire, fingerprint: fingerprint[:], class: &class, resultVersion: &resultVersion}
	query, _ := queryInputs(b)
	for _, tc := range []struct {
		name    string
		version uint64
		legacy  bool
		want    bool
	}{
		{"exact original", intent.PolicyVersion, false, true},
		{"other unchanged revision", intent.PolicyVersion + 1, false, false},
		{"old plan without original revision", intent.PolicyVersion, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observed := base
			if tc.legacy {
				legacy := plan
				legacy.SSOBreakGlassPolicyVersion = 0
				observed.plan, err = encodeFeaturePlan(b, fingerprint, legacy)
				if err != nil {
					t.Fatal("retain old plan framing", err)
				}
			}
			observed.result, err = encodeJournalResult(claim, identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audit-a",
				Feature: &identity.FeatureReceipt{Operation: SSOBreakGlassIssueOperation(), BeforeVersion: tc.version, AfterVersion: tc.version}})
			if err != nil {
				t.Fatal("test must use a structurally valid unchanged receipt", err)
			}
			got, err := commandReceipt(query, observed, nil)
			if tc.want {
				if err != nil || got.Outcome != identity.CommitOutcomeCommitted || got.Feature == nil ||
					got.Feature.BeforeVersion != intent.PolicyVersion || got.Feature.AfterVersion != intent.PolicyVersion {
					t.Fatal("lost exact original revision", err)
				}
			} else if err == nil || got.Outcome != identity.CommitOutcomeInvalid {
				t.Fatal("disclosed a receipt without its original enforcement revision", err)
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

func TestSSOBreakGlassKeyedIssueGrantUsesCanonicalOrigin(t *testing.T) {
	binding, intent, _, _ := breakGlassIssueFixture(t)
	digest := [32]byte{1}
	const prefix = "sso-issue-keyed-v1_"
	binding.CorrelationID = prefix + base64.RawURLEncoding.EncodeToString(digest[:])
	signed := capability.Payload{
		Version: 1, Tenant: string(binding.TenantID), Subject: string(binding.UserID), Resource: binding.RecordID,
		Audiences: []string{"identity.sso.break-glass"}, Operation: "identity.sso.break-glass.consume",
		CorrelationID: string(binding.CommandID), IssuedAt: intent.IssuedAt, NotBefore: intent.IssuedAt,
		ExpiresAt: intent.IssuedAt.Add(15 * time.Minute), MaxUses: 1,
		Caveats: map[string]string{"sso.break-glass.policy-version": "7"},
	}
	if !validSSOBreakGlassIssueGrant(binding, intent, signed) {
		t.Fatal("original keyed grant did not accept its canonical command origin")
	}
	noncanonical := signed
	noncanonical.CorrelationID = binding.CorrelationID
	if validSSOBreakGlassIssueGrant(binding, intent, noncanonical) {
		t.Fatal("keyed journal correlation substituted for the signed command origin")
	}
	for _, suffix := range []string{"", strings.Repeat("A", 43), strings.Repeat("B", 43), strings.Repeat("A", 42)} {
		invalid := binding
		invalid.CorrelationID = prefix + suffix
		if validSSOBreakGlassIssueGrant(invalid, intent, signed) {
			t.Fatal("an invalid reserved correlation admitted the canonical origin")
		}
	}
}
