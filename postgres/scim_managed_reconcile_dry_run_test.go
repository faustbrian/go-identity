package postgres

import (
	"context"
	"crypto/sha256"
	"math"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func scimManagedReconcileDryRunFixture(t *testing.T) (identity.CommandBinding, identity.Command, CommandPlan) {
	t.Helper()
	registration := SCIMManagedReconcileDryRunRegistration()
	if registration != (FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "scim/postgres", ContractID: "identity.scim.managed-reconcile", Version: 1},
		Operation: identity.FeatureOperation{Owner: "scim", OperationID: "identity.scim.connection-reconcile",
			SchemaID: "identity.scim.connection-reconcile.managed-v1", SchemaVersion: 1,
			RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged},
	}) {
		t.Fatal("dry-run changed the original native owner, schema or unchanged-version policy")
	}
	binding := identity.CommandBinding{
		CommandID: "AAAAAAAAAAAAAAAAAAAABA", TenantID: "AAAAAAAAAAAAAAAAAAAAAg", UserID: "AAAAAAAAAAAAAAAAAAAABQ",
		ActorID: "AAAAAAAAAAAAAAAAAAAABQ", ActorKind: authorization.SubjectUser, RecordID: "AAAAAAAAAAAAAAAAAAAAAQ",
		OperationID: registration.Operation.OperationID, SchemaID: registration.Operation.SchemaID, SchemaVersion: 1,
		PolicyID: "reconcile-policy", PolicyVersion: 3, CorrelationID: "AAAAAAAAAAAAAAAAAAAABA",
	}
	cursor := sha256.Sum256(nil)
	limits := sha256.Sum256([]byte("original-effective-limits"))
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{
		Binding: binding, Operation: registration.Operation,
		Fields: []identity.FeatureField{
			{Name: "organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "AAAAAAAAAAAAAAAAAAAAAw"}},
			{Name: "connection", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: binding.RecordID}},
			{Name: "expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 7}},
			{Name: "mode", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 1}},
			{Name: "cursor", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: cursor[:]}},
			{Name: "cursor-bytes", Value: identity.FeatureValue{Kind: identity.FeatureUint64}},
			{Name: "limit", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 2}},
			{Name: "configuration", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "reconcile-profile"}},
			{Name: "effective-limits", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: limits[:]}},
			{Name: "provider", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "provider"}},
		},
	})
	if err != nil {
		t.Fatal("original dry-run command fixture is invalid", err)
	}
	digest := securityAuditScopeDigest(binding, &registration.Operation, "scim_connection", binding.RecordID,
		audit.ActorHuman, "identity-feature-audit-binding-v1")
	plan := CommandPlan{
		SCIMReconcileDryRunVersion: 7, Feature: &registration, SubjectType: "scim_connection",
		Contributors: []ContributorDescriptor{
			{Owner: "identity/postgres", ContractID: "identity.domain", Version: 1},
			registration.Contributor,
			{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1},
		},
		Audits: []AuditPlan{{EventType: "identity.scim.connection-reconcile", SchemaVersion: 1, BindingDigest: digest,
			RetentionPolicyVersion: 17, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384,
			Required: true, RetentionClass: "protected"}},
	}
	return binding, command, plan
}

func TestSCIMManagedReconcileDryRunRetainsOnlyExactProtectedAudit(t *testing.T) {
	binding, _, plan := scimManagedReconcileDryRunFixture(t)
	fingerprint := [32]byte{1}
	wire, err := encodeFeaturePlan(binding, fingerprint, plan)
	if err != nil {
		t.Fatal("dry-run requires neither a lifecycle mutation nor an outbox participant", err)
	}
	decoded, err := decodeFeaturePlan(binding, fingerprint, wire)
	if err != nil {
		t.Fatal("exact native dry-run plan cannot recover", err)
	}
	decoded.Digest = [32]byte{}
	if !reflect.DeepEqual(decoded, plan) {
		t.Fatal("retained dry-run lost its original positive version, native ownership or protected event")
	}

	for _, variant := range []struct {
		name string
		edit func(*identity.CommandBinding, *CommandPlan)
	}{
		{"zero scope version", func(_ *identity.CommandBinding, p *CommandPlan) { p.SCIMReconcileDryRunVersion = 0 }},
		{"foreign schema", func(b *identity.CommandBinding, p *CommandPlan) {
			b.SchemaID += ".foreign"
			p.Feature.Operation.SchemaID = b.SchemaID
		}},
		{"foreign native owner", func(_ *identity.CommandBinding, p *CommandPlan) { p.Feature.Contributor.ContractID += ".foreign" }},
		{"another actor", func(b *identity.CommandBinding, _ *CommandPlan) { b.ActorID = "AAAAAAAAAAAAAAAAAAAABg" }},
		{"service actor", func(b *identity.CommandBinding, _ *CommandPlan) { b.ActorKind = authorization.SubjectServiceAccount }},
		{"another connection", func(b *identity.CommandBinding, _ *CommandPlan) { b.RecordID = "AAAAAAAAAAAAAAAAAAAABg" }},
		{"wrong subject", func(_ *identity.CommandBinding, p *CommandPlan) { p.SubjectType = "scim_user" }},
		{"another event", func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Audits[0].EventType = "identity.scim.connection-update"
		}},
		{"unprotected retention", func(_ *identity.CommandBinding, p *CommandPlan) { p.Audits[0].RetentionClass = "standard" }},
		{"another event slot", func(_ *identity.CommandBinding, p *CommandPlan) { p.Audits[0].EventIndex = 1 }},
		{"foreign audit digest", func(_ *identity.CommandBinding, p *CommandPlan) { p.Audits[0].BindingDigest[0] ^= 0x80 }},
		{"extra audit", func(_ *identity.CommandBinding, p *CommandPlan) { p.Audits = append(p.Audits, p.Audits[0]) }},
		{"optional audit", func(_ *identity.CommandBinding, p *CommandPlan) { p.Audits[0].Required = false }},
		{"lifecycle mutation", func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Lifecycle = &LifecyclePlan{EventType: "scim_connection.updated.v1", BeforeVersion: 7, AfterVersion: 8}
		}},
		{"capability consumption", func(_ *identity.CommandBinding, p *CommandPlan) { p.Capability = &CapabilityPlan{} }},
		{"capability issuance", func(_ *identity.CommandBinding, p *CommandPlan) { p.CapabilityIssuance = &CapabilityIssuancePlan{} }},
		{"delivery effect", func(_ *identity.CommandBinding, p *CommandPlan) { p.Delivery = &DeliveryPlan{} }},
		{"core identity update", func(_ *identity.CommandBinding, p *CommandPlan) { p.SCIMUserUpdate = &SCIMUserUpdatePlan{} }},
		{"foreign identity support", func(_ *identity.CommandBinding, p *CommandPlan) { p.Contributors[0].ContractID = "identity.other" }},
		{"foreign identity revision", func(_ *identity.CommandBinding, p *CommandPlan) { p.Contributors[0].Version++ }},
		{"foreign audit support", func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Contributors[2].ContractID = "identity.other_audit"
		}},
		{"outbox support", func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Contributors = append(p.Contributors, ContributorDescriptor{Owner: "outbox/postgres", ContractID: "identity.lifecycle", Version: 1})
		}},
	} {
		t.Run(variant.name, func(t *testing.T) {
			changedBinding, _, changedPlan := scimManagedReconcileDryRunFixture(t)
			variant.edit(&changedBinding, &changedPlan)
			if candidate, err := encodeFeaturePlan(changedBinding, fingerprint, changedPlan); err == nil || len(candidate) != 0 {
				t.Fatal("foreign ownership or an undeclared effect acquired a retained dry-run plan")
			}
		})
	}
}

func TestSCIMManagedReconcileDryRunDoesNotRelaxOtherFeatureEffects(t *testing.T) {
	_, command, plan := featurePlanFixture(t)
	spec, _ := command.Feature()
	if _, err := encodeFeaturePlan(spec.Binding, [32]byte{1}, plan); err != nil {
		t.Fatal("ordinary lifecycle feature fixture must remain valid", err)
	}
	withoutLifecycle := plan
	withoutLifecycle.Lifecycle = nil
	if wire, err := encodeFeaturePlan(spec.Binding, [32]byte{1}, withoutLifecycle); err == nil || len(wire) != 0 {
		t.Fatal("closed SCIM dry-run exception allowed an unrelated feature to omit its lifecycle")
	}
	plan.SCIMReconcileDryRunVersion = 7
	if wire, err := encodeFeaturePlan(spec.Binding, [32]byte{1}, plan); err == nil || len(wire) != 0 {
		t.Fatal("unrelated lifecycle feature acquired a SCIM dry-run scope revision")
	}
}

func TestSCIMManagedReconcileDryRunCommandBindsOriginalSelector(t *testing.T) {
	for _, version := range []uint64{1, 7, math.MaxUint64} {
		_, command, plan := scimManagedReconcileDryRunFixture(t)
		spec, _ := command.Feature()
		for i := range spec.Fields {
			if spec.Fields[i].Name == "expected-version" {
				spec.Fields[i].Value.Uint64 = version
			}
		}
		plan.SCIMReconcileDryRunVersion = version
		command, err := identity.NewFeatureCommand(spec)
		if err != nil {
			t.Fatal("positive unchanged version command is invalid", err)
		}
		if err := validateFeatureCommand(&scimDryRunAdmissionParticipant{}, command, plan); err != nil {
			t.Fatal("exact original dry-run selector denied", version, err)
		}
	}

	for _, variant := range []struct {
		name string
		edit func(*identity.FeatureCommandSpec, *CommandPlan)
	}{
		{"apply mode", func(s *identity.FeatureCommandSpec, _ *CommandPlan) { scimDryRunSetUint(s, "mode", 2) }},
		{"unknown mode", func(s *identity.FeatureCommandSpec, _ *CommandPlan) { scimDryRunSetUint(s, "mode", 3) }},
		{"other expected version", func(s *identity.FeatureCommandSpec, _ *CommandPlan) { scimDryRunSetUint(s, "expected-version", 8) }},
		{"unversioned selector", func(s *identity.FeatureCommandSpec, _ *CommandPlan) { scimDryRunSetUint(s, "expected-version", 0) }},
		{"other retained version", func(_ *identity.FeatureCommandSpec, p *CommandPlan) { p.SCIMReconcileDryRunVersion++ }},
		{"other actor", func(s *identity.FeatureCommandSpec, _ *CommandPlan) { s.Binding.ActorID = "AAAAAAAAAAAAAAAAAAAABg" }},
		{"other connection target", func(s *identity.FeatureCommandSpec, _ *CommandPlan) { s.Binding.RecordID = "AAAAAAAAAAAAAAAAAAAABg" }},
		{"foreign schema", func(s *identity.FeatureCommandSpec, _ *CommandPlan) {
			s.Operation.SchemaID += ".foreign"
			s.Binding.SchemaID = s.Operation.SchemaID
		}},
		{"undeclared selector field", func(s *identity.FeatureCommandSpec, _ *CommandPlan) {
			s.Fields = append(s.Fields, identity.FeatureField{Name: "apply", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 1}})
		}},
		{"lifecycle effect", func(_ *identity.FeatureCommandSpec, p *CommandPlan) {
			p.Lifecycle = &LifecyclePlan{EventType: "scim_connection.updated.v1", BeforeVersion: 7, AfterVersion: 8}
		}},
	} {
		t.Run(variant.name, func(t *testing.T) {
			_, command, plan := scimManagedReconcileDryRunFixture(t)
			spec, _ := command.Feature()
			variant.edit(&spec, &plan)
			changed, err := identity.NewFeatureCommand(spec)
			if err != nil {
				t.Fatal("negative case must reach the root's closed dry-run guard", err)
			}
			if err := validateFeatureCommand(&scimDryRunAdmissionParticipant{}, changed, plan); err == nil {
				t.Fatal("native validation callback admitted a changed original selector or mutation effect")
			}
		})
	}
}

func scimDryRunSetUint(spec *identity.FeatureCommandSpec, name string, value uint64) {
	for i := range spec.Fields {
		if spec.Fields[i].Name == name {
			spec.Fields[i].Value.Uint64 = value
			return
		}
	}
}

func TestSCIMManagedReconcileDryRunObservationRequiresOriginalUnchangedVersion(t *testing.T) {
	binding, command, plan := scimManagedReconcileDryRunFixture(t)
	claim, err := prepareClaim(command, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := claimFingerprint([32]byte{1}, claim.canonical)
	wire, err := encodeFeaturePlan(binding, fingerprint, plan)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	until := now.Add(time.Second)
	state, class, resultVersion := "committed", "committed", int32(1)
	base := commandObservation{tenant: string(binding.TenantID), purpose: binding.OperationID, scope: claim.safeFields,
		state: &state, now: now, until: &until, plan: wire, fingerprint: fingerprint[:], class: &class, resultVersion: &resultVersion}
	query, _ := queryInputs(binding)
	for _, variant := range []struct {
		name          string
		before, after uint64
		want          bool
	}{
		{"original unchanged scope", 7, 7, true},
		{"other unchanged scope", 8, 8, false},
		{"advanced scope", 7, 8, false},
	} {
		t.Run(variant.name, func(t *testing.T) {
			observed := base
			observed.result, err = encodeJournalResult(claim, identity.CommandResult{Binding: binding,
				Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audit-a",
				Feature: &identity.FeatureReceipt{Operation: plan.Feature.Operation, BeforeVersion: variant.before, AfterVersion: variant.after}})
			if err != nil {
				t.Fatal("receipt must be structurally valid before comparison to its original dry-run", err)
			}
			got, err := commandReceipt(query, observed, nil)
			if variant.want {
				if err != nil || got.Outcome != identity.CommitOutcomeCommitted || got.Feature == nil ||
					got.Feature.BeforeVersion != 7 || got.Feature.AfterVersion != 7 {
					t.Fatal("original unchanged dry-run receipt lost", err)
				}
			} else if err == nil || got.Outcome != identity.CommitOutcomeInvalid {
				t.Fatal("a different scope revision or mutation was disclosed as the original dry-run", err)
			}
		})
	}
}

type scimDryRunAdmissionParticipant struct{}

func (*scimDryRunAdmissionParticipant) Descriptor() ContributorDescriptor {
	return SCIMManagedReconcileDryRunRegistration().Contributor
}

func (*scimDryRunAdmissionParticipant) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{SCIMManagedReconcileDryRunRegistration().Operation}
}

func (*scimDryRunAdmissionParticipant) ValidateFeatureCommand(identity.Command, CommandPlan) error {
	return nil
}

func (*scimDryRunAdmissionParticipant) ApplyFeature(context.Context, Work, identity.Command) (identity.FeatureReceipt, error) {
	panic("admission-only fixture must not execute native reconciliation")
}

func (*scimDryRunAdmissionParticipant) RecoverParticipant(context.Context, RecoveryWork) (RecoveryStatus, error) {
	panic("admission-only fixture must not fabricate native recovery")
}

func (*scimDryRunAdmissionParticipant) CheckFeatureCommit(context.Context, Work, identity.Command) error {
	panic("admission-only fixture must not claim native final checks")
}
