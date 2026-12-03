package postgres

import (
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func privacyDownloadIssuancePlanFixture(t *testing.T) (identity.CommandBinding, CommandPlan) {
	t.Helper()
	op, owner := PrivacyExportDownloadIssuanceOperation(), PrivacyExportDownloadIssuanceDescriptor()
	subject, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	export, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	binding := identity.CommandBinding{
		CommandID: commandID, TenantID: identity.TenantID(subject), UserID: identity.UserID(subject),
		ActorID: identity.ActorID(subject), ActorKind: authorization.SubjectUser, RecordID: string(export),
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		PolicyID: "privacy-download", PolicyVersion: 4, CorrelationID: "privacy-download-test",
	}
	issuer := ContributorDescriptor{Owner: "capability/postgres", ContractID: "capability.issuance", Version: 1}
	grant, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	return binding, CommandPlan{
		PrivacyExportDownloadGeneration: 7,
		SubjectType:                     "privacy_export",
		Feature:                         &FeatureRegistration{Contributor: owner, Operation: op},
		Contributors: []ContributorDescriptor{
			{Owner: "identity/postgres", ContractID: "identity.domain", Version: 1},
			owner,
			{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1},
			issuer,
		},
		Audits: []AuditPlan{{EventType: "identity.privacy_export.issue_download_capability", SchemaVersion: 1,
			BindingDigest: [32]byte{1}, RetentionClass: "protected", RetentionPolicyVersion: 1,
			RequiredRecordCount: 1, MaxRecordBytes: 1024, MaxAggregateBytes: 1024, Required: true}},
		CapabilityIssuance: &CapabilityIssuancePlan{Contributor: issuer, Grants: []CapabilityPlan{{
			CapabilityID: string(grant), Purpose: "identity.privacy-export.download", MaxUses: 1,
			ExpiresAt: time.Date(2026, 12, 4, 8, 0, 0, 0, time.UTC), ReplayDigest: [32]byte{2}, ReplayKeyVersion: 1, ProofFingerprint: [32]byte{3},
		}}},
	}
}

func TestPrivacyDownloadIssuancePlanRetainsExactOriginalGeneration(t *testing.T) {
	binding, plan := privacyDownloadIssuancePlanFixture(t)
	wire, err := encodeFeaturePlan(binding, [32]byte{1}, plan)
	if err != nil {
		t.Fatal("exact audit-only issuance plan was rejected", err)
	}
	got, err := decodeFeaturePlan(binding, [32]byte{1}, wire)
	if err != nil || got.PrivacyExportDownloadGeneration != 7 || got.Lifecycle != nil || got.CapabilityIssuance == nil ||
		len(got.CapabilityIssuance.Grants) != 1 || got.CapabilityIssuance.Grants[0] != plan.CapabilityIssuance.Grants[0] ||
		len(got.Audits) != 1 || got.Audits[0] != plan.Audits[0] {
		t.Fatal("journal plan did not retain the unchanged artifact generation and exact protected effects", err)
	}
	for _, variant := range []struct {
		name   string
		change func(*identity.CommandBinding, *CommandPlan)
	}{
		{"missing original generation", func(_ *identity.CommandBinding, p *CommandPlan) { p.PrivacyExportDownloadGeneration = 0 }},
		{"other audit", func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Audits[0].EventType = "identity.privacy_export.download"
		}},
		{"outbox effect", func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Lifecycle = &LifecyclePlan{EventType: "identity.privacy_export.download", BeforeVersion: 7, AfterVersion: 8}
		}},
		{"second grant", func(_ *identity.CommandBinding, p *CommandPlan) {
			second := p.CapabilityIssuance.Grants[0]
			second.CapabilityID = "another-grant"
			second.ReplayDigest = [32]byte{9}
			p.CapabilityIssuance.Grants = append(p.CapabilityIssuance.Grants, second)
		}},
		{"other grant purpose", func(_ *identity.CommandBinding, p *CommandPlan) {
			p.CapabilityIssuance.Grants[0].Purpose = "identity.password.reset-complete"
		}},
		{"non-self actor", func(b *identity.CommandBinding, _ *CommandPlan) { b.ActorID = "unrelated-actor" }},
	} {
		t.Run(variant.name, func(t *testing.T) {
			b, candidate := privacyDownloadIssuancePlanFixture(t)
			variant.change(&b, &candidate)
			if _, err := encodeFeaturePlan(b, [32]byte{1}, candidate); err == nil {
				t.Fatal("changed issuance accepted as the exact closed plan")
			}
		})
	}
}

func TestPrivacyDownloadPreparationOnlyAddsOneExactGrant(t *testing.T) {
	binding, final := privacyDownloadIssuancePlanFixture(t)
	original := final
	original.CapabilityIssuance = nil
	original.Contributors = original.Contributors[:len(original.Contributors)-1]
	if !preparationRetainsDeclaration(original) || !preparationFinalDeclaration(binding, original, final) {
		t.Fatal("original audit-only preparation could not become its exact final one-use plan")
	}
	changed := final
	changed.PrivacyExportDownloadGeneration++
	if preparationFinalDeclaration(binding, original, changed) {
		t.Fatal("preparation silently substituted the original publication generation")
	}
	changed = final
	changed.Audits = append([]AuditPlan(nil), final.Audits...)
	changed.Audits[0].BindingDigest[0] ^= 1
	if preparationFinalDeclaration(binding, original, changed) {
		t.Fatal("preparation silently substituted the protected audit binding")
	}
	if preparationFinalDeclaration(binding, final, final) {
		t.Fatal("preparation accepted a pre-minted grant")
	}
}

func TestPrivacyDownloadIssuanceRecoveryOnlyReportsOriginalGeneration(t *testing.T) {
	b, plan := privacyDownloadIssuancePlanFixture(t)
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{
		Binding: b, Operation: PrivacyExportDownloadIssuanceOperation(),
		Fields: []identity.FeatureField{{Name: "publication.generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 7}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	claim, err := prepareClaim(command, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := claimFingerprint([32]byte{1}, claim.canonical)
	wire, err := encodeFeaturePlan(b, fingerprint, plan)
	if err != nil {
		t.Fatal(err)
	}
	state, class, resultVersion := "committed", "committed", int32(1)
	now := time.Date(2026, 12, 4, 7, 45, 0, 0, time.UTC)
	until := now.Add(time.Second)
	original := commandObservation{tenant: string(b.TenantID), purpose: b.OperationID, scope: claim.safeFields,
		state: &state, now: now, until: &until, plan: wire, fingerprint: fingerprint[:], class: &class, resultVersion: &resultVersion}
	query, _ := queryInputs(b)
	for _, version := range []uint64{7, 8} {
		observed := original
		observed.result, err = encodeJournalResult(claim, identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audit-a",
			Feature: &identity.FeatureReceipt{Operation: PrivacyExportDownloadIssuanceOperation(), BeforeVersion: version, AfterVersion: version}})
		if err != nil {
			t.Fatal("test result must be structurally valid", err)
		}
		got, err := commandReceipt(query, observed, nil)
		if version == 7 {
			if err != nil || got.Outcome != identity.CommitOutcomeCommitted || got.Feature == nil || got.Feature.AfterVersion != 7 {
				t.Fatal("original committed generation was not recovered", err)
			}
		} else if err == nil || got.Outcome != identity.CommitOutcomeInvalid {
			t.Fatal("recovery disclosed an unchanged but different generation")
		}
	}
}
