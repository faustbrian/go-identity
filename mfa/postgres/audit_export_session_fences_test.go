package mfapostgres

import (
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestAuditExportSessionFactorConsumerRequiresExactAuditOnlyHumanScope(t *testing.T) {
	feature := kernel.AuditExportRegistration()
	binding := identity.CommandBinding{
		CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", TenantID: "tenant-a", UserID: "user-a",
		ActorID: "user-a", ActorKind: authorization.SubjectUser,
		OperationID: feature.Operation.OperationID, SchemaID: feature.Operation.SchemaID, SchemaVersion: feature.Operation.SchemaVersion,
		PolicyID: "audit-access", PolicyVersion: 1, CorrelationID: "AAAAAAAAAAAAAAAAAAAAAQ", RecordID: "Investigation-1",
	}
	if err := binding.ValidateFor(feature.Operation); err != nil {
		t.Fatal("invalid test scope", err)
	}
	if !auditExportSessionFactorConsumer(binding, feature, kernel.LifecyclePlan{}) {
		t.Fatal("exact audit-only human export was rejected before live factor checks")
	}
	for name, edit := range map[string]func(*identity.CommandBinding, *kernel.FeatureRegistration, *kernel.LifecyclePlan){
		"foreign contributor": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Contributor.Owner = "identity/session/postgres"
		},
		"foreign contributor contract": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Contributor.ContractID = "identity.session.store"
		},
		"foreign contributor version": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Contributor.Version++
		},
		"foreign operation owner": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.Owner = "identity/session"
		},
		"foreign operation": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.OperationID = "identity.session.revoke-one"
			f.Operation.OperationID = b.OperationID
		},
		"foreign schema": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.SchemaID = "alternate-export"
			f.Operation.SchemaID = b.SchemaID
		},
		"foreign schema version": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.SchemaVersion++
			f.Operation.SchemaVersion++
		},
		"changed record requirement": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.RecordRequirement = identity.FeatureRecordOmitted
		},
		"changed version policy": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.VersionPolicy = identity.FeatureVersionSequential
		},
		"missing tenant": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.TenantID = ""
		},
		"missing user": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.UserID = ""
		},
		"other actor": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.ActorID = "other-user"
		},
		"service actor": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.ActorKind = authorization.SubjectServiceAccount
		},
		"anonymous flow": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.AnonymousFlowID = "anonymous-flow"
		},
		"invalid command": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.CommandID = "not-a-command"
			b.CorrelationID = string(b.CommandID)
		},
		"missing policy": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.PolicyVersion = 0
		},
		"foreign correlation": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.CorrelationID = "other-command"
		},
		"missing investigation": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.RecordID = ""
		},
		"invalid investigation": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.RecordID = "investigation\x7f"
		},
		"oversized investigation": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.RecordID = strings.Repeat("i", 129)
		},
		"lifecycle event": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, life *kernel.LifecyclePlan) {
			life.EventType = "session.revoked.v1"
		},
		"lifecycle index": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, life *kernel.LifecyclePlan) {
			life.EventIndex = 1
		},
		"lifecycle before": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, life *kernel.LifecyclePlan) {
			life.BeforeVersion = 1
		},
		"lifecycle after": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, life *kernel.LifecyclePlan) {
			life.AfterVersion = 1
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate, registration, life := binding, feature, kernel.LifecyclePlan{}
			edit(&candidate, &registration, &life)
			if auditExportSessionFactorConsumer(candidate, registration, life) {
				t.Fatal("non-export or changed audit-only scope acquired live factor eligibility")
			}
		})
	}
}
