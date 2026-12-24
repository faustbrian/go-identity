package mfapostgres

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestTOTPSessionFactorConsumerRequiresExactNativeRotation(t *testing.T) {
	operation := identity.FeatureOperation{Owner: "identity/session", OperationID: "identity.session.refresh", SchemaID: "session-refresh", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	registration := kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.store", Version: 1}, Operation: operation}
	binding := identity.CommandBinding{
		CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", TenantID: "tenant-a", UserID: "user-a",
		ActorID: "user-a", ActorKind: authorization.SubjectUser,
		OperationID: operation.OperationID, SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion,
		PolicyID: "session-policy", PolicyVersion: 1, CorrelationID: "correlation-a", RecordID: "original-session",
	}
	lifecycle := kernel.LifecyclePlan{EventType: "session.rotated.v1", BeforeVersion: 7, AfterVersion: 8}
	if err := binding.ValidateFor(operation); err != nil {
		t.Fatal("invalid rotation fixture", err)
	}
	t.Run("exact original session rotation reaches current factor checks", func(t *testing.T) {
		if !nativeTOTPSessionFactorConsumer(binding, registration, lifecycle) {
			t.Fatal("native self rotation rejected before current TOTP enrollment and aggregate authority checks")
		}
	})
	for name, edit := range map[string]func(*identity.CommandBinding, *kernel.FeatureRegistration, *kernel.LifecyclePlan){
		"foreign contributor": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Contributor.Owner = "identity/mfa/postgres"
		},
		"foreign contributor contract": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Contributor.ContractID = "identity.mfa"
		},
		"foreign contributor version": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Contributor.Version++
		},
		"foreign operation owner": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.Owner = "identity/mfa"
		},
		"foreign operation": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.OperationID = "identity.session.update"
			f.Operation.OperationID = b.OperationID
		},
		"foreign schema": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.SchemaID = "session-update"
			f.Operation.SchemaID = b.SchemaID
		},
		"foreign schema version": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.SchemaVersion++
			f.Operation.SchemaVersion++
		},
		"foreign version policy": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.VersionPolicy = identity.FeatureVersionSnapshotImport
		},
		"mismatched binding operation": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.OperationID = "identity.session.update"
		},
		"mismatched binding schema": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.SchemaID = "session-update"
		},
		"mismatched binding schema version": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.SchemaVersion++
		},
		"missing record": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.RecordID = ""
		},
		"malformed record": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.RecordID = "not a session"
		},
		"record omitted policy": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.RecordRequirement = identity.FeatureRecordOmitted
		},
		"anonymous subject policy": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
		},
		"other user actor": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.ActorID = "user-b"
		},
		"service actor": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.ActorKind = authorization.SubjectServiceAccount
		},
		"missing tenant": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.TenantID = ""
		},
		"missing user": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.UserID = ""
		},
		"anonymous flow": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.AnonymousFlowID = "flow-a"
		},
		"invalid command": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.CommandID = "invalid"
		},
		"missing policy": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.PolicyVersion = 0
		},
		"link command": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.LinkMode = 1
		},
		"different lifecycle": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, life *kernel.LifecyclePlan) {
			life.EventType = "session.revoked.v1"
		},
		"missing lifecycle": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, life *kernel.LifecyclePlan) {
			*life = kernel.LifecyclePlan{}
		},
		"different event index": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, life *kernel.LifecyclePlan) {
			life.EventIndex++
		},
		"zero source version": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, life *kernel.LifecyclePlan) {
			life.BeforeVersion = 0
			life.AfterVersion = 1
		},
		"unchanged version": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, life *kernel.LifecyclePlan) {
			life.AfterVersion = life.BeforeVersion
		},
		"skipped version": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, life *kernel.LifecyclePlan) {
			life.AfterVersion++
		},
		"version overflow": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, life *kernel.LifecyclePlan) {
			life.BeforeVersion = ^uint64(0)
			life.AfterVersion = 0
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate, feature, life := binding, registration, lifecycle
			edit(&candidate, &feature, &life)
			if nativeTOTPSessionFactorConsumer(candidate, feature, life) {
				t.Fatal("changed native rotation scope acquired current TOTP factor eligibility")
			}
		})
	}
}

func TestTOTPSessionFactorConsumerPreservesNativeRevokeOne(t *testing.T) {
	feature := kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.store", Version: 1}, Operation: identity.FeatureOperation{Owner: "identity/session"}}
	binding := identity.CommandBinding{OperationID: "identity.session.revoke-one"}
	if !nativeTOTPSessionFactorConsumer(binding, feature, kernel.LifecyclePlan{}) {
		t.Fatal("existing native revoke-one scope was changed")
	}
}

func TestTOTPSessionFactorConsumerAdmitsOnlySelfOrganizationSelection(t *testing.T) {
	operation := identity.FeatureOperation{Owner: "organization", OperationID: "identity.organization.active-set", SchemaID: "organization-active-selection", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	registration := kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "organization/postgres", ContractID: "organization.membership", Version: 1}, Operation: operation}
	binding := identity.CommandBinding{
		CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", TenantID: "tenant-a", UserID: "user-a",
		ActorID: "user-a", ActorKind: authorization.SubjectUser,
		OperationID: operation.OperationID, SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion,
		PolicyID: "organization", PolicyVersion: 1, CorrelationID: "correlation-a", RecordID: "session-a",
	}
	lifecycle := kernel.LifecyclePlan{EventType: "session.organization_changed.v1", BeforeVersion: 3, AfterVersion: 4}
	if !nativeTOTPSessionFactorConsumer(binding, registration, lifecycle) {
		t.Fatal("self-session organization selection refused before its factor checks")
	}
	for name, edit := range map[string]func(*identity.CommandBinding, *kernel.FeatureRegistration, *kernel.LifecyclePlan){
		"invitation contributor": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Contributor.ContractID = "organization.invitation"
		},
		"another operation": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.OperationID, b.OperationID = "identity.organization.archive", "identity.organization.archive"
		},
		"another schema": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.SchemaID, b.SchemaID = "organization-lifecycle", "organization-lifecycle"
		},
		"actor for another user": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.ActorID = "admin-a"
		},
		"service actor": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.ActorKind = authorization.SubjectServiceAccount
		},
		"no session record": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.RecordID = ""
		},
		"other event": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.EventType = "session.rotated.v1"
		},
		"skipped version": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.AfterVersion++
		},
		"zero source version": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.BeforeVersion, l.AfterVersion = 0, 1
		},
	} {
		t.Run(name, func(t *testing.T) {
			b, f, l := binding, registration, lifecycle
			edit(&b, &f, &l)
			if nativeTOTPSessionFactorConsumer(b, f, l) {
				t.Fatal("organization selection consumer admitted", name)
			}
		})
	}
}
