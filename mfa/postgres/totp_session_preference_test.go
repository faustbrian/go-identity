package mfapostgres

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func TestTOTPSessionFactorConsumerRequiresExactNativePreference(t *testing.T) {
	for _, kind := range []session.LastLoginMethodPreferenceKind{session.LastLoginMethodOptIn, session.LastLoginMethodClear, session.LastLoginMethodWithdraw} {
		operation, _ := kind.Operation()
		t.Run(operation.OperationID, func(t *testing.T) {
			binding := identity.CommandBinding{
				CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", ActorKind: authorization.SubjectUser,
				OperationID: operation.OperationID, SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion,
				PolicyID: "session-policy", PolicyVersion: 1, CorrelationID: "correlation-a",
			}
			feature := kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "session.last-login-method-preference", Version: 1}, Operation: operation}
			life := kernel.LifecyclePlan{EventType: operation.OperationID + ".v1"}
			if err := binding.ValidateFor(operation); err != nil {
				t.Fatal(err)
			}
			if !nativeTOTPSessionFactorConsumer(binding, feature, life) {
				t.Error("exact current self preference cannot reach original confirmed TOTP fence")
			}
			for name, mutate := range map[string]func(*identity.CommandBinding, *kernel.FeatureRegistration, *kernel.LifecyclePlan){
				"owner": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					f.Contributor.Owner = "identity/mfa/postgres"
				},
				"contract": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					f.Contributor.ContractID = "identity.session.store"
				},
				"contributor-version": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					f.Contributor.Version++
				},
				"operation-owner": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					f.Operation.Owner = "identity/mfa"
				},
				"other-operation": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
					b.OperationID = "identity.session.last-method-get"
					f.Operation.OperationID = b.OperationID
					l.EventType = b.OperationID + ".v1"
				},
				"schema": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					b.SchemaID = "session-refresh"
					f.Operation.SchemaID = b.SchemaID
				},
				"schema-version": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					b.SchemaVersion++
					f.Operation.SchemaVersion++
				},
				"mismatched-operation": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					b.OperationID = "identity.session.refresh"
				},
				"record-policy": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					f.Operation.RecordRequirement = identity.FeatureRecordRequired
				},
				"record-id": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					b.RecordID = "other-session"
				},
				"version-policy": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					f.Operation.VersionPolicy = identity.FeatureVersionSnapshotImport
				},
				"anonymous-policy": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					f.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
				},
				"foreign-actor": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					b.ActorID = "other-user"
				},
				"service-actor": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					b.ActorKind = authorization.SubjectServiceAccount
				},
				"missing-user": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					b.UserID = ""
				},
				"missing-tenant": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					b.TenantID = ""
				},
				"invalid-command": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					b.CommandID = "invalid"
				},
				"anonymous-flow": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					b.AnonymousFlowID = "flow-a"
				},
				"missing-policy": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					b.PolicyVersion = 0
				},
				"link": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					b.LinkMode = 1
				},
				"event-type": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
					l.EventType = "session.created.v1"
				},
				"event-index": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
					l.EventIndex++
				},
				"before-version": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
					l.BeforeVersion = 1
				},
				"after-version": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
					l.AfterVersion = 1
				},
			} {
				t.Run(name, func(t *testing.T) {
					b, f, l := binding, feature, life
					mutate(&b, &f, &l)
					if nativeTOTPSessionFactorConsumer(b, f, l) {
						t.Fatal("foreign or changed preference acquired current factor eligibility")
					}
				})
			}
		})
	}
}
