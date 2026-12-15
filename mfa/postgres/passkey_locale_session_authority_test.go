package mfapostgres

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestPasskeyLocalePreferenceFactorConsumerRequiresExactMutation(t *testing.T) {
	feature := kernel.FeatureRegistration{
		Contributor: kernel.ContributorDescriptor{Owner: "identity/i18n/postgres", ContractID: "identity.i18n.preference", Version: 1},
		Operation:   identity.FeatureOperation{Owner: "identity/i18n", OperationID: "identity.i18n.set", SchemaID: "identity.i18n.preference.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
	}
	binding := identity.CommandBinding{
		CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", ActorKind: authorization.SubjectUser,
		OperationID: feature.Operation.OperationID, SchemaID: feature.Operation.SchemaID, SchemaVersion: feature.Operation.SchemaVersion,
		PolicyID: "locale-policy", PolicyVersion: 1, CorrelationID: "AAAAAAAAAAAAAAAAAAAAAQ", RecordID: "user-a",
	}
	if err := binding.ValidateFor(feature.Operation); err != nil {
		t.Fatal("invalid native preference test binding", err)
	}
	life := kernel.LifecyclePlan{EventType: "identity.i18n.preference.updated.v1", AfterVersion: 1}
	for _, before := range []uint64{0, 4, ^uint64(0) - 1} {
		sequential := life
		sequential.BeforeVersion, sequential.AfterVersion = before, before+1
		if !localePreferenceSessionFactorConsumer(binding, feature, sequential) {
			t.Fatal("valid sequential preference versions were confused with session versions", before)
		}
	}
	for name, edit := range map[string]func(*identity.CommandBinding, *kernel.FeatureRegistration, *kernel.LifecyclePlan){
		"operation owner": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.Owner = "passkey"
		},
		"operation": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.OperationID = "identity.i18n.get"
			b.OperationID = f.Operation.OperationID
		},
		"schema": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.SchemaID = "identity.i18n.resolve.native-v1"
			b.SchemaID = f.Operation.SchemaID
		},
		"schema version": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.SchemaVersion = 2
			b.SchemaVersion = 2
		},
		"record requirement": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.RecordRequirement = identity.FeatureRecordOmitted
		},
		"version policy": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.VersionPolicy = identity.FeatureVersionSnapshotImport
		},
		"contributor": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Contributor.Owner = "identity/session/postgres"
		},
		"contributor contract": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Contributor.ContractID = "identity.session.store"
		},
		"contributor version": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Contributor.Version = 2
		},
		"other preference subject": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.RecordID = "other-user"
		},
		"missing binding": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.CommandID = ""
		},
		"binding operation": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.OperationID = "identity.i18n.get"
		},
		"lifecycle": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.EventType = "session.created.v1"
		},
		"event index": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.EventIndex = 1
		},
		"nonsequential versions": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.BeforeVersion, l.AfterVersion = 4, 6
		},
		"unchanged version": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.AfterVersion = 0
		},
		"overflow": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.BeforeVersion, l.AfterVersion = ^uint64(0), 0
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate, registration, lifecycle := binding, feature, life
			edit(&candidate, &registration, &lifecycle)
			if localePreferenceSessionFactorConsumer(candidate, registration, lifecycle) {
				t.Fatal("non-preference registration, subject or lifecycle acquired factor eligibility")
			}
		})
	}
}
