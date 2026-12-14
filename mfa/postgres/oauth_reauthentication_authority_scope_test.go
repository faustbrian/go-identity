package mfapostgres

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func oauthReauthenticationFactorScopeFixture(t testing.TB, callback bool) (identity.CommandBinding, kernel.FeatureRegistration, kernel.LifecyclePlan, session.SessionSpec) {
	t.Helper()
	record, err := oauthReauthenticationFactorSession(t).Bindings()
	if err != nil {
		t.Fatal(err)
	}
	op := kernel.OAuthRPReauthenticationStartOperation()
	contributor := kernel.ContributorDescriptor{Owner: "identity/oauth/postgres", ContractID: "identity.oauth.rp-initiation", Version: 1}
	life := kernel.LifecyclePlan{EventType: "oauth.rp_transaction.created.v1", AfterVersion: 1}
	if callback {
		op = identity.OAuthReauthenticationOperation()
		contributor.ContractID = "identity.oauth.reauthentication"
		life.EventType = "oauth.reauthenticated.v1"
	}
	binding := identity.CommandBinding{
		CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", TenantID: record.TenantID, UserID: record.UserID,
		ActorID: identity.ActorID(record.UserID), ActorKind: authorization.SubjectUser,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		RecordID: "AAAAAAAAAAAAAAAAAAAAAg", PolicyID: "provider-reauthentication", PolicyVersion: 1,
	}
	binding.CorrelationID = string(binding.CommandID)
	if callback {
		binding.RecordID = string(binding.CommandID)
	}
	if err := binding.ValidateFor(op); err != nil {
		t.Fatal("invalid original feature fixture", err)
	}
	return binding, kernel.FeatureRegistration{Contributor: contributor, Operation: op}, life, record
}

func TestOAuthReauthenticationFactorScopeIsExact(t *testing.T) {
	for _, callback := range []bool{false, true} {
		name := "start"
		if callback {
			name = "callback"
		}
		t.Run(name, func(t *testing.T) {
			binding, feature, life, record := oauthReauthenticationFactorScopeFixture(t, callback)
			if err := oauthReauthenticationFactorScope(binding, feature, life, record); err != nil {
				t.Fatal("exact native original scope refused", err)
			}
			for variant, mutate := range map[string]func(*identity.CommandBinding, *kernel.FeatureRegistration, *kernel.LifecyclePlan){
				"foreign tenant": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					b.TenantID = "foreign"
				},
				"foreign user": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					b.UserID, b.ActorID = "foreign", "foreign"
				},
				"different actor": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					b.ActorID = "foreign"
				},
				"service actor": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					b.ActorKind = authorization.SubjectServiceAccount
				},
				"anonymous flow": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					b.AnonymousFlowID = "foreign"
				},
				"missing record": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					b.RecordID = ""
				},
				"invalid command": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					b.CommandID = "invalid"
				},
				"missing policy": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					b.PolicyVersion = 0
				},
				"missing correlation": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					b.CorrelationID = ""
				},
				"schema alias": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					f.Operation.SchemaID += ".alias"
					b.SchemaID = f.Operation.SchemaID
				},
				"schema version": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					f.Operation.SchemaVersion++
					b.SchemaVersion = f.Operation.SchemaVersion
				},
				"operation owner": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					f.Operation.Owner = "foreign"
				},
				"contributor owner": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					f.Contributor.Owner = "foreign/postgres"
				},
				"contributor contract": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					f.Contributor.ContractID += ".alias"
				},
				"contributor version": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					f.Contributor.Version++
				},
				"lifecycle event": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
					l.EventType = "session.created.v1"
				},
				"lifecycle index": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
					l.EventIndex = 1
				},
				"lifecycle before": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
					l.BeforeVersion = 1
				},
				"lifecycle after": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
					l.AfterVersion = 2
				},
				"revoke consumer": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
					f.Operation = session.RevokeOneOperation()
					b.OperationID, b.SchemaID = f.Operation.OperationID, f.Operation.SchemaID
					f.Contributor = kernel.ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.store", Version: 1}
					*l = kernel.LifecyclePlan{EventType: "session.revoked.v1", BeforeVersion: 1, AfterVersion: 2}
				},
				"audit consumer": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
					*f = kernel.AuditExportRegistration()
					b.OperationID, b.SchemaID = f.Operation.OperationID, f.Operation.SchemaID
					*l = kernel.LifecyclePlan{}
				},
				"ordinary RP link start": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
					command, registration, life := oauthLinkStartFactorFixture(t)
					*b, *f, *l = command.Binding, registration, life
				},
				"crossed lifecycle": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
					if callback {
						l.EventType = "oauth.rp_transaction.created.v1"
					} else {
						l.EventType = "oauth.reauthenticated.v1"
					}
				},
				"crossed contract": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					if callback {
						f.Contributor.ContractID = "identity.oauth.rp-initiation"
					} else {
						f.Contributor.ContractID = "identity.oauth.reauthentication"
					}
				},
			} {
				t.Run(variant, func(t *testing.T) {
					b, f, l := binding, feature, life
					mutate(&b, &f, &l)
					if err := oauthReauthenticationFactorScope(b, f, l, record); err == nil {
						t.Fatal("foreign feature, lifecycle or original session acquired factor eligibility")
					}
				})
			}
		})
	}
}
