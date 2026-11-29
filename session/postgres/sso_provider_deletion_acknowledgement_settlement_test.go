package postgres

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

type providerDeletionAcknowledgementObservationFixture struct {
	scope      SSOProviderDeletionAcknowledgementScope
	binding    identity.CommandBinding
	feature    kernel.FeatureRegistration
	transition kernel.LifecyclePlan
	spec       identity.FeatureCommandSpec
}

func newProviderDeletionAcknowledgementObservationFixture(t *testing.T) providerDeletionAcknowledgementObservationFixture {
	t.Helper()
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	scope := SSOProviderDeletionAcknowledgementScope{
		OrganizationID: "owner-org", ProviderID: "retired-provider", CascadeID: cascade, Generation: 1,
	}
	operation := identity.FeatureOperation{
		Owner: "sso", OperationID: "identity.sso.provider-deletion.settle",
		SchemaID: "sso-provider-deletion-settlement-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser,
		VersionPolicy: identity.FeatureVersionSequential,
	}
	binding := identity.CommandBinding{
		CommandID: commandID, TenantID: "owner-tenant", UserID: "owner-user", ActorID: "owner-user",
		ActorKind: authorization.SubjectUser, OperationID: operation.OperationID, PolicyID: "owner-policy",
		PolicyVersion: 1, SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion,
		CorrelationID: "settlement-correlation", RecordID: scope.ProviderID,
	}
	spec := identity.FeatureCommandSpec{Binding: binding, Operation: operation, Fields: scope.Fields()}
	if _, err := identity.NewFeatureCommand(spec); err != nil {
		t.Fatal("settlement fixture must describe a valid immutable feature command", err)
	}
	return providerDeletionAcknowledgementObservationFixture{
		scope: scope, binding: binding, spec: spec,
		feature: kernel.FeatureRegistration{Operation: operation,
			Contributor: kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-settlement", Version: 1}},
		transition: kernel.LifecyclePlan{EventType: "enterprise_provider.deleted.v1", BeforeVersion: 4, AfterVersion: 5},
	}
}

func TestSSOProviderDeletionAcknowledgementObservationAcceptsExactSettlement(t *testing.T) {
	f := newProviderDeletionAcknowledgementObservationFixture(t)
	if !f.scope.matchesObservationWork(f.binding, f.feature, f.transition, f.spec) {
		t.Fatal("the exact provider-bound terminal settlement must be able to read its session acknowledgement")
	}
}

func TestSSOProviderDeletionAcknowledgementObservationRejectsSettlementDrift(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*providerDeletionAcknowledgementObservationFixture)
	}{
		{"cascade record target", func(f *providerDeletionAcknowledgementObservationFixture) {
			f.binding.RecordID = string(f.scope.CascadeID)
			f.spec.Binding = f.binding
		}},
		{"different provider record target", func(f *providerDeletionAcknowledgementObservationFixture) {
			f.binding.RecordID = "other-provider"
			f.spec.Binding = f.binding
		}},
		{"different provider scope", func(f *providerDeletionAcknowledgementObservationFixture) { f.scope.ProviderID = "other-provider" }},
		{"different organization scope", func(f *providerDeletionAcknowledgementObservationFixture) { f.scope.OrganizationID = "other-org" }},
		{"unrelated operation", func(f *providerDeletionAcknowledgementObservationFixture) {
			f.feature.Operation.OperationID = "identity.sso.provider-deletion.other"
			f.spec.Operation = f.feature.Operation
		}},
		{"wrong operation owner", func(f *providerDeletionAcknowledgementObservationFixture) { f.feature.Operation.Owner = "other" }},
		{"wrong operation schema", func(f *providerDeletionAcknowledgementObservationFixture) {
			f.feature.Operation.SchemaID = "other-schema"
		}},
		{"wrong operation schema version", func(f *providerDeletionAcknowledgementObservationFixture) { f.feature.Operation.SchemaVersion = 2 }},
		{"wrong record requirement", func(f *providerDeletionAcknowledgementObservationFixture) {
			f.feature.Operation.RecordRequirement = identity.FeatureRecordOmitted
		}},
		{"wrong subject requirement", func(f *providerDeletionAcknowledgementObservationFixture) {
			f.feature.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
		}},
		{"wrong version policy", func(f *providerDeletionAcknowledgementObservationFixture) {
			f.feature.Operation.VersionPolicy = identity.FeatureVersionSequentialOrUnchanged
		}},
		{"wrong contributor owner", func(f *providerDeletionAcknowledgementObservationFixture) {
			f.feature.Contributor.Owner = "other/postgres"
		}},
		{"wrong contributor contract", func(f *providerDeletionAcknowledgementObservationFixture) {
			f.feature.Contributor.ContractID = "other-contract"
		}},
		{"wrong contributor version", func(f *providerDeletionAcknowledgementObservationFixture) { f.feature.Contributor.Version = 2 }},
		{"wrong command operation", func(f *providerDeletionAcknowledgementObservationFixture) {
			f.spec.Operation.OperationID = "identity.sso.provider-deletion.other"
		}},
		{"different command binding", func(f *providerDeletionAcknowledgementObservationFixture) { f.spec.Binding.RecordID = "other-provider" }},
		{"malformed binding", func(f *providerDeletionAcknowledgementObservationFixture) {
			f.binding.CommandID = "invalid"
			f.spec.Binding = f.binding
		}},
		{"wrong binding operation", func(f *providerDeletionAcknowledgementObservationFixture) {
			f.binding.OperationID = "identity.sso.provider-deletion.other"
			f.spec.Binding = f.binding
		}},
		{"missing user", func(f *providerDeletionAcknowledgementObservationFixture) {
			f.binding.UserID = ""
			f.spec.Binding = f.binding
		}},
		{"wrong event", func(f *providerDeletionAcknowledgementObservationFixture) {
			f.transition.EventType = "enterprise_provider.deletion_requested.v1"
		}},
		{"creation instead of settlement", func(f *providerDeletionAcknowledgementObservationFixture) {
			f.transition.BeforeVersion, f.transition.AfterVersion = 0, 1
		}},
		{"unchanged version", func(f *providerDeletionAcknowledgementObservationFixture) {
			f.transition.AfterVersion = f.transition.BeforeVersion
		}},
		{"skipped version", func(f *providerDeletionAcknowledgementObservationFixture) {
			f.transition.AfterVersion = f.transition.BeforeVersion + 2
		}},
		{"overflowing version", func(f *providerDeletionAcknowledgementObservationFixture) {
			f.transition.BeforeVersion, f.transition.AfterVersion = ^uint64(0), 0
		}},
		{"later generation", func(f *providerDeletionAcknowledgementObservationFixture) {
			f.scope.Generation = 2
			f.spec.Fields = f.scope.Fields()
		}},
		{"missing scope field", func(f *providerDeletionAcknowledgementObservationFixture) { f.spec.Fields = f.spec.Fields[1:] }},
		{"wrong organization field", func(f *providerDeletionAcknowledgementObservationFixture) { f.spec.Fields[0].Value.Text = "other-org" }},
		{"wrong provider field", func(f *providerDeletionAcknowledgementObservationFixture) {
			f.spec.Fields[1].Value.Text = "other-provider"
		}},
		{"wrong cascade field", func(f *providerDeletionAcknowledgementObservationFixture) {
			f.spec.Fields[2].Value.Text = "other-cascade"
		}},
		{"wrong generation field", func(f *providerDeletionAcknowledgementObservationFixture) { f.spec.Fields[3].Value.Uint64 = 2 }},
		{"wrong provider field type", func(f *providerDeletionAcknowledgementObservationFixture) {
			f.spec.Fields[1].Value.Kind = identity.FeatureBytes
		}},
		{"wrong generation field type", func(f *providerDeletionAcknowledgementObservationFixture) {
			f.spec.Fields[3].Value.Kind = identity.FeatureText
		}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			f := newProviderDeletionAcknowledgementObservationFixture(t)
			test.mutate(&f)
			if f.scope.matchesObservationWork(f.binding, f.feature, f.transition, f.spec) {
				t.Fatal("a drifted settlement must not gain acknowledgement-read authority")
			}
		})
	}
}

func TestSSOProviderDeletionAcknowledgementObservationPreservesCascadeReader(t *testing.T) {
	f := newProviderDeletionAcknowledgementObservationFixture(t)
	f.binding.RecordID = string(f.scope.CascadeID)
	f.binding.OperationID = SSOProviderDeletionAcknowledgementOperation().OperationID
	f.binding.SchemaID = SSOProviderDeletionAcknowledgementOperation().SchemaID
	f.feature = kernel.FeatureRegistration{Operation: SSOProviderDeletionAcknowledgementOperation(), Contributor: SSOProviderDeletionAcknowledgementDescriptor()}
	f.transition = SSOProviderDeletionAcknowledgementTransition()
	f.spec.Binding, f.spec.Operation = f.binding, f.feature.Operation
	if !f.scope.matchesObservationWork(f.binding, f.feature, f.transition, f.spec) {
		t.Fatal("the existing cascade-bound acknowledgement reader must remain admitted")
	}

	f.feature.Operation.OperationID = "identity.sso.provider-deletion.successor"
	f.feature.Contributor.ContractID = "sso.provider-deletion-successor"
	f.binding.OperationID = f.feature.Operation.OperationID
	f.spec.Binding, f.spec.Operation = f.binding, f.feature.Operation
	if !f.scope.matchesObservationWork(f.binding, f.feature, f.transition, f.spec) {
		t.Fatal("the existing same-owner cascade-reader profile must remain unchanged")
	}

	f.binding.RecordID = f.scope.ProviderID
	f.spec.Binding = f.binding
	if f.scope.matchesObservationWork(f.binding, f.feature, f.transition, f.spec) {
		t.Fatal("an arbitrary same-owner operation must not borrow the settlement provider-record exception")
	}
}

func TestSSOProviderDeletionAcknowledgementSettlementCannotMutateCheckpoint(t *testing.T) {
	f := newProviderDeletionAcknowledgementObservationFixture(t)
	command, err := identity.NewFeatureCommand(f.spec)
	if err != nil {
		t.Fatal(err)
	}
	if f.scope.matchesWork(f.binding, f.feature, f.transition) || f.scope.matchesCommand(command, f.binding) {
		t.Fatal("terminal provider settlement is read-only and must not become a session checkpoint writer")
	}
}
