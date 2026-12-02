package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestOIDCSessionTokenAdmitsOnlyItsActualClosedNativeOwner(t *testing.T) {
	op := identity.FeatureOperation{Owner: "oauth-server/oidc", OperationID: "identity.oauth-server.session-token", SchemaID: "identity.oauth-server.session-token.native-session-access-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	d := ContributorDescriptor{Owner: "oauth-server/postgres", ContractID: "identity.oauth-server", Version: 1}
	if !featureContributorOwns(d, op) {
		t.Fatal("actual native OAuth owner cannot compose private session access")
	}
	c := &featureRegistryContributor{descriptor: d, operations: []identity.FeatureOperation{op}}
	r, err := NewContributorRegistry([]Contributor{c})
	if err != nil {
		t.Fatal("closed session access cannot compose", err)
	}
	want := FeatureRegistration{Contributor: d, Operation: op}
	got := r.FeatureOperations()
	if len(got) != 1 || got[0] != want {
		t.Fatal("closed session access registration changed")
	}
	entry, err := r.selectFeatureOperation(want)
	if err != nil || entry.contributor != c || entry.registry != r.state || entry.descriptor != d {
		t.Fatal("closed session access selected a different native owner", err)
	}
}

func TestOIDCSessionTokenRejectsOtherNativeRegistrations(t *testing.T) {
	op := identity.FeatureOperation{Owner: "oauth-server/oidc", OperationID: "identity.oauth-server.session-token", SchemaID: "identity.oauth-server.session-token.native-session-access-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	d := ContributorDescriptor{Owner: "oauth-server/postgres", ContractID: "identity.oauth-server", Version: 1}
	for name, change := range map[string]func(*identity.FeatureOperation, *ContributorDescriptor){
		"generic schema": func(op *identity.FeatureOperation, _ *ContributorDescriptor) { op.SchemaID = "generic" },
		"standard exchange schema": func(op *identity.FeatureOperation, _ *ContributorDescriptor) {
			op.SchemaID = "identity.oauth-server.token-exchange.native-v1"
		},
		"future schema version": func(op *identity.FeatureOperation, _ *ContributorDescriptor) { op.SchemaVersion++ },
		"no target": func(op *identity.FeatureOperation, _ *ContributorDescriptor) {
			op.RecordRequirement = identity.FeatureRecordOmitted
		},
		"anonymous subject": func(op *identity.FeatureOperation, _ *ContributorDescriptor) {
			op.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
		},
		"different version policy": func(op *identity.FeatureOperation, _ *ContributorDescriptor) {
			op.VersionPolicy = identity.FeatureVersionSequentialOrUnchanged
		},
		"root owner alias": func(op *identity.FeatureOperation, _ *ContributorDescriptor) { op.Owner = "oauth-server" },
		"generic child owner": func(_ *identity.FeatureOperation, d *ContributorDescriptor) {
			d.Owner = "oauth-server/oidc/postgres"
		},
		"different native contract": func(_ *identity.FeatureOperation, d *ContributorDescriptor) { d.ContractID = "different" },
		"future native version":     func(_ *identity.FeatureOperation, d *ContributorDescriptor) { d.Version++ },
	} {
		t.Run(name, func(t *testing.T) {
			operation, owner := op, d
			change(&operation, &owner)
			if featureContributorOwns(owner, operation) {
				t.Fatal("closed session access ownership was bypassed")
			}
			c := &featureRegistryContributor{descriptor: owner, operations: []identity.FeatureOperation{operation}}
			if r, err := NewContributorRegistry([]Contributor{c}); r != nil || err == nil {
				t.Fatal("unsupported session access registration reached native dispatch")
			}
		})
	}
}

func TestOIDCSessionTokenDispatchRequiresEveryFrozenField(t *testing.T) {
	op := identity.FeatureOperation{Owner: "oauth-server/oidc", OperationID: "identity.oauth-server.session-token", SchemaID: "identity.oauth-server.session-token.native-session-access-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	d := ContributorDescriptor{Owner: "oauth-server/postgres", ContractID: "identity.oauth-server", Version: 1}
	c := &featureRegistryContributor{descriptor: d, operations: []identity.FeatureOperation{op}}
	r, err := NewContributorRegistry([]Contributor{c})
	if err != nil {
		t.Fatal("closed session access cannot compose", err)
	}
	want := FeatureRegistration{Contributor: d, Operation: op}
	for name, change := range map[string]func(*FeatureRegistration){
		"schema":         func(p *FeatureRegistration) { p.Operation.SchemaID = "generic" },
		"schema version": func(p *FeatureRegistration) { p.Operation.SchemaVersion++ },
		"record mode":    func(p *FeatureRegistration) { p.Operation.RecordRequirement = identity.FeatureRecordOmitted },
		"subject mode":   func(p *FeatureRegistration) { p.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow },
		"version policy": func(p *FeatureRegistration) { p.Operation.VersionPolicy = identity.FeatureVersionSequentialOrUnchanged },
		"owner":          func(p *FeatureRegistration) { p.Operation.Owner = "oauth-server" },
		"operation":      func(p *FeatureRegistration) { p.Operation.OperationID = "identity.oauth-server.end-session" },
		"native owner":   func(p *FeatureRegistration) { p.Contributor.Owner = "oauth-server/oidc/postgres" },
		"contract":       func(p *FeatureRegistration) { p.Contributor.ContractID = "different" },
		"native version": func(p *FeatureRegistration) { p.Contributor.Version++ },
	} {
		t.Run(name, func(t *testing.T) {
			bad := want
			change(&bad)
			if entry, err := r.selectFeatureOperation(bad); err == nil || entry.registry != nil {
				t.Fatal("changed session access registration reached native dispatch")
			}
		})
	}
}
