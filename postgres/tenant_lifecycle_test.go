package postgres

import (
	"context"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
)

func TestTenantLifecycleRegistrationsAreKernelRecordOperations(t *testing.T) {
	for reg, event := range map[FeatureRegistration]string{TenantDisableRegistration(): "tenant.disabled.v1", TenantRestoreRegistration(): "tenant.restored.v1"} {
		if recordFeatureEvent(reg) != event || recordFeatureSubject(reg) != "tenant" || !featureContributorOwns(reg.Contributor, reg.Operation) {
			t.Fatal("tenant lifecycle registration is not an owned record operation", reg.Operation.OperationID)
		}
	}
	foreign := TenantDisableRegistration()
	foreign.Contributor.ContractID = "identity.directory"
	if featureContributorOwns(foreign.Contributor, foreign.Operation) {
		t.Fatal("another kernel contract owned tenant disable")
	}
}

func TestTenantLifecycleQueryRequiresServiceActorOnOwnTenant(t *testing.T) {
	q := identity.RecoveryQuery{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant-a", RecordID: "tenant-a", ActorID: "operator",
		ActorKind: authorization.SubjectServiceAccount, OperationID: identity.TenantDisableOperation().OperationID}
	if !validQuerySubject(q) {
		t.Fatal("exact tenant lifecycle query rejected")
	}
	for name, change := range map[string]func(*identity.RecoveryQuery){
		"user actor":     func(q *identity.RecoveryQuery) { q.ActorKind = authorization.SubjectUser },
		"user target":    func(q *identity.RecoveryQuery) { q.UserID = "user-a" },
		"anonymous flow": func(q *identity.RecoveryQuery) { q.AnonymousFlowID = "AgICAgICAgICAgICAgICAg" },
		"missing record": func(q *identity.RecoveryQuery) { q.RecordID = "" },
	} {
		changed := q
		change(&changed)
		if validQuerySubject(changed) {
			t.Fatal(name, "accepted for tenant lifecycle")
		}
	}
	foreign := q
	foreign.RecordID = "tenant-b"
	if allowed, err := authorizeCommandObservation(t.Context(), foreign, authorization.DecisionContext{}, &CommandQueryPolicy{}, true); allowed || err != nil {
		t.Fatal("tenant lifecycle query crossed into another tenant record", err)
	}
}

func TestTenantLifecycleCommandDecodeIsExact(t *testing.T) {
	a := &tenantLifecycleAuthority{actor: "operator", scope: authority.AuthorityScope{TenantID: "control-plane", PolicyNamespace: "ops", SubjectID: "operator"}, policyID: "tenant-lifecycle", policy: 9}
	b := a.binding(identity.TenantDisableOperation(), "tenant-a", "AQEBAQEBAQEBAQEBAQEBAQ")
	field := func(name string, v uint64) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: v}}
	}
	command := func(binding identity.CommandBinding, op identity.FeatureOperation, fields ...identity.FeatureField) identity.Command {
		t.Helper()
		c, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Operation: op, Binding: binding, Fields: fields})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if _, reg, before, epoch, err := a.decode(command(b, identity.TenantDisableOperation(), field(tenantVersionField, 3), field(tenantActorEpochField, 2))); err != nil || reg != TenantDisableRegistration() || before != 3 || epoch != 2 {
		t.Fatal("exact tenant disable did not decode", err)
	}
	other := b
	other.ActorID = "someone-else"
	for name, c := range map[string]identity.Command{
		"other actor":   command(other, identity.TenantDisableOperation(), field(tenantVersionField, 3), field(tenantActorEpochField, 2)),
		"missing epoch": command(b, identity.TenantDisableOperation(), field(tenantVersionField, 3)),
		"extra field":   command(b, identity.TenantDisableOperation(), field(tenantVersionField, 3), field(tenantActorEpochField, 2), field("tenant.other", 1)),
	} {
		if _, _, _, _, err := a.decode(c); err == nil {
			t.Fatal(name, "decoded as tenant lifecycle intent")
		}
	}
}

func TestTenantLifecycleMigrationRequiresOrderedBase(t *testing.T) {
	base := DirectoryAuthorityMigrationSource{Base: MigrationSource{}, Version: 13, GlobalAuthorityID: "deployment-a"}
	history, err := (TenantLifecycleMigrationSource{Base: base, Version: 14}).Load(t.Context())
	if err != nil || history[len(history)-1].Version() != 14 {
		t.Fatal("ordered tenant lifecycle migration rejected", err)
	}
	for name, s := range map[string]TenantLifecycleMigrationSource{
		"no base":       {Version: 14},
		"zero version":  {Base: base},
		"older version": {Base: base, Version: 13},
	} {
		if _, err := s.Load(t.Context()); err == nil {
			t.Fatal(name, "loaded")
		}
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := (TenantLifecycleMigrationSource{Base: base, Version: 14}).Load(cancelled); err == nil {
		t.Fatal("cancelled load succeeded")
	}
}

func TestTenantLifecycleExecutorRejectsIncompleteComposition(t *testing.T) {
	if _, err := NewTenantLifecycleExecutor(TenantLifecycleExecutorConfig{}); err == nil {
		t.Fatal("empty tenant lifecycle composition accepted")
	}
}
