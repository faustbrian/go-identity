package identity_test

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestTenantLifecycleCommandKeepsRecordSeparateFromServiceAndUser(t *testing.T) {
	for _, operation := range []identity.FeatureOperation{identity.TenantDisableOperation(), identity.TenantRestoreOperation()} {
		t.Run(operation.OperationID, func(t *testing.T) {
			binding := identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant-a", RecordID: "tenant-a",
				ActorID: "tenant-operator", ActorKind: authorization.SubjectServiceAccount, OperationID: operation.OperationID,
				SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion, PolicyID: "tenant-policy", PolicyVersion: 1,
				CorrelationID: "AQEBAQEBAQEBAQEBAQEBAQ"}
			spec := identity.FeatureCommandSpec{Binding: binding, Operation: operation,
				Fields: []identity.FeatureField{{Name: "tenant.version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 1}}}}
			command, err := identity.NewFeatureCommand(spec)
			if err != nil {
				t.Fatal("selected tenant lifecycle command was rejected", err)
			}
			retained, ok := command.Feature()
			if !ok || retained.Binding != binding || retained.Operation != operation || retained.Binding.UserID != "" || retained.Binding.AnonymousFlowID != "" {
				t.Fatal("tenant lifecycle borrowed a user or anonymous identity")
			}
			for name, change := range map[string]func(*identity.FeatureCommandSpec){
				"missing tenant record": func(s *identity.FeatureCommandSpec) { s.Binding.RecordID = "" },
				"user actor":            func(s *identity.FeatureCommandSpec) { s.Binding.ActorKind = authorization.SubjectUser },
				"user target":           func(s *identity.FeatureCommandSpec) { s.Binding.UserID = "user-a" },
				"anonymous target":      func(s *identity.FeatureCommandSpec) { s.Binding.AnonymousFlowID = "AgICAgICAgICAgICAgICAg" },
				"foreign owner":         func(s *identity.FeatureCommandSpec) { s.Operation.Owner = "identity/risk" },
				"relabeled user operation": func(s *identity.FeatureCommandSpec) {
					s.Operation.SubjectRequirement = identity.FeatureSubjectUser
					s.Binding.UserID = "user-a"
				},
			} {
				t.Run(name, func(t *testing.T) {
					candidate := spec
					change(&candidate)
					if _, err := identity.NewFeatureCommand(candidate); err == nil {
						t.Fatal("foreign subject or authority replaced the selected tenant operation")
					}
				})
			}
		})
	}
}

func TestTenantLifecycleEventNamesAreStable(t *testing.T) {
	if identity.TenantDisabledEvent != "tenant.disabled.v1" || identity.TenantRestoredEvent != "tenant.restored.v1" {
		t.Fatal("published tenant lifecycle event names changed")
	}
}
