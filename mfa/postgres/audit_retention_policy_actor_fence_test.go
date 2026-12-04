package mfapostgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

const (
	auditPolicyFactorTenant = "AQEBAQEBAQEBAQEBAQEBAQ"
	auditPolicyFactorActor  = "AgICAgICAgICAgICAgICAg"
	auditPolicyFactorOther  = "AwMDAwMDAwMDAwMDAwMDAw"
)

func auditPolicyActorFactorFixture() (identity.FeatureCommandSpec, kernel.FeatureRegistration, kernel.LifecyclePlan) {
	registration := kernel.AuditRetentionPolicyUpdateRegistration()
	binding := identity.CommandBinding{
		CommandID: auditPolicyFactorOther, TenantID: auditPolicyFactorTenant, UserID: auditPolicyFactorActor,
		ActorID: auditPolicyFactorActor, ActorKind: authorization.SubjectUser, RecordID: "deployment",
		OperationID: registration.Operation.OperationID, SchemaID: registration.Operation.SchemaID, SchemaVersion: 1,
		PolicyID: "audit-retention", PolicyVersion: 3, CorrelationID: "audit-retention",
	}
	spec := identity.FeatureCommandSpec{Binding: binding, Operation: registration.Operation, Fields: []identity.FeatureField{
		{Name: "policy.expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 7}},
		{Name: "policy.standard-nanoseconds", Value: identity.FeatureValue{Kind: identity.FeatureInt64, Int64: int64(24 * time.Hour)}},
		{Name: "policy.protected-nanoseconds", Value: identity.FeatureValue{Kind: identity.FeatureInt64, Int64: int64(48 * time.Hour)}},
		{Name: "policy.reason", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "legal-retention"}},
		{Name: "policy.effective-boundary", Value: identity.FeatureValue{Kind: identity.FeatureTime, Time: time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)}},
	}}
	life := kernel.LifecyclePlan{EventType: "identity.audit_retention.policy_changed.v1", BeforeVersion: 7, AfterVersion: 8}
	return spec, registration, life
}

func auditPolicyActorFactorCommand(t *testing.T, spec identity.FeatureCommandSpec) identity.Command {
	t.Helper()
	command, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal("construct audit policy factor fixture", err)
	}
	return command
}

func TestAuditRetentionPolicyActorTOTPScopeAdmitsRetainedPolicyMapping(t *testing.T) {
	spec, registration, life := auditPolicyActorFactorFixture()
	command := auditPolicyActorFactorCommand(t, spec)
	if !auditRetentionPolicyActorTOTPScopeMatches(command, spec.Binding, registration, life, auditPolicyFactorActor) {
		t.Fatal("registered policy mapping denied its original human actor")
	}
	if auditRetentionPolicyActorTOTPScopeMatches(command, spec.Binding, registration, life, auditPolicyFactorOther) {
		t.Fatal("different authenticated actor substituted for the command actor")
	}
}

func TestAuditRetentionPolicyActorTOTPScopeRejectsNoncanonicalMatchingActor(t *testing.T) {
	for _, actor := range []identity.UserID{"actor", "AAAAAAAAAAAAAAAAAAAAAA", auditPolicyFactorActor + "=="} {
		t.Run(string(actor), func(t *testing.T) {
			spec, registration, life := auditPolicyActorFactorFixture()
			spec.Binding.UserID, spec.Binding.ActorID = actor, identity.ActorID(actor)
			command := auditPolicyActorFactorCommand(t, spec)
			if auditRetentionPolicyActorTOTPScopeMatches(command, spec.Binding, registration, life, actor) {
				t.Fatal("matching but noncanonical actor identity admitted")
			}
		})
	}
}

func TestAuditRetentionPolicyActorTOTPScopeRejectsAlteredAndForeignScope(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alter func(*identity.FeatureCommandSpec, *kernel.FeatureRegistration, *kernel.LifecyclePlan)
	}{
		{name: "generic operation", alter: func(s *identity.FeatureCommandSpec, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			s.Operation.OperationID, s.Operation.SchemaID = "identity.generic.policy", "generic-policy"
			s.Binding.OperationID, s.Binding.SchemaID = s.Operation.OperationID, s.Operation.SchemaID
			f.Operation = s.Operation
		}},
		{name: "schema alias", alter: func(s *identity.FeatureCommandSpec, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			s.Operation.SchemaID += ".alias"
			s.Binding.SchemaID = s.Operation.SchemaID
			f.Operation = s.Operation
		}},
		{name: "schema version", alter: func(s *identity.FeatureCommandSpec, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			s.Operation.SchemaVersion, s.Binding.SchemaVersion = 2, 2
			f.Operation = s.Operation
		}},
		{name: "foreign operation owner", alter: func(s *identity.FeatureCommandSpec, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			s.Operation.Owner = "identity/session"
			f.Operation = s.Operation
		}},
		{name: "foreign contributor", alter: func(_ *identity.FeatureCommandSpec, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Contributor.Owner = "identity/mfa/postgres"
		}},
		{name: "foreign contract", alter: func(_ *identity.FeatureCommandSpec, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Contributor.ContractID += ".alias"
		}},
		{name: "foreign contributor version", alter: func(_ *identity.FeatureCommandSpec, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Contributor.Version++
		}},
		{name: "service actor", alter: func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			s.Binding.ActorKind = authorization.SubjectServiceAccount
		}},
		{name: "API key actor", alter: func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			s.Binding.ActorKind = authorization.SubjectAPIKey
		}},
		{name: "different bound actor", alter: func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			s.Binding.ActorID = auditPolicyFactorOther
		}},
		{name: "different bound user", alter: func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			s.Binding.UserID = auditPolicyFactorOther
		}},
		{name: "noncanonical actor", alter: func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			s.Binding.UserID, s.Binding.ActorID = "actor", "actor"
		}},
		{name: "noncanonical tenant", alter: func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			s.Binding.TenantID = "tenant"
		}},
		{name: "actor record instead of deployment", alter: func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			s.Binding.RecordID = auditPolicyFactorActor
		}},
		{name: "subject type instead of deployment", alter: func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			s.Binding.RecordID = "audit_retention_policy"
		}},
		{name: "foreign lifecycle", alter: func(_ *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.EventType = "identity.audit_retention.policy_changed.v2"
		}},
		{name: "nonzero event index", alter: func(_ *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.EventIndex = 1
		}},
		{name: "missing predecessor", alter: func(_ *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.BeforeVersion, l.AfterVersion = 0, 1
		}},
		{name: "overflow predecessor", alter: func(_ *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.BeforeVersion, l.AfterVersion = ^uint64(0), 0
		}},
		{name: "nonconsecutive successor", alter: func(_ *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.AfterVersion = 9
		}},
		{name: "different expected version", alter: func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			s.Fields[0].Value.Uint64 = 6
		}},
		{name: "wrong expected version kind", alter: func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			s.Fields[0].Value = identity.FeatureValue{Kind: identity.FeatureText, Text: "7"}
		}},
		{name: "missing expected version", alter: func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			s.Fields = s.Fields[1:]
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec, registration, life := auditPolicyActorFactorFixture()
			tc.alter(&spec, &registration, &life)
			if auditRetentionPolicyActorTOTPScopeMatches(auditPolicyActorFactorCommand(t, spec), spec.Binding, registration, life, auditPolicyFactorActor) {
				t.Fatal("altered or foreign policy factor scope admitted")
			}
		})
	}
}

func TestAuditRetentionPolicyActorTOTPScopeRequiresFrozenCommandBinding(t *testing.T) {
	spec, registration, life := auditPolicyActorFactorFixture()
	command := auditPolicyActorFactorCommand(t, spec)
	for _, tc := range []struct {
		name  string
		alter func(*identity.CommandBinding)
	}{
		{name: "different tenant", alter: func(b *identity.CommandBinding) { b.TenantID = auditPolicyFactorOther }},
		{name: "different command", alter: func(b *identity.CommandBinding) { b.CommandID = auditPolicyFactorTenant }},
		{name: "different policy version", alter: func(b *identity.CommandBinding) { b.PolicyVersion++ }},
		{name: "missing actor", alter: func(b *identity.CommandBinding) { b.ActorID = "" }},
		{name: "missing tenant", alter: func(b *identity.CommandBinding) { b.TenantID = "" }},
		{name: "missing user", alter: func(b *identity.CommandBinding) { b.UserID = "" }},
		{name: "missing record", alter: func(b *identity.CommandBinding) { b.RecordID = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding := spec.Binding
			tc.alter(&binding)
			if auditRetentionPolicyActorTOTPScopeMatches(command, binding, registration, life, auditPolicyFactorActor) {
				t.Fatal("original command admitted a substituted binding")
			}
		})
	}
	if auditRetentionPolicyActorTOTPScopeMatches(identity.Command{}, spec.Binding, registration, life, auditPolicyFactorActor) {
		t.Fatal("zero command admitted")
	}
	if auditRetentionPolicyActorTOTPScopeMatches(command, spec.Binding, registration, life, "") {
		t.Fatal("absent authenticated human actor admitted")
	}
}

func TestRequireAuditRetentionPolicyActorTOTPSessionFactorRejectsAbsentAuthority(t *testing.T) {
	spec, _, _ := auditPolicyActorFactorFixture()
	command := auditPolicyActorFactorCommand(t, spec)
	expected := TOTPSessionFactorState{EnrollmentVersion: 2, AuthorityVersion: 3}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := RequireAuditRetentionPolicyActorTOTPSessionFactor(cancelled, kernel.Work{}, nil, command, auditPolicyFactorActor, auditPolicyFactorOther, expected); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context = %v, want context cancellation", err)
	}
	for _, tc := range []struct {
		name     string
		ctx      context.Context
		factorID string
		expected TOTPSessionFactorState
	}{
		{name: "nil context", factorID: auditPolicyFactorOther, expected: expected},
		{name: "zero Work", ctx: context.Background(), factorID: auditPolicyFactorOther, expected: expected},
		{name: "missing enrollment version", ctx: context.Background(), factorID: auditPolicyFactorOther, expected: TOTPSessionFactorState{AuthorityVersion: 3}},
		{name: "missing factor generation", ctx: context.Background(), factorID: auditPolicyFactorOther, expected: TOTPSessionFactorState{EnrollmentVersion: 2}},
		{name: "missing factor ID", ctx: context.Background(), expected: expected},
		{name: "noncanonical factor ID", ctx: context.Background(), factorID: "factor", expected: expected},
		{name: "zero factor ID", ctx: context.Background(), factorID: "AAAAAAAAAAAAAAAAAAAAAA", expected: expected},
		{name: "padded factor ID", ctx: context.Background(), factorID: auditPolicyFactorOther + "==", expected: expected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := RequireAuditRetentionPolicyActorTOTPSessionFactor(tc.ctx, kernel.Work{}, nil, command, auditPolicyFactorActor, tc.factorID, tc.expected)
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) || invalid.Field != "factor_authority" {
				t.Fatalf("absent authority = %v, want invalid factor authority", err)
			}
		})
	}
}
