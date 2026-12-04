package mfapostgres

import (
	"context"
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

const (
	archiveHoldFactorTenant = "AQEBAQEBAQEBAQEBAQEBAQ"
	archiveHoldFactorTarget = "AgICAgICAgICAgICAgICAg"
	archiveHoldFactorActor  = "AwMDAwMDAwMDAwMDAwMDAw"
	archiveHoldFactorOther  = "BAQEBAQEBAQEBAQEBAQEBA"
)

func archiveHoldActorFactorFixture(release bool) (identity.FeatureCommandSpec, kernel.FeatureRegistration, kernel.LifecyclePlan) {
	registration := kernel.PrivacyArchiveHoldPlaceRegistration()
	life := kernel.LifecyclePlan{EventType: "privacy.archive_hold_placed.v1", BeforeVersion: 7, AfterVersion: 8}
	if release {
		registration = kernel.PrivacyArchiveHoldReleaseRegistration()
		life.EventType = "privacy.archive_hold_released.v1"
	}
	binding := identity.CommandBinding{
		CommandID: archiveHoldFactorOther, TenantID: archiveHoldFactorTenant, UserID: archiveHoldFactorTarget,
		ActorID: archiveHoldFactorActor, ActorKind: authorization.SubjectUser, RecordID: archiveHoldFactorTarget,
		OperationID: registration.Operation.OperationID, SchemaID: registration.Operation.SchemaID, SchemaVersion: 1,
		PolicyID: "archive-hold", PolicyVersion: 3, CorrelationID: "archive-hold",
	}
	spec := identity.FeatureCommandSpec{Binding: binding, Operation: registration.Operation, Fields: []identity.FeatureField{
		{Name: "archive-hold.expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 7}},
		{Name: "archive-hold.actor-session", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: archiveHoldFactorOther}},
		{Name: "archive-hold.actor-session-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 2}},
		{Name: "archive-hold.reason", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "legal-retention"}},
	}}
	return spec, registration, life
}

func archiveHoldActorFactorCommand(t *testing.T, spec identity.FeatureCommandSpec) identity.Command {
	t.Helper()
	command, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal("construct archive hold factor fixture", err)
	}
	return command
}

func TestPrivacyArchiveHoldActorTOTPScopeAdmitsOnlyRegisteredHumanActor(t *testing.T) {
	for _, release := range []bool{false, true} {
		name := "place"
		if release {
			name = "release"
		}
		t.Run(name, func(t *testing.T) {
			spec, registration, life := archiveHoldActorFactorFixture(release)
			command := archiveHoldActorFactorCommand(t, spec)
			if !privacyArchiveHoldActorTOTPScopeMatches(command, spec.Binding, registration, life, archiveHoldFactorActor) {
				t.Fatal("registered hold denied its distinct human actor's factor scope")
			}
			if privacyArchiveHoldActorTOTPScopeMatches(command, spec.Binding, registration, life, archiveHoldFactorTarget) {
				t.Fatal("target's factor substituted for the distinct command actor")
			}
			spec.Binding.UserID, spec.Binding.RecordID = archiveHoldFactorActor, archiveHoldFactorActor
			if !privacyArchiveHoldActorTOTPScopeMatches(archiveHoldActorFactorCommand(t, spec), spec.Binding, registration, life, archiveHoldFactorActor) {
				t.Fatal("human actor who is also the target denied")
			}
		})
	}
}

func TestPrivacyArchiveHoldActorTOTPScopeRejectsAlteredAndForeignScope(t *testing.T) {
	for _, release := range []bool{false, true} {
		name := "place"
		if release {
			name = "release"
		}
		t.Run(name, func(t *testing.T) {
			for _, tc := range []struct {
				name  string
				alter func(*identity.FeatureCommandSpec, *kernel.FeatureRegistration, *kernel.LifecyclePlan)
			}{
				{name: "generic operation", alter: func(s *identity.FeatureCommandSpec, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					s.Operation.OperationID, s.Operation.SchemaID = "identity.generic.hold", "generic-hold"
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
				{name: "foreign actor", alter: func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					s.Binding.ActorID = archiveHoldFactorOther
				}},
				{name: "noncanonical actor", alter: func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					s.Binding.ActorID = "actor"
				}},
				{name: "noncanonical tenant", alter: func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					s.Binding.TenantID = "tenant"
				}},
				{name: "noncanonical target", alter: func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					s.Binding.UserID, s.Binding.RecordID = "target", "target"
				}},
				{name: "foreign target record", alter: func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					s.Binding.RecordID = archiveHoldFactorOther
				}},
				{name: "actor target record", alter: func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					s.Binding.RecordID = archiveHoldFactorActor
				}},
				{name: "anonymous subject", alter: func(s *identity.FeatureCommandSpec, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					s.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
					s.Binding.UserID, s.Binding.AnonymousFlowID = "", archiveHoldFactorTarget
					f.Operation = s.Operation
				}},
				{name: "foreign lifecycle", alter: func(_ *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
					l.EventType = "session.revoked.v1"
				}},
				{name: "lifecycle event index", alter: func(_ *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
					l.EventIndex = 1
				}},
				{name: "missing retained version", alter: func(_ *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
					l.BeforeVersion, l.AfterVersion = 0, 1
				}},
				{name: "overflowing retained version", alter: func(_ *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
					l.BeforeVersion, l.AfterVersion = ^uint64(0), 0
				}},
				{name: "nonsequential transition", alter: func(_ *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
					l.AfterVersion++
				}},
				{name: "stale expected hold version", alter: func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					s.Fields[0].Value.Uint64 = 6
				}},
				{name: "future expected hold version", alter: func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					s.Fields[0].Value.Uint64 = 8
				}},
				{name: "wrong expected hold version type", alter: func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					s.Fields[0].Value = identity.FeatureValue{Kind: identity.FeatureText, Text: "7"}
				}},
				{name: "missing expected hold version", alter: func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					s.Fields = s.Fields[1:]
				}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					spec, registration, life := archiveHoldActorFactorFixture(release)
					tc.alter(&spec, &registration, &life)
					if privacyArchiveHoldActorTOTPScopeMatches(archiveHoldActorFactorCommand(t, spec), spec.Binding, registration, life, archiveHoldFactorActor) {
						t.Fatal("altered or foreign hold factor scope admitted")
					}
				})
			}
		})
	}
}

func TestPrivacyArchiveHoldActorTOTPScopeRequiresFrozenCommandBinding(t *testing.T) {
	spec, registration, life := archiveHoldActorFactorFixture(false)
	command := archiveHoldActorFactorCommand(t, spec)
	for _, tc := range []struct {
		name  string
		alter func(*identity.CommandBinding)
	}{
		{name: "foreign tenant", alter: func(b *identity.CommandBinding) { b.TenantID = archiveHoldFactorOther }},
		{name: "foreign target", alter: func(b *identity.CommandBinding) {
			b.UserID, b.RecordID = archiveHoldFactorOther, archiveHoldFactorOther
		}},
		{name: "foreign command", alter: func(b *identity.CommandBinding) { b.CommandID = archiveHoldFactorTenant }},
		{name: "foreign policy version", alter: func(b *identity.CommandBinding) { b.PolicyVersion++ }},
		{name: "missing actor", alter: func(b *identity.CommandBinding) { b.ActorID = "" }},
		{name: "missing tenant", alter: func(b *identity.CommandBinding) { b.TenantID = "" }},
		{name: "missing target", alter: func(b *identity.CommandBinding) { b.UserID = "" }},
		{name: "missing record", alter: func(b *identity.CommandBinding) { b.RecordID = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding := spec.Binding
			tc.alter(&binding)
			if privacyArchiveHoldActorTOTPScopeMatches(command, binding, registration, life, archiveHoldFactorActor) {
				t.Fatal("original command admitted a substituted frozen binding")
			}
		})
	}
	if privacyArchiveHoldActorTOTPScopeMatches(identity.Command{}, spec.Binding, registration, life, archiveHoldFactorActor) {
		t.Fatal("zero command admitted")
	}
	if privacyArchiveHoldActorTOTPScopeMatches(command, spec.Binding, registration, life, "") {
		t.Fatal("absent authenticated human actor admitted")
	}
}

func TestRequirePrivacyArchiveHoldActorTOTPSessionFactorRejectsAbsentAuthority(t *testing.T) {
	spec, _, _ := archiveHoldActorFactorFixture(false)
	command := archiveHoldActorFactorCommand(t, spec)
	expected := TOTPSessionFactorState{EnrollmentVersion: 2, AuthorityVersion: 3}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := RequirePrivacyArchiveHoldActorTOTPSessionFactor(cancelled, kernel.Work{}, nil, command, archiveHoldFactorActor, archiveHoldFactorOther, expected); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context = %v, want context cancellation", err)
	}
	for _, tc := range []struct {
		name     string
		ctx      context.Context
		factorID string
		expected TOTPSessionFactorState
	}{
		{name: "nil context", factorID: archiveHoldFactorOther, expected: expected},
		{name: "zero Work", ctx: context.Background(), factorID: archiveHoldFactorOther, expected: expected},
		{name: "missing enrollment version", ctx: context.Background(), factorID: archiveHoldFactorOther, expected: TOTPSessionFactorState{AuthorityVersion: 3}},
		{name: "missing factor generation", ctx: context.Background(), factorID: archiveHoldFactorOther, expected: TOTPSessionFactorState{EnrollmentVersion: 2}},
		{name: "missing factor ID", ctx: context.Background(), expected: expected},
		{name: "noncanonical factor ID", ctx: context.Background(), factorID: "factor", expected: expected},
		{name: "zero factor ID", ctx: context.Background(), factorID: "AAAAAAAAAAAAAAAAAAAAAA", expected: expected},
		{name: "padded factor ID", ctx: context.Background(), factorID: archiveHoldFactorOther + "==", expected: expected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := RequirePrivacyArchiveHoldActorTOTPSessionFactor(tc.ctx, kernel.Work{}, nil, command, archiveHoldFactorActor, tc.factorID, tc.expected)
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) || invalid.Field != "factor_authority" {
				t.Fatalf("absent authority = %v, want invalid factor authority", err)
			}
		})
	}
}
