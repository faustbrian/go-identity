package mfapostgres

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func auditLegalHoldActorFactorFixture(registration kernel.FeatureRegistration, event string, before uint64) (identity.FeatureCommandSpec, kernel.LifecyclePlan) {
	binding := identity.CommandBinding{
		CommandID: auditPolicyFactorOther, TenantID: auditPolicyFactorTenant, UserID: auditPolicyFactorActor,
		ActorID: auditPolicyFactorActor, ActorKind: authorization.SubjectUser, RecordID: "hold-1",
		OperationID: registration.Operation.OperationID, SchemaID: registration.Operation.SchemaID, SchemaVersion: 1,
		PolicyID: "audit-retention", PolicyVersion: 3, CorrelationID: "audit-retention",
	}
	spec := identity.FeatureCommandSpec{Binding: binding, Operation: registration.Operation, Fields: []identity.FeatureField{
		{Name: "hold.expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: before}},
		{Name: "hold.authority", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "court_order"}},
		{Name: "hold.reason", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "litigation"}},
	}}
	return spec, kernel.LifecyclePlan{EventType: event, BeforeVersion: before, AfterVersion: before + 1}
}

type legalHoldFenceProfile struct {
	name         string
	registration kernel.FeatureRegistration
	event        string
	before       uint64
}

func legalHoldFenceProfiles() []legalHoldFenceProfile {
	return []legalHoldFenceProfile{
		{"create", kernel.AuditRetentionLegalHoldCreateRegistration(), "identity.audit_retention.legal_hold_created.v1", 0},
		{"update", kernel.AuditRetentionLegalHoldUpdateRegistration(), "identity.audit_retention.legal_hold_updated.v1", 4},
		{"release", kernel.AuditRetentionLegalHoldReleaseRegistration(), "identity.audit_retention.legal_hold_released.v1", 5},
	}
}

func TestAuditLegalHoldActorTOTPScopeAdmitsRetainedHoldMapping(t *testing.T) {
	for _, p := range legalHoldFenceProfiles() {
		t.Run(p.name, func(t *testing.T) {
			spec, life := auditLegalHoldActorFactorFixture(p.registration, p.event, p.before)
			command := auditPolicyActorFactorCommand(t, spec)
			if !auditLegalHoldActorTOTPScopeMatches(command, spec.Binding, p.registration, life, auditPolicyFactorActor) {
				t.Fatal("registered hold mapping denied its original human actor")
			}
			if auditLegalHoldActorTOTPScopeMatches(command, spec.Binding, p.registration, life, auditPolicyFactorOther) {
				t.Fatal("different authenticated actor substituted for the command actor")
			}
		})
	}
}

func TestAuditLegalHoldActorTOTPScopeRejectsAlteredScope(t *testing.T) {
	for _, p := range legalHoldFenceProfiles() {
		for _, tc := range []struct {
			name  string
			alter func(*identity.FeatureCommandSpec, *kernel.FeatureRegistration, *kernel.LifecyclePlan)
		}{
			{"policy registration", func(s *identity.FeatureCommandSpec, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
				*f = kernel.AuditRetentionPolicyUpdateRegistration()
				s.Operation = f.Operation
				s.Binding.OperationID, s.Binding.SchemaID = f.Operation.OperationID, f.Operation.SchemaID
			}},
			{"sibling lifecycle", func(_ *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
				l.EventType = "identity.audit_retention.policy_changed.v1"
			}},
			{"skipped successor", func(_ *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
				l.AfterVersion++
			}},
			{"wrong predecessor", func(_ *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
				l.BeforeVersion, l.AfterVersion = l.BeforeVersion+1, l.AfterVersion+1
			}},
			{"service actor", func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
				s.Binding.ActorKind = authorization.SubjectServiceAccount
			}},
			{"missing expected version", func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
				s.Fields = s.Fields[1:]
			}},
			{"noncanonical tenant", func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
				s.Binding.TenantID = "tenant"
			}},
			{"empty record", func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
				s.Binding.RecordID = ""
			}},
			{"other version origin", func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
				// Create starting after zero, or update/release starting at zero.
				before := uint64(0)
				if p.before == 0 {
					before = 1
				}
				l.BeforeVersion, l.AfterVersion = before, before+1
				s.Fields[0].Value.Uint64 = before
			}},
			{"sibling registration", func(s *identity.FeatureCommandSpec, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
				for _, q := range legalHoldFenceProfiles() {
					if q.registration != p.registration {
						*f = q.registration
						break
					}
				}
				s.Operation = f.Operation
				s.Binding.OperationID, s.Binding.SchemaID = f.Operation.OperationID, f.Operation.SchemaID
			}},
		} {
			t.Run(p.name+"/"+tc.name, func(t *testing.T) {
				original, life := auditLegalHoldActorFactorFixture(p.registration, p.event, p.before)
				spec := original
				spec.Fields = append([]identity.FeatureField(nil), original.Fields...)
				registration := p.registration
				tc.alter(&spec, &registration, &life)
				command, err := identity.NewFeatureCommand(spec)
				if err != nil {
					// The altered binding cannot form a command; the fence
					// still receives it beside the original command.
					command = auditPolicyActorFactorCommand(t, original)
				}
				if auditLegalHoldActorTOTPScopeMatches(command, spec.Binding, registration, life, identity.UserID(spec.Binding.UserID)) {
					t.Fatal("altered hold scope admitted")
				}
			})
		}
	}
}

func TestAuditLegalHoldActorTOTPRejectsMissingRetainedFactor(t *testing.T) {
	if err := RequireAuditLegalHoldActorTOTPSessionFactor(t.Context(), kernel.Work{}, nil, identity.Command{}, auditPolicyFactorActor, auditPolicyFactorOther, TOTPSessionFactorState{}); err == nil {
		t.Fatal("zero retained factor versions were accepted")
	}
}
