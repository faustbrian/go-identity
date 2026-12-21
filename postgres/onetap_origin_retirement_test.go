package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

type oneTapRetirementScopeOwner struct{ scopeFeatureParticipant }

func (*oneTapRetirementScopeOwner) Descriptor() ContributorDescriptor {
	return OneTapOriginRetirementDescriptor()
}

func oneTapRetirementBinding() identity.CommandBinding {
	b := codecBinding()
	op := OneTapOriginRetirementOperation()
	b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	b.CommandID = "AQEBAQEBAQEBAQEBAQEBAQ"
	b.UserID, b.ActorID, b.ActorKind = "", "onetap-retirement-service", authorization.SubjectServiceAccount
	b.AnonymousFlowID, b.RecordID = "AgICAgICAgICAgICAgICAg", "AgICAgICAgICAgICAgICAg"
	b.CorrelationID = "AwMDAwMDAwMDAwMDAwMDAw"
	return b
}

func oneTapRetirementSource() OneTapOriginRetirementSource {
	return OneTapOriginRetirementSource{CascadeID: "BQUFBQUFBQUFBQUFBQUFBQ", SourceCommandID: "BAQEBAQEBAQEBAQEBAQEBA", SourceGeneration: 1,
		ProviderID: "test-issuer", ProviderEpoch: 11, ProviderVersion: 7, DisabledVersion: 12}
}

func TestOneTapOriginRetirementRetainsExactOriginalScope(t *testing.T) {
	b, source := oneTapRetirementBinding(), oneTapRetirementSource()
	command, err := NewOneTapOriginRetirementCommand(b, source)
	if err != nil {
		t.Fatal(err)
	}
	scope, ok := decodeOneTapOriginRetirement(command)
	if !ok || scope.TenantID != b.TenantID || scope.FlowID != identity.PreAuthTransactionID(b.AnonymousFlowID) || scope.OriginCommandID != identity.CommandID(b.CorrelationID) || scope.Source != source {
		t.Fatal("retirement changed the original flow, start command or disable generation")
	}
	if scope, err := (Work{}).OneTapOriginRetirementScope(context.Background(), nil, command); err == nil || scope != (OneTapOriginRetirementScope{}) {
		t.Fatal("structural retirement command manufactured Work authority")
	}
	for name, alter := range map[string]func(*OneTapOriginRetirementSource){
		"unrecorded generation":  func(s *OneTapOriginRetirementSource) { s.SourceGeneration = 2 },
		"no original epoch":      func(s *OneTapOriginRetirementSource) { s.ProviderEpoch = 0 },
		"no original profile":    func(s *OneTapOriginRetirementSource) { s.ProviderVersion = 0 },
		"not disabled successor": func(s *OneTapOriginRetirementSource) { s.DisabledVersion = 11 },
		"wrong provider shape":   func(s *OneTapOriginRetirementSource) { s.ProviderID = "https://issuer.example" },
		"no source":              func(s *OneTapOriginRetirementSource) { s.SourceCommandID = "" },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := source
			alter(&candidate)
			if _, err := NewOneTapOriginRetirementCommand(b, candidate); err == nil {
				t.Fatal("invalid source entered a retirement command")
			}
		})
	}
}

func TestOneTapOriginRetirementPlanRejectsAuthenticationEffects(t *testing.T) {
	b := oneTapRetirementBinding()
	_, _, plan := featurePlanFixture(t)
	descriptor := OneTapOriginRetirementDescriptor()
	plan.Feature = &FeatureRegistration{Operation: OneTapOriginRetirementOperation(), Contributor: descriptor}
	plan.Contributors[len(plan.Contributors)-1] = descriptor
	plan.SubjectType = "onetap_origin_retirement"
	lifecycle := OneTapOriginRetirementLifecycle()
	plan.Lifecycle = &lifecycle
	plan.Audits[0].EventType, plan.Audits[0].RetentionClass = "identity.oauth.onetap_origin.retire", "protected"
	if _, err := encodeFeaturePlan(b, [32]byte{1}, plan); err != nil {
		t.Fatal("exact retirement declaration was rejected", err)
	}
	if !featureContributorOwns(descriptor, plan.Feature.Operation) {
		t.Fatal("retirement has no exact native owner")
	}
	for name, broaden := range map[string]func(*CommandPlan){
		"new session":                 func(p *CommandPlan) { p.Lifecycle = &LifecyclePlan{EventType: "session.created.v1", AfterVersion: 1} },
		"callback consumption":        func(p *CommandPlan) { p.Capability = &CapabilityPlan{} },
		"new grant":                   func(p *CommandPlan) { p.CapabilityIssuance = &CapabilityIssuancePlan{} },
		"delivery":                    func(p *CommandPlan) { p.Delivery = &DeliveryPlan{} },
		"unrelated selected metadata": func(p *CommandPlan) { p.SessionBearerSourceVersion = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := plan
			broaden(&candidate)
			if _, err := encodeFeaturePlan(b, [32]byte{1}, candidate); err == nil {
				t.Fatal("retirement admitted an unrelated authentication effect")
			}
		})
	}
}

func TestOneTapOriginRetirementWorkKeepsExecutionSeparateFromSourceGeneration(t *testing.T) {
	b, source := oneTapRetirementBinding(), oneTapRetirementSource()
	command, err := NewOneTapOriginRetirementCommand(b, source)
	if err != nil {
		t.Fatal(err)
	}
	owner := &oneTapRetirementScopeOwner{scopeFeatureParticipant{operations: []identity.FeatureOperation{OneTapOriginRetirementOperation()}}}
	feature := &FeatureRegistration{Operation: OneTapOriginRetirementOperation(), Contributor: owner.Descriptor()}
	lifecycle := OneTapOriginRetirementLifecycle()
	plan := &admittedKernelPlan{binding: b, fingerprint: [32]byte{7}, feature: feature, lifecycle: &lifecycle, subjectType: "onetap_origin_retirement",
		audits: []AuditPlan{{EventType: "identity.oauth.onetap_origin.retire", Required: true, RetentionClass: "protected"}}}
	w := Work{state: &workState{ctx: t.Context(), binding: b, generation: 3, feature: feature, lifecycle: &workLifecycle{plan: lifecycle},
		featureInvocation: owner, featureApplying: true, featureApplyCommand: &command,
		execution: &domainExecution{reservation: &reservationState{plan: plan, journal: journalReservation{generation: 3}}}}}
	scope, err := w.OneTapOriginRetirementScope(t.Context(), owner, command)
	if err != nil || scope.Source != source || scope.RetirementCommand != b || scope.Fingerprint != ([32]byte{7}) || scope.ExecutionGeneration != 3 || scope.Source.SourceGeneration != 1 {
		t.Fatal("original retirement lost its Work ownership or rewrote the disable generation", err)
	}
	w.state.featureApplying = false
	if _, err := w.OneTapOriginRetirementScope(t.Context(), owner, command); err == nil {
		t.Fatal("scope escaped the original Apply")
	}
}

func TestOneTapOriginRetirementRecoversOnlyOriginalExpiredStartGrant(t *testing.T) {
	b, _, final := oneTapStartPreparationFixture(t)
	b.CorrelationID = string(b.CommandID)
	final.Audits[0].RetentionClass = "protected"
	final.CapabilityIssuance.Grants[0].ExpiresAt = time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	fingerprint := [32]byte{71}
	wire, err := encodeFeaturePlan(b, fingerprint, final)
	if err != nil {
		t.Fatal(err)
	}
	safe := commandSafeFields(b, &final.Feature.Operation)
	scope := OneTapOriginRetirementScope{TenantID: b.TenantID, OriginCommandID: b.CommandID, FlowID: identity.PreAuthTransactionID(b.AnonymousFlowID), GrantPurpose: "identity.oauth.onetap-callback", Source: oneTapRetirementSource()}
	got, err := decodeOneTapOriginRetirementGrant(scope, safe, fingerprint[:], wire)
	if err != nil || got != final.CapabilityIssuance.Grants[0] {
		t.Fatal("retirement replaced or renewed original grant metadata", err)
	}
	for _, mode := range []string{"foreign-tenant", "foreign-origin", "foreign-flow", "changed-fingerprint", "truncated-plan"} {
		t.Run(mode, func(t *testing.T) {
			candidate, fp, plan := scope, fingerprint, wire
			switch mode {
			case "foreign-tenant":
				candidate.TenantID = "other-tenant"
			case "foreign-origin":
				candidate.OriginCommandID = "BAQEBAQEBAQEBAQEBAQEBA"
			case "foreign-flow":
				candidate.FlowID = "BQUFBQUFBQUFBQUFBQUFBQ"
			case "changed-fingerprint":
				fp[0] ^= 1
			case "truncated-plan":
				plan = wire[:len(wire)-1]
			}
			if grant, err := decodeOneTapOriginRetirementGrant(candidate, safe, fp[:], plan); err == nil || grant != (CapabilityPlan{}) {
				t.Fatal("foreign or incomplete original history disclosed a grant")
			}
		})
	}
}
