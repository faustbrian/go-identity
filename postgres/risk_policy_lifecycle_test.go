package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
)

func TestRiskPolicyQueryRequiresCurrentExactResource(t *testing.T) {
	b := codecBinding()
	b.UserID, b.ActorKind, b.ActorID = "", authorization.SubjectServiceAccount, "AwMDAwMDAwMDAwMDAwMDAw"
	b.RecordID, b.OperationID = "BAQEBAQEBAQEBAQEBAQEBA", identity.RiskPolicyChangeOperation().OperationID
	q, caller := queryInputs(b)
	caller.Request.Resource.Type, caller.Request.Resource.ID = RiskPolicyResource, authorization.ResourceID(b.RecordID)
	policy := &CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: queryDecision(func(_ context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
		if dc.Request.Resource.Type != RiskPolicyResource || dc.Request.Resource.ID != authorization.ResourceID(b.RecordID) {
			t.Fatal("risk policy routed through a foreign resource")
		}
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	})}
	for _, admission := range []bool{false, true} {
		allowed, err := authorizeCommandObservation(context.Background(), q, caller, policy, admission)
		if err != nil || !allowed {
			t.Fatal("current risk policy service denied", err)
		}
	}
	caller.Request.Resource.Type = HIBPConfigurationResource
	policy.Authorization = queryDecision(func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	})
	if allowed, err := authorizeCommandObservation(context.Background(), q, caller, policy, true); err != nil || allowed {
		t.Fatal("foreign resource granted risk policy admission", err)
	}
}

func riskPolicyStagingFixture(t *testing.T) (Work, identity.Command, LifecyclePlan, time.Time) {
	t.Helper()
	w, record, auditPlan := auditFixture(t)
	reg := RiskPolicyChangeRegistration()
	b := w.state.binding
	b.TenantID, b.UserID, b.ActorID = "AgICAgICAgICAgICAgICAg", "", "AwMDAwMDAwMDAwMDAwMDAw"
	b.ActorKind = authorization.SubjectServiceAccount
	b.RecordID, b.CorrelationID = "BAQEBAQEBAQEBAQEBAQEBA", string(b.CommandID)
	b.OperationID, b.SchemaID, b.SchemaVersion = reg.Operation.OperationID, reg.Operation.SchemaID, 1
	event, err := identity.NewLifecycleEventID()
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: reg.Operation, Fields: []identity.FeatureField{
		{Name: "risk-policy.event-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(event)}},
		{Name: "risk-policy.revision", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 7}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	w.state.binding, w.state.feature, w.state.subjectType = b, &reg, "risk_policy"
	w.state.featureReceipt = &identity.FeatureReceipt{Operation: reg.Operation, BeforeVersion: 7, AfterVersion: 8}
	w.state.featureCommitCommand = &command
	record = changedAudit(t, record, func(in *audit.RecordInput) {
		in.Action, in.Subject.Type, in.Subject.ID = b.OperationID, "risk_policy", b.RecordID
		in.Actor.Kind, in.Actor.ID = audit.ActorService, string(b.ActorID)
		in.Context.TenantID, in.Context.CorrelationID = string(b.TenantID), b.CorrelationID
		in.Attributes["aggregate.type"], in.Attributes["aggregate.id"] = "risk_policy", b.RecordID
		in.Attributes["aggregate.before_version"], in.Attributes["aggregate.after_version"] = "7", "8"
		in.Attributes["retention.class"] = "protected"
	}, "", true)
	auditPlan.EventType, auditPlan.RetentionClass = record.Action(), "protected"
	auditPlan.BindingDigest, err = FeatureAuditBindingDigest(b, reg.Operation, "risk_policy", record)
	if err != nil {
		t.Fatal(err)
	}
	if err := bindAuditPlans(w, []AuditPlan{auditPlan}); err != nil {
		t.Fatal(err)
	}
	if err := w.StageAudit(0, record); err != nil {
		t.Fatal(err)
	}
	return w, command, LifecyclePlan{EventType: string(identity.LifecycleRiskPolicyChangedV1), BeforeVersion: 7, AfterVersion: 8, CanonicalEventID: event}, time.Date(2026, 12, 21, 0, 0, 0, 123000, time.UTC)
}

func TestRiskPolicyStagesOriginalNativeReceiptEnvelope(t *testing.T) {
	w, command, plan, occurred := riskPolicyStagingFixture(t)
	if !canonicalLifecycleCommandMatches(command, CommandPlan{Lifecycle: &plan}) {
		t.Fatal("original risk policy event not bound to retained plan")
	}
	if err := bindLifecyclePlan(w, &plan); err != nil {
		t.Fatal(err)
	}
	if err := w.StageLifecycle(0, occurred); err != nil {
		t.Fatal(err)
	}
	events, err := w.StagedLifecycle()
	if err != nil || len(events) != 1 {
		t.Fatal("risk policy event missing", err)
	}
	spec, _ := command.Feature()
	r := events[0].CanonicalEnvelope.Record()
	if r.Schema != identity.LifecycleRiskPolicyChangedV1 || r.AggregateKind != identity.LifecycleAggregateRiskPolicyV1 || r.AggregateID != identity.SubjectID(spec.Binding.RecordID) || r.RiskPolicyChanged.BeforeVersion != 7 || r.AggregateVersion != 8 || r.EventID != plan.CanonicalEventID || r.CommandID != spec.Binding.CommandID || r.Actor.Kind != authorization.SubjectServiceAccount || r.OccurredAtMicroseconds != occurred.UnixMicro() {
		t.Fatal("native policy projection changed original authority or transition")
	}
}

func TestRiskPolicyProjectionRejectsForeignReceiptOrCommand(t *testing.T) {
	for name, edit := range map[string]func(Work){
		"absent receipt":  func(w Work) { w.state.featureReceipt = nil },
		"foreign receipt": func(w Work) { w.state.featureReceipt.Operation = identity.HIBPConfigurationChangeOperation() },
		"wrong successor": func(w Work) { w.state.featureReceipt.AfterVersion++ },
		"absent command":  func(w Work) { w.state.featureCommitCommand = nil },
		"foreign tenant": func(w Work) {
			spec, _ := w.state.featureCommitCommand.Feature()
			spec.Binding.TenantID = "BQUFBQUFBQUFBQUFBQUFBQ"
			command, err := identity.NewFeatureCommand(spec)
			if err != nil {
				t.Fatal(err)
			}
			w.state.featureCommitCommand = &command
		},
	} {
		t.Run(name, func(t *testing.T) {
			w, _, plan, at := riskPolicyStagingFixture(t)
			edit(w)
			if event, err := canonicalRiskPolicyLifecycle(w, plan, at); err == nil || event.Valid() {
				t.Fatal("foreign policy receipt/command projected")
			}
		})
	}
}

type riskPolicyPlanOutbox struct{ siteRecoveryPlanPhases }

func (*riskPolicyPlanOutbox) CanonicalRiskPolicyLifecycleSchema() identity.LifecycleEventSchemaV1 {
	return identity.LifecycleRiskPolicyChangedV1
}

func TestRiskPolicyAdmissionUsesExactServiceRecord(t *testing.T) {
	q := identity.RecoveryQuery{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "AgICAgICAgICAgICAgICAg", ActorID: "AwMDAwMDAwMDAwMDAwMDAw", ActorKind: authorization.SubjectServiceAccount, RecordID: "BAQEBAQEBAQEBAQEBAQEBA", OperationID: identity.RiskPolicyChangeOperation().OperationID}
	if !validQuerySubject(q) {
		t.Fatal("risk policy service record admission missing")
	}
	for _, edit := range []func(*identity.RecoveryQuery){
		func(q *identity.RecoveryQuery) { q.UserID = "BAQEBAQEBAQEBAQEBAQEBA" },
		func(q *identity.RecoveryQuery) { q.AnonymousFlowID = "BAQEBAQEBAQEBAQEBAQEBA" },
		func(q *identity.RecoveryQuery) { q.ActorKind = authorization.SubjectUser },
		func(q *identity.RecoveryQuery) { q.RecordID = "" },
	} {
		invalid := q
		edit(&invalid)
		if validQuerySubject(invalid) {
			t.Fatal("foreign subject substituted for risk policy")
		}
	}
}

func TestRiskPolicyPlanRequiresOriginalIDAndExactCanonicalAdapter(t *testing.T) {
	c, command, p := sitePlanFixture(t, false)
	reg := RiskPolicyChangeRegistration()
	s, _ := command.Feature()
	s.Operation = reg.Operation
	s.Binding.OperationID, s.Binding.SchemaID = reg.Operation.OperationID, reg.Operation.SchemaID
	for i := range s.Fields {
		if s.Fields[i].Name == "site.event-id" {
			s.Fields[i].Name = "risk-policy.event-id"
		}
	}
	command, err := identity.NewFeatureCommand(s)
	if err != nil {
		t.Fatal(err)
	}
	owner := &siteFeaturePlanProbe{featureRegistryContributor{descriptor: reg.Contributor, operations: []identity.FeatureOperation{reg.Operation}}}
	legacy := &siteRecoveryPlanPhases{registryContributor{c.registry.state.entries[2].descriptor}}
	entries := []Contributor{&siteRecoveryPlanPhases{registryContributor{c.registry.state.entries[0].descriptor}}, &siteRecoveryPlanPhases{registryContributor{c.registry.state.entries[1].descriptor}}, legacy, owner}
	r, err := NewContributorRegistry(entries)
	if err != nil {
		t.Fatal(err)
	}
	c.registry = r
	p.Contributors, p.Feature, p.SubjectType = r.Descriptors(), &reg, "risk_policy"
	p.Lifecycle.EventType = string(identity.LifecycleRiskPolicyChangedV1)
	p.Audits[0].EventType = reg.Operation.OperationID
	p.Audits[0].BindingDigest = securityAuditScopeDigest(s.Binding, &reg.Operation, "risk_policy", s.Binding.RecordID, audit.ActorService, "identity-feature-audit-binding-v1")
	if _, err := c.PrepareCommandPlan(s.Binding, command, p); err == nil {
		t.Fatal("risk policy admitted legacy lifecycle fallback")
	}
	entries[2] = &riskPolicyPlanOutbox{*legacy}
	r, err = NewContributorRegistry(entries)
	if err != nil {
		t.Fatal(err)
	}
	c.registry = r
	p.Contributors = r.Descriptors()
	prepared, err := c.PrepareCommandPlan(s.Binding, command, p)
	if err != nil {
		t.Fatal("canonical risk policy plan", err)
	}
	wire, err := encodeFeaturePlan(s.Binding, [32]byte{1}, prepared)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := decodeFeaturePlan(s.Binding, [32]byte{1}, wire)
	if err != nil || parsed.Lifecycle == nil || *parsed.Lifecycle != *p.Lifecycle {
		t.Fatal("original risk policy event lost in durable codec", err)
	}
	for _, edit := range []func(*CommandPlan){
		func(p *CommandPlan) { p.Lifecycle.CanonicalEventID = "" },
		func(p *CommandPlan) { p.Lifecycle.CanonicalEventID = identity.LifecycleEventID(s.Binding.CommandID) },
		func(p *CommandPlan) { p.Lifecycle.BeforeVersion = 0 },
		func(p *CommandPlan) { p.Lifecycle.AfterVersion++ },
		func(p *CommandPlan) { p.SubjectType = "hibp_configuration" },
	} {
		invalid := p
		life := *p.Lifecycle
		invalid.Lifecycle = &life
		edit(&invalid)
		if _, err := c.PrepareCommandPlan(s.Binding, command, invalid); err == nil {
			t.Fatal("false policy transition admitted")
		}
	}
}
