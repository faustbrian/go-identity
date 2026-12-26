package postgres

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestSCIMConnectionOrganizationDeletionStepsAreOwnedRecordOperations(t *testing.T) {
	regs := SCIMConnectionOrganizationDeletionRegistrations()
	if len(regs) != len(identity.SCIMConnectionOrganizationDeletionOperations()) {
		t.Fatal("a SCIM organization deletion step has no registration")
	}
	events := map[string]bool{}
	for _, reg := range regs {
		event := recordFeatureEvent(reg)
		if !featureEventName(event) || events[event] || recordFeatureSubject(reg) != "scim_connection" || !featureContributorOwns(reg.Contributor, reg.Operation) {
			t.Fatal("a SCIM organization deletion step is not an owned record operation", reg.Operation.OperationID, event)
		}
		events[event] = true
		for name, change := range map[string]func(*FeatureRegistration){
			"other contract": func(r *FeatureRegistration) { r.Contributor.ContractID = "scim.connection-deletion-bulk-progress" },
			"other owner":    func(r *FeatureRegistration) { r.Contributor.Owner = "sso/postgres" },
			"user subject":   func(r *FeatureRegistration) { r.Operation.SubjectRequirement = identity.FeatureSubjectUser },
			"other schema":   func(r *FeatureRegistration) { r.Operation.SchemaID += "x" },
		} {
			changed := reg
			change(&changed)
			if recordFeatureEvent(changed) != "" || featureContributorOwns(changed.Contributor, changed.Operation) {
				t.Fatal(name, "acquired a SCIM organization deletion step", reg.Operation.OperationID)
			}
		}
		q := identity.RecoveryQuery{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant-a", RecordID: "connection-a", ActorID: "reconciler",
			ActorKind: authorization.SubjectServiceAccount, OperationID: reg.Operation.OperationID}
		if !validQuerySubject(q) {
			t.Fatal("an exact SCIM organization deletion recovery query was refused", reg.Operation.OperationID)
		}
		human := q
		human.ActorKind, human.UserID = authorization.SubjectUser, "user-a"
		if validQuerySubject(human) {
			t.Fatal("a user recovered a SCIM organization deletion step", reg.Operation.OperationID)
		}
	}
}

// Every SCIM organization deletion step's command scope, with its version
// policy, round-trips through the observed-scope decoder that query,
// recovery and abandoned-lease reconciliation read.
func TestSCIMConnectionOrganizationDeletionScopesRoundTrip(t *testing.T) {
	for _, reg := range SCIMConnectionOrganizationDeletionRegistrations() {
		b := codecBinding()
		b.UserID, b.ActorID, b.ActorKind = "", "reconciler", authorization.SubjectServiceAccount
		b.OperationID, b.SchemaID, b.SchemaVersion, b.RecordID = reg.Operation.OperationID, reg.Operation.SchemaID, reg.Operation.SchemaVersion, "connection-a"
		s := identity.FeatureCommandSpec{Binding: b, Operation: reg.Operation, Fields: []identity.FeatureField{
			{Name: "scim.connection", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "connection-a"}}}}
		claim, err := prepareClaim(featureCodecCommand(t, s), [32]byte{1})
		if err != nil {
			t.Fatal("a SCIM organization deletion command was refused", reg.Operation.OperationID, err)
		}
		got, op, err := decodeObservedScope(claim.safeFields)
		if err != nil || got != s.Binding || op == nil || *op != reg.Operation {
			t.Fatal("a SCIM organization deletion scope did not round-trip", reg.Operation.OperationID, reg.Operation.VersionPolicy, err)
		}
	}
}

// A middle step's plan, with its unchanged connection version, and its
// committed receipt survive the plan and journal codecs recovery reads;
// a plan that advances the connection is refused.
func TestSCIMConnectionOrganizationDeletionMiddleStepPlanAndReceiptRoundTrip(t *testing.T) {
	regs := SCIMConnectionOrganizationDeletionRegistrations()
	reg := regs[len(regs)-5] // scim-ack
	if reg.Operation.VersionPolicy != identity.FeatureVersionUnchanged {
		t.Fatal("the middle step does not keep the connection version", reg.Operation.OperationID)
	}
	b := codecBinding()
	b.UserID, b.ActorID, b.ActorKind = "", "reconciler", authorization.SubjectServiceAccount
	b.OperationID, b.SchemaID, b.SchemaVersion, b.RecordID = reg.Operation.OperationID, reg.Operation.SchemaID, reg.Operation.SchemaVersion, "connection-a"
	s := identity.FeatureCommandSpec{Binding: b, Operation: reg.Operation, Fields: []identity.FeatureField{
		{Name: "scim.connection", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "connection-a"}}}}
	claim, err := prepareClaim(featureCodecCommand(t, s), [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	receipt := identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "step-audit", Feature: &identity.FeatureReceipt{Operation: reg.Operation, BeforeVersion: 5, AfterVersion: 5}}
	wire, err := encodeJournalResult(claim, receipt)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := decodeJournalResult(claim, wire); err != nil || got.Feature == nil || *got.Feature != *receipt.Feature || got.User != (identity.User{}) {
		t.Fatal("a middle step's receipt did not round-trip", err)
	}
	_, _, plan := featurePlanFixture(t)
	previous := plan.Feature.Contributor
	plan.Feature = &FeatureRegistration{Contributor: reg.Contributor, Operation: reg.Operation}
	plan.SubjectType = scimOrganizationDeletionSubject
	plan.Audits = plan.Audits[:1]
	plan.Audits[0].EventType, plan.Audits[0].RetentionClass = reg.Operation.OperationID, "standard"
	plan.Lifecycle.EventType, plan.Lifecycle.BeforeVersion, plan.Lifecycle.AfterVersion = scimOrganizationDeletionEvent(reg.Operation), 5, 5
	for i, contributor := range plan.Contributors {
		if contributor == previous {
			plan.Contributors[i] = reg.Contributor
		}
	}
	encoded, err := encodeFeaturePlan(b, [32]byte{1}, plan)
	if err != nil {
		t.Fatal("a middle step's unchanged plan was refused", err)
	}
	if historical, err := decodeFeaturePlan(b, [32]byte{1}, encoded); err != nil || historical.Feature == nil || historical.Feature.Operation != reg.Operation {
		t.Fatal("a middle step's plan did not round-trip", err)
	}
	plan.Lifecycle.AfterVersion = 6
	if _, err := encodeFeaturePlan(b, [32]byte{1}, plan); err == nil {
		t.Fatal("a middle step's plan advanced the connection")
	}
}

// The kernel's SCIM deletion step guards admit the human step run by its
// user and exactly its organization deletion variant run by a service actor
// against the connection at an unchanged version, and nothing in between.
func TestSCIMDeletionStepGuardsAdmitTheServiceActorVariant(t *testing.T) {
	for _, step := range []scimDeletionStep{
		{human: FeatureRegistration{Contributor: SCIMConnectionDeletionAuditAcknowledgementDescriptor(), Operation: SCIMConnectionDeletionAuditAcknowledgementOperation()},
			lifecycle: LifecyclePlan{EventType: "scim.connection_deletion_audit.acknowledged.v1", AfterVersion: 1}, subject: scimConnectionDeletionAuditSubject, serviceKey: "audit-ack"},
		{human: FeatureRegistration{Contributor: SCIMDeletionUnstartedBulkChildDescriptor(), Operation: SCIMDeletionUnstartedBulkChildOperation()},
			lifecycle: LifecyclePlan{EventType: scimDeletionUnstartedBulkChildEvent, AfterVersion: 1}, subject: scimDeletionUnstartedBulkChildSubject, serviceKey: "bulk-child-settle-unstarted"},
		scimDeletionAbortedChildStep(),
		{human: FeatureRegistration{Contributor: SCIMStandalonePreparationDispositionDescriptor(), Operation: SCIMStandalonePreparationDispositionOperation()},
			lifecycle: LifecyclePlan{EventType: scimStandalonePreparationEvent, AfterVersion: 1}, subject: scimStandalonePreparationSubject, serviceKey: "dispose-standalone-preparation"},
	} {
		op := scimOrganizationDeletionStepOperation(step.serviceKey)
		if op == (identity.FeatureOperation{}) {
			t.Fatal("no organization deletion operation for", step.serviceKey)
		}
		service := identity.CommandBinding{TenantID: "tenant-a", ActorID: "reconciler", ActorKind: authorization.SubjectServiceAccount, RecordID: "connection-a"}
		registration := FeatureRegistration{Contributor: SCIMConnectionOrganizationDeletionDescriptor(), Operation: op}
		unchanged := LifecyclePlan{EventType: scimOrganizationDeletionEvent(op), BeforeVersion: 5, AfterVersion: 5}
		work := Work{state: &workState{subjectType: scimOrganizationDeletionSubject}}
		if !step.admits(work, service, registration, unchanged, identity.FeatureCommandSpec{Operation: op}) {
			t.Fatal("the service-actor step was refused", step.serviceKey)
		}
		human := identity.CommandBinding{TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", ActorKind: authorization.SubjectUser, RecordID: "connection-a"}
		if !step.admits(Work{state: &workState{subjectType: step.subject}}, human, step.human, step.lifecycle, identity.FeatureCommandSpec{Operation: step.human.Operation}) {
			t.Fatal("the human step was refused", step.serviceKey)
		}
		for name, c := range map[string]struct {
			b         identity.CommandBinding
			reg       FeatureRegistration
			lifecycle LifecyclePlan
			subject   string
			op        identity.FeatureOperation
		}{
			"user actor":        {human, registration, unchanged, scimOrganizationDeletionSubject, op},
			"user beside":       {func() identity.CommandBinding { b := service; b.UserID = "user-a"; return b }(), registration, unchanged, scimOrganizationDeletionSubject, op},
			"no record":         {func() identity.CommandBinding { b := service; b.RecordID = ""; return b }(), registration, unchanged, scimOrganizationDeletionSubject, op},
			"advancing":         {service, registration, LifecyclePlan{EventType: unchanged.EventType, BeforeVersion: 5, AfterVersion: 6}, scimOrganizationDeletionSubject, op},
			"created":           {service, registration, LifecyclePlan{EventType: unchanged.EventType, AfterVersion: 1}, scimOrganizationDeletionSubject, op},
			"other event":       {service, registration, LifecyclePlan{EventType: step.lifecycle.EventType, BeforeVersion: 5, AfterVersion: 5}, scimOrganizationDeletionSubject, op},
			"human contributor": {service, FeatureRegistration{Contributor: step.human.Contributor, Operation: op}, unchanged, scimOrganizationDeletionSubject, op},
			"other subject":     {service, registration, unchanged, step.subject, op},
			"other step":        {service, registration, unchanged, scimOrganizationDeletionSubject, scimOrganizationDeletionStepOperation("settle")},
			"service on human":  {service, step.human, step.lifecycle, step.subject, step.human.Operation},
		} {
			if step.admits(Work{state: &workState{subjectType: c.subject}}, c.b, c.reg, c.lifecycle, identity.FeatureCommandSpec{Operation: c.op}) {
				t.Fatal("a guard admitted", name, step.serviceKey)
			}
		}
	}
}

// The standalone PATCH legacy presence read admits the service actor's SCIM
// acknowledgement and settlement beside the administrator's, and no other
// step or contributor.
func TestSCIMStandaloneLegacyPresenceAdmitsTheServiceActorSteps(t *testing.T) {
	service := SCIMConnectionOrganizationDeletionDescriptor()
	for _, step := range []string{"scim-ack", "settle"} {
		if !scimStandaloneLegacyPresenceFeature(FeatureRegistration{Contributor: service, Operation: scimOrganizationDeletionStepOperation(step)}) {
			t.Fatal("the service actor's step was refused the legacy presence read", step)
		}
	}
	if !scimStandaloneLegacyPresenceFeature(FeatureRegistration{Contributor: scimConnectionDeletionSettlementDescriptor(), Operation: scimConnectionDeletionSettlementOperation()}) {
		t.Fatal("the administrator's settlement was refused the legacy presence read")
	}
	for name, reg := range map[string]FeatureRegistration{
		"human contributor":   {Contributor: scimConnectionDeletionSettlementDescriptor(), Operation: scimOrganizationDeletionStepOperation("settle")},
		"other service step":  {Contributor: service, Operation: scimOrganizationDeletionStepOperation("sso-ack")},
		"service on human op": {Contributor: service, Operation: scimConnectionDeletionSettlementOperation()},
	} {
		if scimStandaloneLegacyPresenceFeature(reg) {
			t.Fatal("the legacy presence read admitted", name)
		}
	}
}
