package postgres

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const testSCIMDeleteCascade identity.CascadeID = "AQEBAQEBAQEBAQEBAQEBAQ"

func TestSCIMConnectionDeletionCascadeCorrelatesOnlyOriginalWork(t *testing.T) {
	w, owner, command := scimDeletionTestWork(t, "identity.scim.connection-delete", "scim_connection.deletion_requested.v1")
	eventID, err := w.StageSCIMConnectionDeletionCascade(t.Context(), owner, command, testSCIMDeleteCascade)
	if err != nil || eventID == "" || w.state.lifecycle.record != nil || w.state.sqlStarted {
		t.Fatal("binding did not return correlation without materializing the event", err)
	}
	w.state.featureInvocation, w.state.featureApplyCommand, w.state.featureApplying = nil, nil, false
	if err := w.StageLifecycle(2, providerDeletionLifecycleTime()); err != nil {
		t.Fatal(err)
	}
	records, err := w.StagedLifecycle()
	if err != nil || len(records) != 1 {
		t.Fatal("the original event is unavailable to the lifecycle contributor", err)
	}
	event := records[0]
	if event.ID != eventID || event.CascadeID != testSCIMDeleteCascade || event.CascadeGeneration != 1 ||
		event.OperationID != "identity.scim.connection-delete" || event.EventType != "scim_connection.deletion_requested.v1" ||
		event.SubjectType != "scim_connection" || event.SubjectID != "AAAAAAAAAAAAAAAAAAAAAQ" ||
		event.BeforeVersion != 3 || event.AfterVersion != 4 || event.CommandID != w.state.binding.CommandID {
		t.Fatal("the staged event lost original connection or cascade identity")
	}
}

func TestSCIMConnectionDeletionCascadeRejectsWrongOrUnboundLifecycle(t *testing.T) {
	for _, tc := range []struct {
		name, operation, event string
	}{
		{"missing apply binding", "identity.scim.connection-delete", "scim_connection.deletion_requested.v1"},
		{"unrelated operation", "identity.scim.connection-update", "scim_connection.deletion_requested.v1"},
		{"premature terminal event", "identity.scim.connection-delete", "scim_connection.deleted.v1"},
		{"foreign terminal event", "identity.scim.connection-update", "scim_connection.deleted.v1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, _, _ := scimDeletionTestWork(t, tc.operation, tc.event)
			if err := w.StageLifecycle(2, providerDeletionLifecycleTime()); err == nil || w.usable() == nil {
				t.Fatal("wrong or unbound deletion event did not fail closed")
			}
		})
	}
	w, _, _ := scimDeletionTestWork(t, "identity.scim.connection-token-revoke", "scim_connection.token_revoked.v1")
	if err := w.StageLifecycle(2, providerDeletionLifecycleTime()); err != nil {
		t.Fatal("ordinary SCIM lifecycle was incorrectly made a cascade", err)
	}
	if events, err := w.StagedLifecycle(); err != nil || len(events) != 1 || events[0].CascadeID != "" || events[0].CascadeGeneration != 0 {
		t.Fatal("ordinary lifecycle changed its projection", err)
	}
}

func TestSCIMConnectionDeletionCascadeBindingRejectsForeignWork(t *testing.T) {
	for _, mode := range []string{"wrong phase", "foreign contributor", "invalid cascade", "wrong event", "wrong operation", "version differs from command", "duplicate"} {
		t.Run(mode, func(t *testing.T) {
			operation, event := "identity.scim.connection-delete", "scim_connection.deletion_requested.v1"
			if mode == "wrong event" {
				event = "scim_connection.deleted.v1"
			}
			if mode == "wrong operation" {
				operation = "identity.scim.connection-update"
			}
			w, owner, command := scimDeletionTestWork(t, operation, event)
			id := testSCIMDeleteCascade
			switch mode {
			case "wrong phase":
				w.state.featureCommitting = true
			case "foreign contributor":
				owner = &providerDeletionLifecycleParticipant{descriptor: owner.descriptor}
			case "invalid cascade":
				id = "AAAAAAAAAAAAAAAAAAAAAA"
			case "version differs from command":
				w.state.lifecycle.plan.BeforeVersion, w.state.lifecycle.plan.AfterVersion = 4, 5
			case "duplicate":
				if _, err := w.StageSCIMConnectionDeletionCascade(t.Context(), owner, command, id); err != nil {
					t.Fatal("original binding did not reach the duplicate check", err)
				}
			}
			if eventID, err := w.StageSCIMConnectionDeletionCascade(t.Context(), owner, command, id); err == nil || eventID != "" || w.usable() == nil {
				t.Fatal("invalid invocation exposed correlation or left Work usable")
			}
		})
	}
}

func scimDeletionTestWork(t *testing.T, action, event string) (Work, *providerDeletionLifecycleParticipant, identity.Command) {
	t.Helper()
	spec := featureCodecSpec()
	op := identity.FeatureOperation{Owner: "scim", OperationID: action, SchemaID: action + ".managed-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	const subject = "scim_connection"
	spec.Operation = op
	spec.Binding.OperationID, spec.Binding.SchemaID = op.OperationID, op.SchemaID
	spec.Binding.ActorID = identity.ActorID(spec.Binding.UserID)
	spec.Binding.RecordID = "AAAAAAAAAAAAAAAAAAAAAQ"
	spec.Fields = []identity.FeatureField{{Name: "expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 3}}}
	command := featureCodecCommand(t, spec)
	owner := &providerDeletionLifecycleParticipant{descriptor: ContributorDescriptor{Owner: "scim/postgres", ContractID: "identity.scim.managed-connection-delete", Version: 1}}
	owner.operations = []identity.FeatureOperation{op}
	feature := &FeatureRegistration{Operation: op, Contributor: owner.Descriptor()}
	lifecycle := &LifecyclePlan{EventType: event, EventIndex: 2, BeforeVersion: 3, AfterVersion: 4}
	plan := &admittedKernelPlan{binding: spec.Binding, feature: feature, lifecycle: lifecycle, subjectType: subject, fingerprint: [32]byte{7}}
	w := Work{state: &workState{
		ctx: t.Context(), binding: spec.Binding, generation: 9, feature: feature, subjectType: subject,
		featureInvocation: owner, featureApplying: true, featureApplyCommand: &command,
		execution: &domainExecution{reservation: &reservationState{plan: plan, journal: journalReservation{generation: 9}}},
	}}
	if err := bindLifecyclePlan(w, lifecycle); err != nil {
		t.Fatal(err)
	}
	record, err := securityMutationAudit(t.Context(), spec.Binding, 3, 4, providerDeletionLifecycleTime(), "committed", action, subject, spec.Binding.RecordID, "protected", true)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := FeatureAuditBindingDigest(spec.Binding, op, subject, record)
	if err != nil {
		t.Fatal(err)
	}
	auditPlan := AuditPlan{EventType: action, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true, RetentionClass: "protected"}
	if err := bindAuditPlans(w, []AuditPlan{auditPlan}); err != nil {
		t.Fatal(err)
	}
	if err := w.StageAudit(0, record); err != nil {
		t.Fatal(err)
	}
	return w, owner, command
}

// The organization deletion service actor's admission binds the cascade to the
// connection's deletion-requested event like the administrator's, with no
// user; a service actor on the administrator's admission is refused.
func TestSCIMOrganizationDeletionAdmissionBindsTheRequestedEvent(t *testing.T) {
	w, owner, command := scimDeletionTestWork(t, "identity.scim.connection-delete", "scim_connection.deletion_requested.v1")
	op := scimOrganizationDeletionStepOperation("admit")
	spec, _ := command.Feature()
	spec.Operation = op
	spec.Binding.OperationID, spec.Binding.SchemaID, spec.Binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	spec.Binding.UserID, spec.Binding.ActorID, spec.Binding.ActorKind = "", "reconciler", authorization.SubjectServiceAccount
	service := featureCodecCommand(t, spec)
	owner.descriptor, owner.operations = SCIMConnectionOrganizationDeletionDescriptor(), []identity.FeatureOperation{op}
	feature := &FeatureRegistration{Operation: op, Contributor: owner.Descriptor()}
	w.state.binding, w.state.feature, w.state.featureApplyCommand = spec.Binding, feature, &service
	w.state.execution.reservation.plan.binding, w.state.execution.reservation.plan.feature = spec.Binding, feature
	eventID, err := w.StageSCIMConnectionDeletionCascade(t.Context(), owner, service, testSCIMDeleteCascade)
	if err != nil || eventID == "" {
		t.Fatal("the service actor's admission did not bind its cascade", err)
	}
	other, otherOwner, otherCommand := scimDeletionTestWork(t, "identity.scim.connection-delete", "scim_connection.deletion_requested.v1")
	other.state.binding.UserID, other.state.binding.ActorID, other.state.binding.ActorKind = "", "reconciler", authorization.SubjectServiceAccount
	if _, err := other.StageSCIMConnectionDeletionCascade(t.Context(), otherOwner, otherCommand, testSCIMDeleteCascade); err == nil {
		t.Fatal("a service actor ran the administrator's admission")
	}
}
