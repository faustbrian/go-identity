package postgres

import (
	"context"
	"math"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

type scimConnectionDeletionSettlementStager interface {
	StageSCIMConnectionDeletionSettlement(context.Context, FeatureExecutionContributor, identity.Command, identity.CascadeID, uint64) (string, error)
}

func scimConnectionDeletionSettlementAPI(t *testing.T, w Work) scimConnectionDeletionSettlementStager {
	t.Helper()
	stager, ok := any(w).(scimConnectionDeletionSettlementStager)
	if !ok {
		t.Fatal("Work lacks the native SCIM connection-deletion settlement binding")
	}
	return stager
}

func scimConnectionDeletionSettlementTestWork(t *testing.T) (Work, *providerDeletionLifecycleParticipant, identity.Command) {
	t.Helper()
	return scimSettlementTestWork(t, false)
}

// scimSettlementTestWork is the administrator's settlement Work, or with
// service the organization deletion service actor's.
func scimSettlementTestWork(t *testing.T, service bool) (Work, *providerDeletionLifecycleParticipant, identity.Command) {
	t.Helper()
	spec := featureCodecSpec()
	op := identity.FeatureOperation{Owner: "scim", OperationID: "identity.scim.connection-delete.settle",
		SchemaID: "scim-connection-deletion-settlement-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser,
		VersionPolicy: identity.FeatureVersionSequential}
	descriptor := ContributorDescriptor{Owner: "scim/postgres", ContractID: "scim.connection-deletion-settlement", Version: 1}
	if service {
		op, descriptor = scimOrganizationDeletionStepOperation("settle"), SCIMConnectionOrganizationDeletionDescriptor()
	}
	spec.Operation = op
	spec.Binding.OperationID, spec.Binding.SchemaID, spec.Binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	spec.Binding.ActorID = identity.ActorID(spec.Binding.UserID)
	if service {
		spec.Binding.UserID, spec.Binding.ActorID, spec.Binding.ActorKind = "", "reconciler", authorization.SubjectServiceAccount
	}
	spec.Binding.RecordID = "AAAAAAAAAAAAAAAAAAAAAQ"
	spec.Fields = []identity.FeatureField{
		{Name: "connection-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: spec.Binding.RecordID}},
		{Name: "cascade-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(testSCIMDeleteCascade)}},
		{Name: "generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 1}},
		{Name: "expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 3}},
	}
	command := featureCodecCommand(t, spec)
	owner := &providerDeletionLifecycleParticipant{descriptor: descriptor}
	owner.operations = []identity.FeatureOperation{op}
	feature := &FeatureRegistration{Operation: op, Contributor: owner.Descriptor()}
	lifecycle := &LifecyclePlan{EventType: "scim_connection.deleted.v1", EventIndex: 2, BeforeVersion: 3, AfterVersion: 4}
	plan := &admittedKernelPlan{binding: spec.Binding, feature: feature, lifecycle: lifecycle, subjectType: "scim_connection", fingerprint: [32]byte{7}}
	w := Work{state: &workState{
		ctx: t.Context(), binding: spec.Binding, generation: 9, feature: feature, subjectType: "scim_connection",
		featureInvocation: owner, featureApplying: true, featureApplyCommand: &command,
		execution: &domainExecution{reservation: &reservationState{plan: plan, journal: journalReservation{generation: 9}}},
	}}
	if err := bindLifecyclePlan(w, lifecycle); err != nil {
		t.Fatal(err)
	}
	record, err := securityMutationAudit(t.Context(), spec.Binding, 3, 4, providerDeletionLifecycleTime(), "committed", op.OperationID, "scim_connection", spec.Binding.RecordID, "protected", true)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := FeatureAuditBindingDigest(spec.Binding, op, "scim_connection", record)
	if err != nil {
		t.Fatal(err)
	}
	auditPlan := AuditPlan{EventType: op.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true, RetentionClass: "protected"}
	if err := bindAuditPlans(w, []AuditPlan{auditPlan}); err != nil {
		t.Fatal(err)
	}
	if err := w.StageAudit(0, record); err != nil {
		t.Fatal(err)
	}
	return w, owner, command
}

func TestSCIMConnectionDeletionSettlementBindsOriginalCascadeToTerminalEvent(t *testing.T) {
	w, owner, command := scimConnectionDeletionSettlementTestWork(t)
	eventID, err := scimConnectionDeletionSettlementAPI(t, w).StageSCIMConnectionDeletionSettlement(t.Context(), owner, command, testSCIMDeleteCascade, 1)
	if err != nil || eventID == "" || w.state.lifecycle.record != nil || w.state.sqlStarted {
		t.Fatal("binding must return correlation without staging or SQL", err)
	}
	w.state.featureInvocation, w.state.featureApplyCommand, w.state.featureApplying = nil, nil, false
	if err := w.StageLifecycle(2, providerDeletionLifecycleTime()); err != nil {
		t.Fatal(err)
	}
	records, err := w.StagedLifecycle()
	if err != nil || len(records) != 1 {
		t.Fatal("terminal event unavailable to the existing outbox phase", err)
	}
	r := records[0]
	if r.ID != eventID || r.CascadeID != testSCIMDeleteCascade || r.CascadeGeneration != 1 ||
		r.EventType != "scim_connection.deleted.v1" || r.EventIndex != 2 ||
		r.SubjectType != "scim_connection" || r.SubjectID != "AAAAAAAAAAAAAAAAAAAAAQ" ||
		r.BeforeVersion != 3 || r.AfterVersion != 4 || r.CommandID != w.state.binding.CommandID ||
		r.TenantID != w.state.binding.TenantID || r.UserID != w.state.binding.UserID ||
		r.OperationID != "identity.scim.connection-delete.settle" || r.OccurredAt != providerDeletionLifecycleTime() {
		t.Fatalf("terminal event lost the original command, connection or cascade: %#v", r)
	}
	if w.state.generation == r.CascadeGeneration {
		t.Fatal("fixture must distinguish reservation generation from original cascade generation")
	}
	other, otherOwner, otherCommand := scimConnectionDeletionSettlementTestWork(t)
	againID, err := scimConnectionDeletionSettlementAPI(t, other).StageSCIMConnectionDeletionSettlement(t.Context(), otherOwner, otherCommand, testSCIMDeleteCascade, 1)
	if err != nil || againID != eventID {
		t.Fatal("same command and lifecycle index changed deterministic correlation", err)
	}
	records[0].CascadeID, records[0].CascadeGeneration = "changed-copy", 99
	again, err := w.StagedLifecycle()
	if err != nil || again[0].CascadeID != testSCIMDeleteCascade || again[0].CascadeGeneration != 1 {
		t.Fatal("returned lifecycle copy changed the frozen settlement binding", err)
	}
}

func TestSCIMConnectionDeletionSettlementRejectsMismatchedCommandFields(t *testing.T) {
	for _, fieldName := range []string{"connection-id", "cascade-id", "generation", "expected-version"} {
		for _, mode := range []string{"missing", "wrong-kind", "zero", "different"} {
			t.Run(fieldName+"/"+mode, func(t *testing.T) {
				w, owner, command := scimConnectionDeletionSettlementTestWork(t)
				spec, _ := command.Feature()
				for i := range spec.Fields {
					field := &spec.Fields[i]
					if field.Name != fieldName {
						continue
					}
					switch mode {
					case "missing":
						spec.Fields = append(spec.Fields[:i], spec.Fields[i+1:]...)
					case "wrong-kind":
						field.Value = identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte("not-the-declared-type")}
					case "zero":
						field.Value.Text, field.Value.Uint64 = "", 0
					case "different":
						if field.Value.Kind == identity.FeatureText {
							field.Value.Text = "AgICAgICAgICAgICAgICAg"
						} else {
							field.Value.Uint64++
						}
					}
					break
				}
				command = featureCodecCommand(t, spec)
				w.state.featureApplyCommand = &command
				eventID, err := scimConnectionDeletionSettlementAPI(t, w).StageSCIMConnectionDeletionSettlement(t.Context(), owner, command, testSCIMDeleteCascade, 1)
				if err == nil || eventID != "" || w.usable() == nil || w.state.sqlStarted || w.state.lifecycle.record != nil {
					t.Fatal("mismatched command fields returned correlation or left Work usable")
				}
			})
		}
	}
}

func TestSCIMConnectionDeletionSettlementRejectsUnownedOrOffPhaseBinding(t *testing.T) {
	for _, mode := range []string{
		"empty-id", "zero-id", "malformed-id", "noncanonical-id", "foreign-id", "zero-generation", "future-generation", "reservation-generation",
		"foreign-owner", "nil-owner", "returned", "admission-only", "commit-phase", "missing-original", "reconstructed-command",
		"nil-context", "cancelled-context", "closed-work", "expired-work", "failed-work",
		"wrong-descriptor-owner", "wrong-descriptor-contract", "future-descriptor", "wrong-operation-owner", "admission-operation", "unrelated-operation",
		"wrong-schema", "future-schema", "omitted-record", "anonymous-subject", "snapshot-import", "unchanged-version-policy",
		"wrong-subject", "foreign-record", "malformed-record", "noncanonical-record", "zero-record", "api-key-actor", "service-actor", "foreign-human-actor",
		"missing-plan", "requested-event", "unrelated-event", "zero-predecessor", "overflow-predecessor", "wrong-successor", "already-materialized",
	} {
		t.Run(mode, func(t *testing.T) {
			w, owner, command := scimConnectionDeletionSettlementTestWork(t)
			participant, candidate, ctx := FeatureExecutionContributor(owner), command, context.Context(t.Context())
			id, generation := testSCIMDeleteCascade, uint64(1)
			switch mode {
			case "empty-id":
				id = ""
			case "zero-id":
				id = "AAAAAAAAAAAAAAAAAAAAAA"
			case "malformed-id":
				id = "not-a-cascade"
			case "noncanonical-id":
				id = "AQEBAQEBAQEBAQEBAQEBAR"
			case "foreign-id":
				id = "AgICAgICAgICAgICAgICAg"
			case "zero-generation":
				generation = 0
			case "future-generation":
				generation = 2
			case "reservation-generation":
				generation = w.state.generation
			case "foreign-owner":
				participant = &providerDeletionLifecycleParticipant{descriptor: owner.descriptor}
			case "nil-owner":
				participant = nil
			case "returned":
				w.state.featureInvocation = nil
			case "admission-only":
				w.state.featureApplying = false
			case "commit-phase":
				w.state.featureCommitting = true
			case "missing-original":
				w.state.featureApplyCommand = nil
			case "reconstructed-command":
				spec, _ := command.Feature()
				candidate = featureCodecCommand(t, spec)
			case "nil-context":
				ctx = nil
			case "cancelled-context":
				cancelled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = cancelled
			case "closed-work":
				w.state.closed = true
			case "expired-work":
				cancelled, cancel := context.WithCancel(ctx)
				cancel()
				w.state.ctx = cancelled
			case "failed-work":
				w.state.failed = invalidWork()
			case "wrong-descriptor-owner":
				w.state.feature.Contributor.Owner = "scim/other/postgres"
			case "wrong-descriptor-contract":
				w.state.feature.Contributor.ContractID = "identity.scim.managed-connection-delete"
			case "future-descriptor":
				w.state.feature.Contributor.Version++
			case "wrong-operation-owner":
				w.state.feature.Operation.Owner = "sso"
			case "admission-operation":
				w.state.feature.Operation.OperationID = "identity.scim.connection-delete"
			case "unrelated-operation":
				w.state.feature.Operation.OperationID = "identity.scim.connection-update"
			case "wrong-schema":
				w.state.feature.Operation.SchemaID = "scim-connection-delete-v1"
			case "future-schema":
				w.state.feature.Operation.SchemaVersion++
			case "omitted-record":
				w.state.feature.Operation.RecordRequirement = identity.FeatureRecordOmitted
			case "anonymous-subject":
				w.state.feature.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
			case "snapshot-import":
				w.state.feature.Operation.VersionPolicy = identity.FeatureVersionSnapshotImport
			case "unchanged-version-policy":
				w.state.feature.Operation.VersionPolicy = identity.FeatureVersionSequentialOrUnchanged
			case "wrong-subject":
				w.state.subjectType = "sso_provider"
			case "foreign-record":
				w.state.binding.RecordID = "AgICAgICAgICAgICAgICAg"
			case "malformed-record":
				w.state.binding.RecordID = "connection-a"
			case "noncanonical-record":
				w.state.binding.RecordID = "AQEBAQEBAQEBAQEBAQEBAR"
			case "zero-record":
				w.state.binding.RecordID = "AAAAAAAAAAAAAAAAAAAAAA"
			case "api-key-actor":
				w.state.binding.ActorKind = authorization.SubjectAPIKey
			case "service-actor":
				w.state.binding.ActorKind = authorization.SubjectServiceAccount
			case "foreign-human-actor":
				w.state.binding.ActorID = "different-human"
			case "missing-plan":
				w.state.lifecycle = nil
			case "requested-event":
				w.state.lifecycle.plan.EventType = "scim_connection.deletion_requested.v1"
			case "unrelated-event":
				w.state.lifecycle.plan.EventType = "scim_connection.disabled.v1"
			case "zero-predecessor":
				w.state.lifecycle.plan.BeforeVersion, w.state.lifecycle.plan.AfterVersion = 0, 1
			case "overflow-predecessor":
				w.state.lifecycle.plan.BeforeVersion, w.state.lifecycle.plan.AfterVersion = math.MaxUint64, 0
			case "wrong-successor":
				w.state.lifecycle.plan.AfterVersion++
			case "already-materialized":
				w.state.lifecycle.record = &StagedLifecycle{}
			}
			bindingChanged := w.state.binding != w.state.execution.reservation.plan.binding
			profileGenerationChanged := mode == "zero-generation" || mode == "future-generation" || mode == "reservation-generation"
			profileVersionChanged := mode == "zero-predecessor" || mode == "overflow-predecessor"
			if bindingChanged || profileGenerationChanged || profileVersionChanged {
				spec, _ := command.Feature()
				spec.Binding = w.state.binding
				for i := range spec.Fields {
					field := &spec.Fields[i]
					switch {
					case field.Name == "connection-id" && (mode == "malformed-record" || mode == "noncanonical-record" || mode == "zero-record"):
						field.Value.Text = spec.Binding.RecordID
					case field.Name == "generation" && profileGenerationChanged:
						field.Value.Uint64 = generation
					case field.Name == "expected-version" && profileVersionChanged:
						field.Value.Uint64 = w.state.lifecycle.plan.BeforeVersion
					}
				}
				candidate = featureCodecCommand(t, spec)
				w.state.featureApplyCommand = &candidate
				w.state.execution.reservation.plan.binding = w.state.binding
			}
			eventID, err := scimConnectionDeletionSettlementAPI(t, w).StageSCIMConnectionDeletionSettlement(ctx, participant, candidate, id, generation)
			if err == nil || eventID != "" || w.usable() == nil || w.state.sqlStarted {
				t.Fatal("invalid settlement returned correlation or left Work usable")
			}
		})
	}
	if eventID, err := scimConnectionDeletionSettlementAPI(t, Work{}).StageSCIMConnectionDeletionSettlement(t.Context(), nil, identity.Command{}, "", 0); err == nil || eventID != "" {
		t.Fatal("zero Work accepted a settlement binding")
	}
}

func TestSCIMConnectionDeletionSettlementDuplicatePoisonsSharedWork(t *testing.T) {
	w, owner, command := scimConnectionDeletionSettlementTestWork(t)
	copyOfWork := w
	if _, err := scimConnectionDeletionSettlementAPI(t, w).StageSCIMConnectionDeletionSettlement(t.Context(), owner, command, testSCIMDeleteCascade, 1); err != nil {
		t.Fatal(err)
	}
	eventID, err := scimConnectionDeletionSettlementAPI(t, copyOfWork).StageSCIMConnectionDeletionSettlement(t.Context(), owner, command, testSCIMDeleteCascade, 1)
	if err == nil || eventID != "" || w.usable() == nil || w.state.sqlStarted {
		t.Fatal("duplicate through a Work copy left the shared transaction usable")
	}
	if err := w.StageLifecycle(2, providerDeletionLifecycleTime()); err == nil || w.state.lifecycle.record != nil {
		t.Fatal("ignored duplicate still materialized a terminal event")
	}
}

func TestSCIMConnectionDeletionSettlementRequiresBindingForReservedTerminalEvent(t *testing.T) {
	for _, purpose := range []string{"identity.scim.connection-delete.settle", "identity.scim.connection-delete", "identity.scim.connection-update"} {
		t.Run(purpose, func(t *testing.T) {
			w, _, _ := scimConnectionDeletionSettlementTestWork(t)
			w.state.feature.Operation.OperationID = purpose
			if err := w.StageLifecycle(2, providerDeletionLifecycleTime()); err == nil || w.usable() == nil || w.state.lifecycle.record != nil || w.state.sqlStarted {
				t.Fatal("unbound reserved terminal event reached outbox materialization")
			}
		})
	}
}

func TestSCIMConnectionDeletionSettlementRejectsLifecyclePlanChangedAfterBinding(t *testing.T) {
	for _, mode := range []string{"event", "index", "predecessor", "successor"} {
		t.Run(mode, func(t *testing.T) {
			w, owner, command := scimConnectionDeletionSettlementTestWork(t)
			if _, err := scimConnectionDeletionSettlementAPI(t, w).StageSCIMConnectionDeletionSettlement(t.Context(), owner, command, testSCIMDeleteCascade, 1); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "event":
				w.state.lifecycle.plan.EventType = "scim_connection.disabled.v1"
			case "index":
				w.state.lifecycle.plan.EventIndex++
			case "predecessor":
				w.state.lifecycle.plan.BeforeVersion--
			case "successor":
				w.state.lifecycle.plan.AfterVersion++
			}
			if err := w.StageLifecycle(w.state.lifecycle.plan.EventIndex, providerDeletionLifecycleTime()); err == nil || w.usable() == nil || w.state.lifecycle.record != nil || w.state.sqlStarted {
				t.Fatal("changed lifecycle plan reused frozen settlement correlation")
			}
		})
	}
}

// The organization deletion service actor's settlement binds the cascade to
// the connection's deleted event exactly as the administrator's does, with no
// user; the administrator's settlement run by a service actor is refused.
func TestSCIMOrganizationDeletionSettlementBindsTheDeletedEvent(t *testing.T) {
	w, owner, command := scimSettlementTestWork(t, true)
	eventID, err := scimConnectionDeletionSettlementAPI(t, w).StageSCIMConnectionDeletionSettlement(t.Context(), owner, command, testSCIMDeleteCascade, 1)
	if err != nil || eventID == "" {
		t.Fatal("the service actor's settlement did not bind its cascade", err)
	}
	w.state.featureInvocation, w.state.featureApplyCommand, w.state.featureApplying = nil, nil, false
	if err := w.StageLifecycle(2, providerDeletionLifecycleTime()); err != nil {
		t.Fatal(err)
	}
	records, err := w.StagedLifecycle()
	if err != nil || len(records) != 1 || records[0].ID != eventID || records[0].EventType != "scim_connection.deleted.v1" || records[0].UserID != "" ||
		records[0].CascadeID != testSCIMDeleteCascade || records[0].OperationID != scimOrganizationDeletionStepOperation("settle").OperationID {
		t.Fatalf("the service actor's deleted event lost its cascade or gained a user: %#v %v", records, err)
	}
	human, humanOwner, humanCommand := scimSettlementTestWork(t, false)
	human.state.binding.UserID, human.state.binding.ActorID, human.state.binding.ActorKind = "", "reconciler", authorization.SubjectServiceAccount
	if _, err := scimConnectionDeletionSettlementAPI(t, human).StageSCIMConnectionDeletionSettlement(t.Context(), humanOwner, humanCommand, testSCIMDeleteCascade, 1); err == nil {
		t.Fatal("a service actor ran the administrator's settlement")
	}
}
