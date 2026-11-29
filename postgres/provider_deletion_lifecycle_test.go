package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

type providerDeletionCascadeStager interface {
	StageProviderDeletionCascade(context.Context, FeatureExecutionContributor, identity.Command, identity.CascadeID) (string, error)
}

type providerDeletionLifecycleParticipant struct {
	scopeFeatureParticipant
	descriptor ContributorDescriptor
}

func (p *providerDeletionLifecycleParticipant) Descriptor() ContributorDescriptor {
	return p.descriptor
}

func providerDeletionTestOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider.delete", SchemaID: "sso-provider-delete-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func providerDeletionLifecycleWork(t *testing.T, operation identity.FeatureOperation, event string) (Work, *providerDeletionLifecycleParticipant, identity.Command) {
	t.Helper()
	spec := featureCodecSpec()
	spec.Operation = operation
	spec.Binding.OperationID, spec.Binding.SchemaID, spec.Binding.SchemaVersion = operation.OperationID, operation.SchemaID, operation.SchemaVersion
	spec.Binding.RecordID = "provider-a"
	spec.Fields = []identity.FeatureField{{Name: "expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 3}}}
	command := featureCodecCommand(t, spec)
	owner := &providerDeletionLifecycleParticipant{descriptor: ContributorDescriptor{Owner: "sso/postgres", ContractID: "identity.sso.providers", Version: 1}}
	owner.operations = []identity.FeatureOperation{operation}
	feature := &FeatureRegistration{Operation: operation, Contributor: owner.Descriptor()}
	lifecycle := &LifecyclePlan{EventType: event, EventIndex: 4, BeforeVersion: 3, AfterVersion: 4}
	plan := &admittedKernelPlan{binding: spec.Binding, feature: feature, lifecycle: lifecycle, subjectType: "sso_provider", fingerprint: [32]byte{7}}
	w := Work{state: &workState{
		ctx: t.Context(), binding: spec.Binding, generation: 9, feature: feature, subjectType: "sso_provider",
		featureInvocation: owner, featureApplying: true, featureApplyCommand: &command,
		execution: &domainExecution{reservation: &reservationState{plan: plan, journal: journalReservation{generation: 9}}},
	}}
	if err := bindLifecyclePlan(w, lifecycle); err != nil {
		t.Fatal("lifecycle fixture", err)
	}
	now := providerDeletionLifecycleTime()
	record, err := securityMutationAudit(t.Context(), spec.Binding, 3, 4, now, "committed", operation.OperationID, "sso_provider", spec.Binding.RecordID, "protected", true)
	if err != nil {
		t.Fatal("native audit fixture", err)
	}
	digest, err := FeatureAuditBindingDigest(spec.Binding, operation, "sso_provider", record)
	if err != nil {
		t.Fatal("native audit scope", err)
	}
	auditPlan := AuditPlan{EventType: operation.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true, RetentionClass: "protected"}
	if err := bindAuditPlans(w, []AuditPlan{auditPlan}); err != nil {
		t.Fatal(err)
	}
	if err := w.StageAudit(0, record); err != nil {
		t.Fatal(err)
	}
	return w, owner, command
}

func providerDeletionLifecycleTime() time.Time {
	return time.Date(2026, time.November, 29, 12, 0, 0, 123456000, time.UTC)
}

func providerDeletionCascadeAPI(t *testing.T, w Work) providerDeletionCascadeStager {
	t.Helper()
	stager, ok := any(w).(providerDeletionCascadeStager)
	if !ok {
		t.Fatal("Work lacks the native provider-deletion cascade binding")
	}
	return stager
}

func TestProviderDeletionCascadeBindsExactKernelLifecycleEvent(t *testing.T) {
	w, owner, command := providerDeletionLifecycleWork(t, providerDeletionTestOperation(), "enterprise_provider.deletion_requested.v1")
	cascadeID := identity.CascadeID("AQEBAQEBAQEBAQEBAQEBAQ")
	eventID, err := providerDeletionCascadeAPI(t, w).StageProviderDeletionCascade(t.Context(), owner, command, cascadeID)
	if err != nil || eventID == "" || w.state.lifecycle.record != nil || w.state.sqlStarted {
		t.Fatal("binding must return correlation without staging or SQL", err)
	}
	// Native Apply returns before the kernel materializes the predeclared event.
	w.state.featureInvocation, w.state.featureApplyCommand = nil, nil
	w.state.featureApplying = false
	if err := w.StageLifecycle(4, providerDeletionLifecycleTime()); err != nil {
		t.Fatal(err)
	}
	records, err := w.StagedLifecycle()
	if err != nil || len(records) != 1 {
		t.Fatal("bound lifecycle unavailable to the existing outbox phase", err)
	}
	r := records[0]
	if r.ID != eventID || r.CascadeID != cascadeID || r.CascadeGeneration != 1 || r.EventType != "enterprise_provider.deletion_requested.v1" || r.EventIndex != 4 || r.SubjectType != "sso_provider" || r.SubjectID != "provider-a" || r.BeforeVersion != 3 || r.AfterVersion != 4 || r.CommandID != w.state.binding.CommandID || r.TenantID != w.state.binding.TenantID || r.UserID != w.state.binding.UserID || r.OccurredAt != providerDeletionLifecycleTime() {
		t.Fatalf("admission binding changed the planned event: %#v", r)
	}
	other := providerDeletionTestOperation()
	other.OperationID, other.SchemaID = "identity.sso.provider.disable", "sso-provider-disable-v1"
	unrelated, _, _ := providerDeletionLifecycleWork(t, other, "enterprise_provider.disabled.v1")
	if err := unrelated.StageLifecycle(4, providerDeletionLifecycleTime()); err != nil {
		t.Fatal(err)
	}
	ordinary, err := unrelated.StagedLifecycle()
	if err != nil || ordinary[0].ID != eventID {
		t.Fatal("native binding diverged from the existing kernel effect identity", err)
	}
	records[0].CascadeID = "changed-copy"
	again, err := w.StagedLifecycle()
	if err != nil || again[0].CascadeID != cascadeID {
		t.Fatal("lifecycle copy changed its native binding", err)
	}
}

func TestProviderDeletionCascadeRejectsUnownedOrMalformedBinding(t *testing.T) {
	for _, mode := range []string{
		"empty-id", "zero-id", "malformed-id", "noncanonical-id", "oversized-id", "foreign-owner", "nil-owner", "returned", "admission-only", "commit-phase", "missing-original", "reconstructed-command", "nil-context", "cancelled-context", "closed-work", "expired-work", "failed-work", "wrong-descriptor-owner", "wrong-descriptor-contract", "future-descriptor", "wrong-operation-owner", "wrong-schema", "future-schema", "omitted-record", "anonymous-subject", "snapshot-import", "unchanged-version-policy", "wrong-subject", "wrong-binding", "missing-plan", "wrong-event", "terminal-event", "zero-predecessor", "overflow-predecessor", "wrong-successor", "already-materialized",
	} {
		t.Run(mode, func(t *testing.T) {
			w, owner, command := providerDeletionLifecycleWork(t, providerDeletionTestOperation(), "enterprise_provider.deletion_requested.v1")
			stager := providerDeletionCascadeAPI(t, w)
			participant, candidate, ctx := FeatureExecutionContributor(owner), command, context.Context(t.Context())
			id := identity.CascadeID("AQEBAQEBAQEBAQEBAQEBAQ")
			switch mode {
			case "empty-id":
				id = ""
			case "zero-id":
				id = "AAAAAAAAAAAAAAAAAAAAAA"
			case "malformed-id":
				id = "not-a-cascade"
			case "noncanonical-id":
				id = "AQEBAQEBAQEBAQEBAQEBAR"
			case "oversized-id":
				id = identity.CascadeID(string(make([]byte, 1024)))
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
				w.state.feature.Contributor.Owner = "sso/other/postgres"
			case "wrong-descriptor-contract":
				w.state.feature.Contributor.ContractID = "sso.oidc-logout"
			case "future-descriptor":
				w.state.feature.Contributor.Version++
			case "wrong-operation-owner":
				w.state.feature.Operation.Owner = "sso/oidc"
			case "wrong-schema":
				w.state.feature.Operation.SchemaID = "sso-provider-delete-other"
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
				w.state.subjectType = "enterprise_provider"
			case "wrong-binding":
				w.state.binding.RecordID = "foreign-provider"
			case "missing-plan":
				w.state.lifecycle = nil
			case "wrong-event":
				w.state.lifecycle.plan.EventType = "enterprise_provider.disabled.v1"
			case "terminal-event":
				w.state.lifecycle.plan.EventType = "enterprise_provider.deleted.v1"
			case "zero-predecessor":
				w.state.lifecycle.plan.BeforeVersion, w.state.lifecycle.plan.AfterVersion = 0, 1
			case "overflow-predecessor":
				w.state.lifecycle.plan.BeforeVersion, w.state.lifecycle.plan.AfterVersion = math.MaxUint64, 0
			case "wrong-successor":
				w.state.lifecycle.plan.AfterVersion++
			case "already-materialized":
				w.state.lifecycle.record = &StagedLifecycle{}
			}
			if eventID, err := stager.StageProviderDeletionCascade(ctx, participant, candidate, id); err == nil || eventID != "" || w.usable() == nil || w.state.sqlStarted {
				t.Fatal("invalid binding returned correlation or left earlier effects usable")
			}
		})
	}
	if eventID, err := providerDeletionCascadeAPI(t, Work{}).StageProviderDeletionCascade(t.Context(), nil, identity.Command{}, ""); err == nil || eventID != "" {
		t.Fatal("zero Work accepted a binding")
	}
}

func TestProviderDeletionCascadeRejectsEveryOtherOperation(t *testing.T) {
	for _, purpose := range []string{"create", "update", "mapping-update", "enable", "disable", "credentials-rotate", "delete-complete", "unknown"} {
		t.Run(purpose, func(t *testing.T) {
			operation := providerDeletionTestOperation()
			operation.OperationID = "identity.sso.provider." + purpose
			w, owner, command := providerDeletionLifecycleWork(t, operation, "enterprise_provider.deletion_requested.v1")
			if eventID, err := providerDeletionCascadeAPI(t, w).StageProviderDeletionCascade(t.Context(), owner, command, "AQEBAQEBAQEBAQEBAQEBAQ"); err == nil || eventID != "" || w.usable() == nil {
				t.Fatal("another provider operation borrowed deletion correlation")
			}
		})
	}
}

func TestProviderDeletionCascadeDuplicatePoisonsWork(t *testing.T) {
	w, owner, command := providerDeletionLifecycleWork(t, providerDeletionTestOperation(), "enterprise_provider.deletion_requested.v1")
	stager := providerDeletionCascadeAPI(t, w)
	if _, err := stager.StageProviderDeletionCascade(t.Context(), owner, command, "AQEBAQEBAQEBAQEBAQEBAQ"); err != nil {
		t.Fatal(err)
	}
	if eventID, err := stager.StageProviderDeletionCascade(t.Context(), owner, command, "AQEBAQEBAQEBAQEBAQEBAQ"); err == nil || eventID != "" || w.usable() == nil {
		t.Fatal("duplicate binding left Work usable")
	}
	if err := w.StageLifecycle(4, providerDeletionLifecycleTime()); err == nil {
		t.Fatal("ignored duplicate still produced an outbox event")
	}
}

func TestProviderDeletionLifecycleRequiresItsBindingAndRequestedEvent(t *testing.T) {
	for _, event := range []string{"enterprise_provider.deletion_requested.v1", "enterprise_provider.deleted.v1", "enterprise_provider.disabled.v1"} {
		t.Run(event, func(t *testing.T) {
			w, _, _ := providerDeletionLifecycleWork(t, providerDeletionTestOperation(), event)
			if err := w.StageLifecycle(4, providerDeletionLifecycleTime()); err == nil || w.usable() == nil || w.state.lifecycle.record != nil {
				t.Fatal("unbound deletion reached the outbox materialization boundary")
			}
		})
	}
}

func TestProviderDeletionLifecycleRejectsRequestedEventFromAnotherOperation(t *testing.T) {
	for _, purpose := range []string{"identity.sso.provider.disable", "identity.session.fixture"} {
		t.Run(purpose, func(t *testing.T) {
			operation := providerDeletionTestOperation()
			operation.OperationID = purpose
			w, _, _ := providerDeletionLifecycleWork(t, operation, "enterprise_provider.deletion_requested.v1")
			if err := w.StageLifecycle(4, providerDeletionLifecycleTime()); err == nil || w.usable() == nil || w.state.lifecycle.record != nil {
				t.Fatal("another operation materialized the reserved deletion-request event")
			}
		})
	}
}

func TestProviderDeletionLifecyclePreservesUnrelatedEventBytes(t *testing.T) {
	operation := providerDeletionTestOperation()
	operation.OperationID, operation.SchemaID = "identity.sso.provider.disable", "sso-provider-disable-v1"
	w, _, _ := providerDeletionLifecycleWork(t, operation, "enterprise_provider.disabled.v1")
	if err := w.StageLifecycle(4, providerDeletionLifecycleTime()); err != nil {
		t.Fatal(err)
	}
	records, err := w.StagedLifecycle()
	if err != nil || len(records) != 1 || records[0].CascadeID != "" || records[0].CascadeGeneration != 0 {
		t.Fatal("unrelated event acquired a deletion binding", err)
	}
	// The pre-existing scalar projection excludes the additive cascade fields.
	legacy := struct {
		ID            string
		CommandID     identity.CommandID
		TenantID      identity.TenantID
		UserID        identity.UserID
		OperationID   string
		EventType     string
		EventIndex    uint16
		SubjectType   string
		SubjectID     string
		BeforeVersion uint64
		AfterVersion  uint64
		OccurredAt    time.Time
	}{records[0].ID, w.state.binding.CommandID, w.state.binding.TenantID, w.state.binding.UserID, operation.OperationID, "enterprise_provider.disabled.v1", 4, "sso_provider", "provider-a", 3, 4, providerDeletionLifecycleTime()}
	want, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(records[0])
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("unrelated lifecycle bytes changed: got %s, want %s, error %v", got, want, err)
	}
}
