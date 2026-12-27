//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

// The real coordinator commits the original managed delete and invokes the
// acknowledgement owner. Audit/outbox persistence uses the existing SQL seams;
// native admission locking and production audit interoperability are not proved.
type scimDeletionAuditOriginalPhase struct {
	expected identity.Command
	trigger  string
}

func (*scimDeletionAuditOriginalPhase) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "scim/postgres", ContractID: "identity.scim.managed-connection-delete", Version: 1}
}

func (*scimDeletionAuditOriginalPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{{Owner: "scim", OperationID: "identity.scim.connection-delete", SchemaID: "identity.scim.connection-delete.managed-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}}
}

func (p *scimDeletionAuditOriginalPhase) ValidateFeatureCommand(command identity.Command, _ CommandPlan) error {
	if command != p.expected {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *scimDeletionAuditOriginalPhase) ApplyFeature(ctx context.Context, w Work, command identity.Command) (identity.FeatureReceipt, error) {
	trigger, err := w.StageSCIMConnectionDeletionCascade(ctx, p, command, testSCIMDeleteCascade)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.trigger = trigger
	spec, _ := command.Feature()
	_, err = w.Exec(ctx, `INSERT INTO public.identity_test_scim_delete_audit_effect(command_id) VALUES($1)`, string(spec.Binding.CommandID))
	return identity.FeatureReceipt{Operation: spec.Operation, BeforeVersion: 1, AfterVersion: 2}, err
}

func (p *scimDeletionAuditOriginalPhase) CheckFeatureCommit(ctx context.Context, w Work, command identity.Command) error {
	return w.RequireFeatureExecutionCommand(ctx, p, command)
}

func (*scimDeletionAuditOriginalPhase) RecoverParticipant(ctx context.Context, w RecoveryWork) (RecoveryStatus, error) {
	return recoveryTestEvidence(ctx, w, "public.identity_test_scim_delete_audit_effect")
}

type scimDeletionAuditAcknowledgementPhase struct {
	expected     identity.Command
	scope        SCIMConnectionDeletionOriginalAuditScope
	mode         string
	evidence     []SCIMConnectionDeletionOriginalAuditEvidence
	leaked       bool
	busyRejected bool
}

func (*scimDeletionAuditAcknowledgementPhase) Descriptor() ContributorDescriptor {
	return SCIMConnectionDeletionAuditAcknowledgementDescriptor()
}

func (*scimDeletionAuditAcknowledgementPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{SCIMConnectionDeletionAuditAcknowledgementOperation()}
}

func (p *scimDeletionAuditAcknowledgementPhase) ValidateFeatureCommand(command identity.Command, _ CommandPlan) error {
	if command != p.expected {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *scimDeletionAuditAcknowledgementPhase) observe(ctx context.Context, w Work, command identity.Command, final bool) error {
	owner, scope := FeatureExecutionContributor(p), p.scope
	switch p.mode {
	case "foreign-owner":
		foreign := *p
		owner = &foreign
	case "reconstructed-command":
		spec, _ := command.Feature()
		command, _ = identity.NewFeatureCommand(spec)
	case "changed-scope":
		scope.CascadeID = "AgICAgICAgICAgICAgICAg"
	case "changed-scope-final":
		if final {
			scope.TriggerEventID += "-changed"
		}
	}
	evidence, err := w.SCIMConnectionDeletionOriginalAudit(ctx, owner, command, scope)
	if err != nil {
		if evidence != (SCIMConnectionDeletionOriginalAuditEvidence{}) {
			p.leaked = true
			return identity.UnavailableError{}
		}
		return err
	}
	p.evidence = append(p.evidence, evidence)
	return nil
}

func (p *scimDeletionAuditAcknowledgementPhase) ApplyFeature(ctx context.Context, w Work, command identity.Command) (identity.FeatureReceipt, error) {
	if p.mode == "ignore-active-cursor" {
		cursor, err := w.Query(ctx, `SELECT 1`)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		p.busyRejected = p.observe(ctx, w, command, false) != nil
		cursor.Close()
		// Deliberately ignore the first rejection and try again after closing
		// the earlier cursor. The protected lookup must have poisoned Work.
	}
	if err := p.observe(ctx, w, command, false); err != nil {
		return identity.FeatureReceipt{}, err
	}
	spec, _ := command.Feature()
	_, err := w.Exec(ctx, `INSERT INTO public.identity_test_scim_delete_audit_effect(command_id) VALUES($1)`, string(spec.Binding.CommandID))
	return identity.FeatureReceipt{Operation: spec.Operation, AfterVersion: 1}, err
}

func (p *scimDeletionAuditAcknowledgementPhase) CheckFeatureCommit(ctx context.Context, w Work, command identity.Command) error {
	return p.observe(ctx, w, command, true)
}

func (*scimDeletionAuditAcknowledgementPhase) RecoverParticipant(ctx context.Context, w RecoveryWork) (RecoveryStatus, error) {
	return recoveryTestEvidence(ctx, w, "public.identity_test_scim_delete_audit_effect")
}

func prepareSCIMDeletionAuditWork(t *testing.T, ctx context.Context, pool *database.Pool, repository *Repository, phase FeatureExecutionContributor, command identity.Command, subject, action string, lifecycle LifecyclePlan) (*Coordinator, Work, AuditPlan) {
	t.Helper()
	audits, events := &anonymousCreationAuditPhase{}, &recoveryLifecyclePhase{}
	registry, err := NewContributorRegistry([]Contributor{repository, audits, events, phase})
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := NewCoordinator(pool, registry, CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}})
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := command.Feature()
	seed, err := securityMutationAudit(ctx, spec.Binding, lifecycle.BeforeVersion, lifecycle.AfterVersion, time.Now().UTC().Truncate(time.Microsecond), "committed", action, subject, spec.Binding.RecordID, "protected", true)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := FeatureAuditBindingDigest(spec.Binding, spec.Operation, subject, seed)
	if err != nil {
		t.Fatal(err)
	}
	auditPlan := AuditPlan{EventType: action, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true, RetentionClass: "protected"}
	plan, err := coordinator.PrepareCommandPlan(spec.Binding, command, CommandPlan{
		Contributors: registry.Descriptors(), Feature: &FeatureRegistration{Contributor: phase.Descriptor(), Operation: spec.Operation}, SubjectType: subject,
		Audits: []AuditPlan{auditPlan}, Lifecycle: &lifecycle,
	})
	if err != nil {
		t.Fatal("prepare exact registered command", err)
	}
	reservation, _, err := coordinator.ReserveCommand(ctx, spec.Binding, command, plan)
	if err != nil {
		t.Fatal(err)
	}
	work, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = coordinator.Abort(work, identity.UnavailableError{}) })
	return coordinator, work, auditPlan
}

func scimDeletionAuditHistory(t *testing.T, ctx context.Context, pool *database.Pool, commandID identity.CommandID) []byte {
	t.Helper()
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(commandID))
	if err != nil {
		t.Fatal(err)
	}
	var history []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT convert_to(jsonb_build_object('command',to_jsonb(c),'claim',to_jsonb(i))::text,'UTF8') FROM identity.commands c JOIN identity.identity_command_id_claims i USING(command_id) WHERE c.command_id=$1`, raw).Scan(&history); err != nil {
		t.Fatal("read immutable original history", err)
	}
	return history
}

func TestSCIMConnectionDeletionOriginalAuditPostgres(t *testing.T) {
	ctx, pool, repository := anonymousKernelDatabase(t)
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_scim_delete_audit_effect(command_id text PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	originalPhase := &scimDeletionAuditOriginalPhase{}
	originalBinding := codecBinding()
	var err error
	originalBinding.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	originalOperation := originalPhase.FeatureOperations()[0]
	originalBinding.OperationID, originalBinding.SchemaID = originalOperation.OperationID, originalOperation.SchemaID
	originalBinding.CorrelationID = string(originalBinding.CommandID)
	originalBinding.ActorID = identity.ActorID(originalBinding.UserID)
	originalBinding.RecordID = "AAAAAAAAAAAAAAAAAAAAAQ"
	originalCommand := featureCodecCommand(t, identity.FeatureCommandSpec{
		Binding: originalBinding, Operation: originalOperation,
		Fields: []identity.FeatureField{{Name: "expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 1}}},
	})
	originalPhase.expected = originalCommand
	originalLifecycle := LifecyclePlan{EventType: "scim_connection.deletion_requested.v1", EventIndex: 2, BeforeVersion: 1, AfterVersion: 2}
	originalCoordinator, originalWork, originalAudit := prepareSCIMDeletionAuditWork(t, ctx, pool, repository, originalPhase, originalCommand, "scim_connection", "identity.scim.delete_connection", originalLifecycle)
	originalResult, err := originalCoordinator.ApplyFeature(ctx, originalWork, originalCommand)
	if err != nil {
		t.Fatal("original managed delete Apply", err)
	}
	originalResult, err = originalCoordinator.Commit(originalWork, originalResult)
	if err != nil || originalResult.Outcome != identity.CommitOutcomeCommitted || originalPhase.trigger == "" || originalResult.Feature == nil || originalResult.Feature.BeforeVersion != 1 || originalResult.Feature.AfterVersion != 2 {
		t.Fatal("original managed delete was not committed", err)
	}
	originalHistory := scimDeletionAuditHistory(t, ctx, pool, originalBinding.CommandID)
	expected := SCIMConnectionDeletionOriginalAuditEvidence{Binding: originalBinding, Operation: originalOperation, Audit: originalAudit, Lifecycle: originalLifecycle, TriggerEventID: originalPhase.trigger}

	for _, mode := range []string{"exact", "wrong-trigger", "missing-original", "wrong-connection", "wrong-version", "foreign-tenant", "foreign-owner", "reconstructed-command", "changed-scope", "changed-scope-final", "outside-invocation", "ignore-active-cursor"} {
		t.Run(mode, func(t *testing.T) {
			scope := SCIMConnectionDeletionOriginalAuditScope{OriginalCommandID: originalBinding.CommandID, ConnectionID: originalBinding.RecordID, CascadeID: testSCIMDeleteCascade, Generation: 1, AggregateVersion: 2, TriggerEventID: originalPhase.trigger}
			operation := identity.FeatureOperation{Owner: "scim", OperationID: "identity.scim.connection-delete.audit-ack", SchemaID: "scim-connection-delete-audit-ack-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser, VersionPolicy: identity.FeatureVersionSequential}
			binding := codecBinding()
			binding.CommandID, err = identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			binding.OperationID, binding.SchemaID = operation.OperationID, operation.SchemaID
			binding.CorrelationID = string(binding.CommandID)
			binding.ActorID = identity.ActorID(binding.UserID)
			switch mode {
			case "wrong-trigger":
				scope.TriggerEventID = lifecycleEventID(originalBinding.CommandID, originalLifecycle.EventIndex+1)
			case "missing-original":
				scope.OriginalCommandID, err = identity.NewCommandID()
				if err != nil {
					t.Fatal(err)
				}
			case "wrong-connection":
				scope.ConnectionID = "AgICAgICAgICAgICAgICAg"
			case "wrong-version":
				scope.AggregateVersion++
			case "foreign-tenant":
				binding.TenantID = "foreign-tenant"
			}
			binding.RecordID = scope.ConnectionID
			fields := []identity.FeatureField{
				{Name: "scim.connection-deletion.original-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(scope.OriginalCommandID)}},
				{Name: "scim.connection-deletion.connection", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: scope.ConnectionID}},
				{Name: "scim.connection-deletion.cascade", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(scope.CascadeID)}},
				{Name: "scim.connection-deletion.generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: scope.Generation}},
				{Name: "scim.connection-deletion.aggregate-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: scope.AggregateVersion}},
				{Name: "scim.connection-deletion.trigger-event", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: scope.TriggerEventID}},
			}
			command := featureCodecCommand(t, identity.FeatureCommandSpec{Binding: binding, Operation: operation, Fields: fields})
			phase := &scimDeletionAuditAcknowledgementPhase{expected: command, scope: scope, mode: mode}
			if phase.Descriptor() != (ContributorDescriptor{Owner: "scim/postgres", ContractID: "scim.connection-deletion-audit-ack", Version: 1}) {
				t.Fatal("acknowledgement owner does not match its execution contract")
			}
			coordinator, work, _ := prepareSCIMDeletionAuditWork(t, ctx, pool, repository, phase, command, "scim_connection_deletion_audit", operation.OperationID, LifecyclePlan{EventType: "scim.connection_deletion_audit.acknowledged.v1", AfterVersion: 1})
			if mode == "outside-invocation" {
				if evidence, err := work.SCIMConnectionDeletionOriginalAudit(ctx, phase, command, scope); err == nil || evidence != (SCIMConnectionDeletionOriginalAuditEvidence{}) {
					t.Fatal("detached Work disclosed original protected audit")
				}
			}
			result, applyErr := coordinator.ApplyFeature(ctx, work, command)
			if applyErr != nil {
				result, err = coordinator.Abort(work, applyErr)
			} else {
				result, err = coordinator.Commit(work, result)
			}
			if mode == "exact" {
				if err != nil || applyErr != nil || result.Outcome != identity.CommitOutcomeCommitted || len(phase.evidence) != 2 || phase.evidence[0] != expected || phase.evidence[1] != expected {
					t.Fatal("exact audit acknowledgement did not receive original evidence in both Work phases", err, applyErr)
				}
			} else if err == nil || result.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("foreign or mismatched Work committed audit acknowledgement", mode, err, applyErr)
			}
			if mode == "changed-scope-final" && (applyErr != nil || len(phase.evidence) != 1 || phase.evidence[0] != expected) {
				t.Fatal("scope change did not reach the final Work fence", applyErr)
			}
			if mode == "ignore-active-cursor" && (!phase.busyRejected || applyErr == nil || len(phase.evidence) != 0) {
				t.Fatal("ignoring a busy audit lookup allowed retry or disclosure", applyErr)
			}
			if phase.leaked {
				t.Fatal("denied Work received original protected audit evidence")
			}
			var effects int
			if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.identity_test_scim_delete_audit_effect WHERE command_id=$1`, string(binding.CommandID)).Scan(&effects); err != nil || (effects == 1) != (mode == "exact") {
				t.Fatal("denied acknowledgement retained its mutation", effects, err)
			}
			if !bytes.Equal(originalHistory, scimDeletionAuditHistory(t, ctx, pool, originalBinding.CommandID)) {
				t.Fatal("audit acknowledgement changed original command or claim history")
			}
			for _, detached := range []Work{{}, work, originalWork} {
				if evidence, err := detached.SCIMConnectionDeletionOriginalAudit(ctx, phase, command, scope); err == nil || evidence != (SCIMConnectionDeletionOriginalAuditEvidence{}) {
					t.Fatal("zero, returned or original-delete Work disclosed audit acknowledgement evidence")
				}
			}
		})
	}
}
