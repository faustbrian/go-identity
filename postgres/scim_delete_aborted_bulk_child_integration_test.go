//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

type scimDeleteAbortedBulkChildPhase struct {
	expected                 identity.Command
	parent, child            identity.CommandID
	record, mode             string
	applyChecks, finalChecks int
}

func (*scimDeleteAbortedBulkChildPhase) Descriptor() ContributorDescriptor {
	return SCIMDeletionAbortedBulkChildDescriptor()
}

func (*scimDeleteAbortedBulkChildPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{SCIMDeletionAbortedBulkChildOperation()}
}

func (p *scimDeleteAbortedBulkChildPhase) ValidateFeatureCommand(command identity.Command, _ CommandPlan) error {
	if command != p.expected {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *scimDeleteAbortedBulkChildPhase) require(ctx context.Context, w Work, command identity.Command, final bool) error {
	parent, child, record := p.parent, p.child, p.record
	owner := FeatureExecutionContributor(p)
	switch p.mode {
	case "foreign-owner":
		foreign := *p
		owner = &foreign
	case "changed-child":
		child = "AgICAgICAgICAgICAgICAg"
	case "changed-parent":
		parent = "AgICAgICAgICAgICAgICAg"
	case "changed-record":
		record += "-other"
	case "aborted-delete-without-allocation", "aborted-create-without-allocation":
		record = ""
	case "changed-record-final":
		if final {
			record += "-other"
		}
	}
	if final {
		p.finalChecks++
	} else {
		p.applyChecks++
	}
	return w.RequireSCIMDeletionAbortedBulkChild(ctx, owner, command, parent, child, record)
}

func (p *scimDeleteAbortedBulkChildPhase) ApplyFeature(ctx context.Context, w Work, command identity.Command) (identity.FeatureReceipt, error) {
	if err := p.require(ctx, w, command, false); err != nil {
		return identity.FeatureReceipt{}, err
	}
	spec, _ := command.Feature()
	_, err := w.Exec(ctx, `INSERT INTO public.identity_test_scim_aborted_effect(command_id) VALUES($1)`, string(spec.Binding.CommandID))
	return identity.FeatureReceipt{Operation: spec.Operation, AfterVersion: 1}, err
}

func (p *scimDeleteAbortedBulkChildPhase) CheckFeatureCommit(ctx context.Context, w Work, command identity.Command) error {
	return p.require(ctx, w, command, true)
}

func (*scimDeleteAbortedBulkChildPhase) RecoverParticipant(ctx context.Context, w RecoveryWork) (RecoveryStatus, error) {
	return recoveryTestEvidence(ctx, w, "public.identity_test_scim_aborted_effect")
}

// The stored original is canonical protected SCIM history, not an execution
// capability. Only the new cleanup command receives real coordinator Work.
func seedSCIMDeletionAbortedOriginal(t *testing.T, ctx context.Context, pool *database.Pool, repository *Repository, mode string) (identity.CommandBinding, []byte) {
	t.Helper()
	original := scimBulkGroupMutationAuditPlan(t, scimBulkGroupMutationCases()[3])
	if mode == "aborted-create-without-allocation" {
		operation := groupFailureOperation("identity.scim.group-create")
		original.feature.Operation = operation
		original.binding.OperationID, original.binding.SchemaID, original.binding.SchemaVersion = operation.OperationID, operation.SchemaID, operation.SchemaVersion
		original.lifecycle = &LifecyclePlan{EventType: "identity.scim.group_created.v1", AfterVersion: 1}
	}
	binding, operation := original.binding, original.feature.Operation
	if mode == "foreign-tenant" {
		binding.TenantID = "foreign-tenant"
	}
	if mode == "wrong-parent" {
		binding.CorrelationID = "AgICAgICAgICAgICAgICAg"
	}
	command := featureCodecCommand(t, identity.FeatureCommandSpec{Binding: binding, Operation: operation})
	claim, err := prepareClaim(command, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	audits, lifecycle := &anonymousCreationAuditPhase{}, &recoveryLifecyclePhase{}
	plan := CommandPlan{
		Contributors: []ContributorDescriptor{repository.Descriptor(), audits.Descriptor(), lifecycle.Descriptor(), original.feature.Contributor},
		Feature:      original.feature, SubjectType: original.subjectType, Audits: original.audits, Lifecycle: original.lifecycle,
	}
	original.binding = binding
	if mode == "ordinary-not-bulk" {
		plan.Audits[0].EventType = operation.OperationID
	}
	records, err := featureMutationAudits(ctx, &original, time.Now().UTC().Truncate(time.Microsecond), "committed")
	if err != nil || len(records) != 1 {
		t.Fatal("original protected audit fixture", err)
	}
	plan.Audits[0].BindingDigest, err = FeatureAuditBindingDigest(binding, operation, plan.SubjectType, records[0])
	if err != nil {
		t.Fatal(err)
	}
	if mode == "human-original" {
		// This deliberately invalid native history remains structurally canonical;
		// a human cannot acquire the native service-account Bulk profile.
		binding.ActorKind = authorization.SubjectUser
		binding.ActorID = identity.ActorID(binding.UserID)
		original.binding = binding
		command = featureCodecCommand(t, identity.FeatureCommandSpec{Binding: binding, Operation: operation})
		claim, err = prepareClaim(command, [32]byte{1})
		if err != nil {
			t.Fatal(err)
		}
	}
	wire, err := encodeFeaturePlan(binding, claimFingerprint([32]byte{1}, claim.canonical), plan)
	if err != nil {
		t.Fatal("canonical retained original plan", err)
	}
	id, err := base64.RawURLEncoding.DecodeString(string(binding.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	if mode == "missing" {
		return original.binding, nil
	}
	if mode == "retired" {
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,retired) VALUES($1,true)`, id); err != nil {
			t.Fatal(err)
		}
		return original.binding, nil
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	keys := claimKeys{current: 1, retained: map[uint32][32]byte{1: {1}}}
	disposition, err := lockCommandClaim(ctx, tx, claim, keys)
	if err != nil || disposition != claimNew {
		t.Fatal("original claim fixture", err)
	}
	owner := [16]byte{1}
	journal, err := reserveJournal(ctx, tx, claim, disposition, owner, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE identity.commands SET command_plan=$2 WHERE command_id=$1`, id, wire); err != nil {
		t.Fatal(err)
	}
	if mode != "pending" {
		result := featureOutcome(binding, &operation, identity.CommitOutcomeNotCommitted, 0)
		class, code := "dependency-failure", FeatureFailureCode(0)
		switch mode {
		case "denied":
			class = "denied"
		case "cancelled":
			class = "cancelled"
		case "typed-failure":
			class, code = "conflict", FeatureFailureConflict
		case "committed":
			class, result.Outcome, result.AuditEventID = "committed", identity.CommitOutcomeCommitted, "original-audit"
			result.Feature.BeforeVersion, result.Feature.AfterVersion = plan.Lifecycle.BeforeVersion, plan.Lifecycle.AfterVersion
		}
		journal.failureCode = code
		if err := terminalizeJournal(ctx, tx, claim, journal, owner, result, class); err != nil {
			t.Fatal("original terminal fixture", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var result []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT convert_to(row_to_json(c)::text,'UTF8') FROM identity.commands c WHERE command_id=$1`, id).Scan(&result); err != nil {
		t.Fatal(err)
	}
	return original.binding, result
}

func TestSCIMDeletionAbortedBulkChildPostgres(t *testing.T) {
	ctx, pool, repository := anonymousKernelDatabase(t)
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_scim_aborted_effect(command_id text PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"aborted", "aborted-delete-without-allocation", "aborted-create-without-allocation", "pending", "committed", "typed-failure", "denied", "cancelled", "retired", "missing", "foreign-tenant", "wrong-parent", "human-original", "ordinary-not-bulk", "foreign-owner", "changed-child", "changed-parent", "changed-record", "changed-record-final", "outside-invocation", "missing-child-field", "missing-parent-field", "wrong-field-kind"} {
		t.Run(mode, func(t *testing.T) {
			original, originalResult := seedSCIMDeletionAbortedOriginal(t, ctx, pool, repository, mode)
			if original.RecordID == "" {
				t.Fatal("original canonical binding lost its target")
			}
			wantCommit := mode == "aborted" || mode == "aborted-delete-without-allocation"
			operation, binding := SCIMDeletionAbortedBulkChildOperation(), codecBinding()
			var err error
			binding.CommandID, err = identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			binding.OperationID, binding.SchemaID, binding.SchemaVersion = operation.OperationID, operation.SchemaID, operation.SchemaVersion
			binding.ActorID = identity.ActorID(binding.UserID)
			binding.TenantID = "tenant-a"
			binding.RecordID = "pending-connection"
			parent := identity.CommandID(original.CorrelationID)
			if mode == "wrong-parent" {
				parent, err = identity.NewCommandID()
				if err != nil {
					t.Fatal(err)
				}
			}
			fields := []identity.FeatureField{
				{Name: "scim.bulk.original-child", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(original.CommandID)}},
				{Name: "scim.bulk.parent", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(parent)}},
			}
			if mode == "missing-child-field" {
				fields = fields[1:]
			} else if mode == "missing-parent-field" {
				fields = fields[:1]
			} else if mode == "wrong-field-kind" {
				fields[1].Value = identity.FeatureValue{Kind: identity.FeatureBool, Bool: true}
			}
			command := featureCodecCommand(t, identity.FeatureCommandSpec{Binding: binding, Operation: operation, Fields: fields})
			phase := &scimDeleteAbortedBulkChildPhase{expected: command, parent: parent, child: original.CommandID, record: original.RecordID, mode: mode}
			audits, lifecycle := &anonymousCreationAuditPhase{}, &recoveryLifecyclePhase{}
			registry, err := NewContributorRegistry([]Contributor{repository, audits, lifecycle, phase})
			if err != nil {
				t.Fatal(err)
			}
			coordinator, err := NewCoordinator(pool, registry, CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}})
			if err != nil {
				t.Fatal(err)
			}
			const subject = "scim_connection_delete_aborted_bulk_child"
			seed, err := securityMutationAudit(ctx, binding, 0, 1, time.Now().UTC().Truncate(time.Microsecond), "committed", operation.OperationID, subject, binding.RecordID, "protected", true)
			if err != nil {
				t.Fatal(err)
			}
			digest, err := FeatureAuditBindingDigest(binding, operation, subject, seed)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := coordinator.PrepareCommandPlan(binding, command, CommandPlan{
				Contributors: registry.Descriptors(), Feature: &FeatureRegistration{Contributor: phase.Descriptor(), Operation: operation}, SubjectType: subject,
				Audits:    []AuditPlan{{EventType: operation.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true, RetentionClass: "protected"}},
				Lifecycle: &LifecyclePlan{EventType: "scim.connection_deletion_bulk_child_settled.v1", AfterVersion: 1},
			})
			if err != nil {
				t.Fatal("registered aborted-child cleanup plan", err)
			}
			reservation, _, err := coordinator.ReserveCommand(ctx, binding, command, plan)
			if err != nil {
				t.Fatal(err)
			}
			work, err := coordinator.Begin(ctx, reservation)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _, _ = coordinator.Abort(work, identity.UnavailableError{}) }()
			if mode == "outside-invocation" {
				if err := work.RequireSCIMDeletionAbortedBulkChild(ctx, phase, command, parent, original.CommandID, original.RecordID); err == nil {
					t.Fatal("Work outside registered invocation acquired original-child authority")
				}
			}
			result, applyErr := coordinator.ApplyFeature(ctx, work, command)
			if applyErr != nil {
				result, err = coordinator.Abort(work, applyErr)
			} else {
				result, err = coordinator.Commit(work, result)
			}
			if wantCommit {
				if err != nil || applyErr != nil || result.Outcome != identity.CommitOutcomeCommitted || phase.applyChecks != 1 || phase.finalChecks != 1 {
					t.Fatal("exact original generic abort was not permitted in both phases", err, applyErr, result.Outcome)
				}
			} else if err == nil || result.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("unproved or mismatched original child committed cleanup", mode, err, applyErr)
			}
			if mode == "changed-record-final" && (applyErr != nil || phase.finalChecks != 1) {
				t.Fatal("changed original record did not reach final fence", applyErr)
			}
			var effects int
			if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.identity_test_scim_aborted_effect WHERE command_id=$1`, string(binding.CommandID)).Scan(&effects); err != nil {
				t.Fatal(err)
			}
			if (effects == 1) != wantCommit {
				t.Fatal("cleanup effect survived a denied original-child guard", effects)
			}
			id, _ := base64.RawURLEncoding.DecodeString(string(original.CommandID))
			var claims, journals int
			if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.identity_command_id_claims WHERE command_id=$1),(SELECT count(*) FROM identity.commands WHERE command_id=$1)`, id).Scan(&claims, &journals); err != nil {
				t.Fatal(err)
			}
			wantClaims, wantJournals := 1, 1
			if mode == "missing" {
				wantClaims, wantJournals = 0, 0
			} else if mode == "retired" {
				wantJournals = 0
			}
			if claims != wantClaims || journals != wantJournals {
				t.Fatal("cleanup consumed or fabricated original child custody", claims, journals)
			}
			if wantJournals == 1 {
				var retained []byte
				if err := pool.Raw().QueryRow(ctx, `SELECT convert_to(row_to_json(c)::text,'UTF8') FROM identity.commands c WHERE command_id=$1`, id).Scan(&retained); err != nil || !bytes.Equal(retained, originalResult) {
					t.Fatal("cleanup altered original child terminal history", err)
				}
			}
			if err := (Work{}).RequireSCIMDeletionAbortedBulkChild(ctx, phase, command, parent, original.CommandID, original.RecordID); err == nil {
				t.Fatal("zero Work acquired original-child authority")
			}
			if err := work.RequireSCIMDeletionAbortedBulkChild(ctx, phase, command, parent, original.CommandID, original.RecordID); err == nil {
				t.Fatal("returned Work retained original-child authority")
			}
		})
	}
}
