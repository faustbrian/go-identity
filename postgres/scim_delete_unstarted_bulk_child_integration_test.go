//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// The native effect is a test seam, not child settlement: an absence check
// must neither reserve the child ID nor fabricate a terminal child receipt.
type scimDeleteUnstartedBulkChildPhase struct {
	expected                 identity.Command
	child                    identity.CommandID
	mode                     string
	applyChecks, finalChecks int
	guardErr                 error
}

func (*scimDeleteUnstartedBulkChildPhase) Descriptor() ContributorDescriptor {
	return SCIMDeletionUnstartedBulkChildDescriptor()
}

func (*scimDeleteUnstartedBulkChildPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{SCIMDeletionUnstartedBulkChildOperation()}
}

func (p *scimDeleteUnstartedBulkChildPhase) ValidateFeatureCommand(command identity.Command, _ CommandPlan) error {
	if command != p.expected {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *scimDeleteUnstartedBulkChildPhase) require(ctx context.Context, w Work, command identity.Command, final bool) error {
	child := p.child
	owner := FeatureExecutionContributor(p)
	if p.mode == "changed-child-apply" && !final || p.mode == "changed-child-final" && final {
		child = "AgICAgICAgICAgICAgICAg"
	}
	if p.mode == "foreign-owner" {
		foreign := *p
		owner = &foreign
	}
	if final {
		p.finalChecks++
	} else {
		p.applyChecks++
	}
	p.guardErr = w.RequireSCIMDeletionUnstartedBulkChild(ctx, owner, command, child)
	return p.guardErr
}

func (p *scimDeleteUnstartedBulkChildPhase) ApplyFeature(ctx context.Context, w Work, command identity.Command) (identity.FeatureReceipt, error) {
	if p.mode != "claimed-final" {
		if err := p.require(ctx, w, command, false); err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	spec, _ := command.Feature()
	_, err := w.Exec(ctx, `INSERT INTO public.identity_test_scim_unstarted_effect(command_id) VALUES($1)`, string(spec.Binding.CommandID))
	return identity.FeatureReceipt{Operation: spec.Operation, AfterVersion: 1}, err
}

func (p *scimDeleteUnstartedBulkChildPhase) CheckFeatureCommit(ctx context.Context, w Work, command identity.Command) error {
	return p.require(ctx, w, command, true)
}

func (*scimDeleteUnstartedBulkChildPhase) RecoverParticipant(ctx context.Context, w RecoveryWork) (RecoveryStatus, error) {
	return recoveryTestEvidence(ctx, w, "public.identity_test_scim_unstarted_effect")
}

func TestSCIMDeletionUnstartedBulkChildPostgres(t *testing.T) {
	ctx, pool, repository := anonymousKernelDatabase(t)
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_scim_unstarted_effect(command_id text PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"unclaimed", "claimed-apply", "claimed-final", "retired-claim", "changed-child-apply", "changed-child-final", "self-child", "zero-child", "foreign-owner", "outside-invocation", "missing-binding", "wrong-binding-kind"} {
		t.Run(mode, func(t *testing.T) {
			operation := SCIMDeletionUnstartedBulkChildOperation()
			binding := codecBinding()
			var err error
			binding.CommandID, err = identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			binding.OperationID, binding.SchemaID, binding.SchemaVersion = operation.OperationID, operation.SchemaID, operation.SchemaVersion
			binding.ActorID = identity.ActorID(binding.UserID)
			record, err := identity.NewSubjectID()
			if err != nil {
				t.Fatal(err)
			}
			binding.RecordID = string(record)
			child, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			if mode == "self-child" {
				child = binding.CommandID
			}
			fields := []identity.FeatureField{{Name: "scim.bulk.original-child", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(child)}}}
			if mode == "missing-binding" {
				fields[0].Name = "scim.bulk.other-child"
			}
			if mode == "wrong-binding-kind" {
				fields[0].Value = identity.FeatureValue{Kind: identity.FeatureBool, Bool: true}
			}
			command := featureCodecCommand(t, identity.FeatureCommandSpec{Binding: binding, Operation: operation, Fields: fields})
			phase := &scimDeleteUnstartedBulkChildPhase{expected: command, child: child, mode: mode}
			if mode == "zero-child" {
				phase.child = ""
			}
			if mode == "claimed-apply" || mode == "claimed-final" || mode == "retired-claim" {
				// Controlled immutable-claim fixtures deliberately contain no
				// child journal, native row, result or recovery authority.
				raw, err := base64.RawURLEncoding.DecodeString(string(child))
				if err != nil {
					t.Fatal(err)
				}
				if mode == "retired-claim" {
					_, err = pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,retired) VALUES($1,true)`, raw)
				} else {
					_, err = pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,'foreign-tenant','identity.foreign.operation',$2,1,$3)`, raw, make([]byte, 32), []byte{1})
				}
				if err != nil {
					t.Fatal("controlled child claim fixture", err)
				}
			}
			audits, lifecycle := &anonymousCreationAuditPhase{}, &recoveryLifecyclePhase{}
			registry, err := NewContributorRegistry([]Contributor{repository, audits, lifecycle, phase})
			if err != nil {
				t.Fatal(err)
			}
			coordinator, err := NewCoordinator(pool, registry, CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}})
			if err != nil {
				t.Fatal(err)
			}
			const subject = "scim_connection_delete_unstarted_bulk_child"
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
				t.Fatal("registered unstarted-child plan", err)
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
				if err := work.RequireSCIMDeletionUnstartedBulkChild(ctx, phase, command, child); err == nil {
					t.Fatal("Work outside its registered invocation acquired child authority")
				}
			}
			result, applyErr := coordinator.ApplyFeature(ctx, work, command)
			if applyErr != nil {
				result, err = coordinator.Abort(work, applyErr)
			} else {
				result, err = coordinator.Commit(work, result)
			}
			if mode == "unclaimed" {
				if err != nil || applyErr != nil || result.Outcome != identity.CommitOutcomeCommitted || phase.applyChecks != 1 || phase.finalChecks != 1 {
					t.Fatal("exact unclaimed child was not permitted in both phases", err, applyErr, result.Outcome)
				}
			} else if err == nil || result.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("invalid or already-claimed child committed", mode, err, applyErr)
			}
			if mode == "claimed-apply" || mode == "retired-claim" || mode == "claimed-final" {
				guardErr := phase.guardErr
				if mode == "claimed-final" {
					if applyErr != nil || phase.finalChecks != 1 {
						t.Fatal("claim conflict did not reach the final check", applyErr)
					}
				}
				var conflict identity.ConflictError
				if !errors.As(guardErr, &conflict) || guardErr.Error() != (identity.ConflictError{}).Error() {
					t.Fatal("existing claim was disclosed or misclassified", guardErr)
				}
			}
			if mode == "changed-child-final" && (applyErr != nil || phase.finalChecks != 1) {
				t.Fatal("changed child did not reach the final check", applyErr)
			}
			raw, err := base64.RawURLEncoding.DecodeString(string(child))
			if err != nil {
				t.Fatal(err)
			}
			var claims, journals, effects int
			if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.identity_command_id_claims WHERE command_id=$1),(SELECT count(*) FROM identity.commands WHERE command_id=$1),(SELECT count(*) FROM public.identity_test_scim_unstarted_effect WHERE command_id=$2)`, raw, string(binding.CommandID)).Scan(&claims, &journals, &effects); err != nil {
				t.Fatal(err)
			}
			wantClaims := 0
			if mode == "claimed-apply" || mode == "claimed-final" || mode == "retired-claim" || mode == "self-child" {
				wantClaims = 1
			}
			wantJournals, wantEffects := 0, 0
			if mode == "self-child" {
				wantJournals = 1
			}
			if mode == "unclaimed" {
				wantEffects = 1
			}
			if claims != wantClaims || journals != wantJournals || effects != wantEffects {
				t.Fatal("guard consumed the child, fabricated a child journal or retained denied effects", claims, journals, effects)
			}
			if err := (Work{}).RequireSCIMDeletionUnstartedBulkChild(ctx, phase, command, child); err == nil {
				t.Fatal("zero Work acquired child authority")
			}
		})
	}
}
