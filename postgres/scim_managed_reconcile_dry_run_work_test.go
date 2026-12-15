//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
)

// The native participant and audit store are deliberate SQL seams. The real
// coordinator owns reservation, Work invocation, journal, rollback and commit;
// this does not establish SCIM provider/result-codec interoperability.
type scimDryRunWorkParticipant struct {
	expected                 identity.Command
	fingerprint              [32]byte
	mode                     string
	applyCalls, finalCalls   int
	recoveryCalls            int
	stageError, confirmError error
	foreignRecoveryError     error
	originalConfirmed        bool
}

func (*scimDryRunWorkParticipant) Descriptor() ContributorDescriptor {
	return SCIMManagedReconcileDryRunRegistration().Contributor
}

func (*scimDryRunWorkParticipant) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{SCIMManagedReconcileDryRunRegistration().Operation}
}

func (p *scimDryRunWorkParticipant) ValidateFeatureCommand(command identity.Command, _ CommandPlan) error {
	if command != p.expected {
		return invalidPlan()
	}
	return nil
}

func (p *scimDryRunWorkParticipant) ApplyFeature(ctx context.Context, w Work, command identity.Command) (identity.FeatureReceipt, error) {
	p.applyCalls++
	if err := w.RequireFeatureCommand(ctx, p, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	binding, fingerprint, _, err := w.FeatureCommandIdentity(p)
	if err != nil || fingerprint != p.fingerprint {
		return identity.FeatureReceipt{}, invalidWork()
	}
	rows, err := w.Query(ctx, `SELECT version FROM public.identity_test_scim_dry_run_connections WHERE connection_id=$1 FOR UPDATE`, binding.RecordID)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	var version int64
	if !rows.Next() || rows.Scan(&version) != nil || rows.Next() || rows.Err() != nil || version != 7 {
		rows.Close()
		return identity.FeatureReceipt{}, invalidWork()
	}
	rows.Close()
	wire := []byte("disposable-native-dry-run-result-v1")
	if p.mode != "missing-result" {
		if _, err := w.Exec(ctx, `INSERT INTO public.identity_test_scim_dry_run_results(command_id,connection_id,fingerprint,result) VALUES($1,$2,$3,$4)`, string(binding.CommandID), binding.RecordID, fingerprint[:], wire); err != nil {
			return identity.FeatureReceipt{}, err
		}
		var owner FeatureExecutionContributor = p
		if p.mode == "foreign-stage-owner" {
			owner = &scimDryRunWorkParticipant{}
		}
		p.stageError = w.StageSCIMManagedReconcileDryRunResult(owner, wire)
		// A native callback must not bypass the coordinator's required witness
		// by ignoring a local rejection and returning its provisional receipt.
		if p.stageError != nil && p.mode != "foreign-stage-owner" {
			return identity.FeatureReceipt{}, p.stageError
		}
		if p.mode == "changed-final-result" {
			if _, err := w.Exec(ctx, `UPDATE public.identity_test_scim_dry_run_results SET result=$2 WHERE command_id=$1`, string(binding.CommandID), []byte("different-native-dry-run-result-v1")); err != nil {
				return identity.FeatureReceipt{}, err
			}
		}
	}
	return identity.FeatureReceipt{Operation: SCIMManagedReconcileDryRunRegistration().Operation, BeforeVersion: 7, AfterVersion: 7}, nil
}

func (p *scimDryRunWorkParticipant) CheckFeatureCommit(ctx context.Context, w Work, command identity.Command) error {
	p.finalCalls++
	if err := w.RequireFeatureExecutionCommand(ctx, p, command); err != nil {
		return err
	}
	if p.mode == "missing-confirmation" {
		return nil
	}
	wire, err := p.readFinalResult(ctx, w)
	if err != nil {
		return err
	}
	var owner FeatureExecutionContributor = p
	if p.mode == "foreign-confirm-owner" {
		owner = &scimDryRunWorkParticipant{}
	}
	p.confirmError = w.ConfirmSCIMManagedReconcileDryRunResult(owner, wire)
	if p.mode == "changed-after-confirmation" {
		if p.confirmError != nil {
			return p.confirmError
		}
		p.originalConfirmed = true
		p.confirmError = w.ConfirmSCIMManagedReconcileDryRunResult(p, []byte("different-native-dry-run-result-v1"))
		// A prior valid confirmation cannot erase a later ignored rejection.
		return nil
	}
	if p.mode == "foreign-confirm-owner" || p.mode == "changed-final-result" {
		// Commit must still reject when a callback ignores failed confirmation.
		return nil
	}
	return p.confirmError
}

func (p *scimDryRunWorkParticipant) readFinalResult(ctx context.Context, w Work) ([]byte, error) {
	binding, _, _, err := w.FeatureScope(p)
	if err != nil {
		return nil, err
	}
	rows, err := w.Query(ctx, `SELECT version,result FROM public.identity_test_scim_dry_run_connections c JOIN public.identity_test_scim_dry_run_results r USING(connection_id) WHERE c.connection_id=$1 AND r.command_id=$2 AND r.fingerprint=$3`, binding.RecordID, string(binding.CommandID), p.fingerprint[:])
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var version int64
	var wire []byte
	if !rows.Next() || rows.Scan(&version, &wire) != nil || rows.Next() || rows.Err() != nil || version != 7 {
		return nil, invalidWork()
	}
	return wire, nil
}

func (p *scimDryRunWorkParticipant) RecoverParticipant(ctx context.Context, w RecoveryWork) (RecoveryStatus, error) {
	p.recoveryCalls++
	binding, fingerprint, err := w.SCIMManagedReconcileDryRunCommandIdentity(p)
	spec, ok := p.expected.Feature()
	if err != nil || !ok || binding != spec.Binding || fingerprint != p.fingerprint {
		return RecoveryUnknown, invalidWork()
	}
	_, _, p.foreignRecoveryError = w.SCIMManagedReconcileDryRunCommandIdentity(&scimDryRunWorkParticipant{})
	if p.foreignRecoveryError == nil {
		return RecoveryUnknown, invalidWork()
	}
	rows, err := w.Query(ctx, `SELECT count(*),count(*) FILTER(WHERE fingerprint=$2) FROM public.identity_test_scim_dry_run_results WHERE command_id=$1`, string(binding.CommandID), fingerprint[:])
	if err != nil {
		return RecoveryUnknown, err
	}
	defer rows.Close()
	var total, exact int64
	if !rows.Next() || rows.Scan(&total, &exact) != nil || rows.Next() || rows.Err() != nil {
		return RecoveryUnknown, invalidWork()
	}
	if total == 0 {
		return RecoveryNotCommitted, nil
	}
	if total == 1 && exact == 1 {
		return RecoveryCommitted, nil
	}
	return RecoveryUnknown, nil
}

func TestSCIMManagedReconcileDryRunWorkPostgres(t *testing.T) {
	ctx, pool, repository := anonymousKernelDatabase(t)
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_scim_dry_run_connections(connection_id text PRIMARY KEY,version bigint NOT NULL);
CREATE TABLE public.identity_test_scim_dry_run_results(command_id text PRIMARY KEY,connection_id text NOT NULL,fingerprint bytea NOT NULL,result bytea NOT NULL);
INSERT INTO public.identity_test_scim_dry_run_connections(connection_id,version) VALUES('AAAAAAAAAAAAAAAAAAAAAQ',7)`); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"confirmed", "missing-result", "foreign-stage-owner", "missing-confirmation", "foreign-confirm-owner", "changed-final-result", "changed-after-confirmation", "expired-unstarted-recovery"} {
		t.Run(mode, func(t *testing.T) {
			binding, command, declaration := scimManagedReconcileDryRunFixture(t)
			var err error
			binding.CommandID, err = identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			binding.CorrelationID = string(binding.CommandID)
			spec, _ := command.Feature()
			spec.Binding = binding
			command, err = identity.NewFeatureCommand(spec)
			if err != nil {
				t.Fatal(err)
			}
			phase := &scimDryRunWorkParticipant{expected: command, mode: mode}
			auditing := &anonymousCreationAuditPhase{}
			registry, err := NewContributorRegistry([]Contributor{repository, phase, auditing})
			if err != nil {
				t.Fatal(err)
			}
			coordinator, err := NewCoordinator(pool, registry, CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: &CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: queryDecision(func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
				return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
			})}})
			if err != nil {
				t.Fatal(err)
			}
			declaration.Contributors = registry.Descriptors()
			declaration.Audits[0].BindingDigest = securityAuditScopeDigest(binding, &declaration.Feature.Operation, declaration.SubjectType, binding.RecordID, audit.ActorHuman, "identity-feature-audit-binding-v1")
			plan, err := coordinator.PrepareCommandPlan(binding, command, declaration)
			if err != nil {
				t.Fatal("original dry-run preparation", err)
			}
			claim, err := prepareClaim(command, [32]byte{1})
			if err != nil {
				t.Fatal(err)
			}
			phase.fingerprint = claimFingerprint([32]byte{1}, claim.canonical)
			reservation, reserved, err := coordinator.ReserveCommand(ctx, binding, command, plan)
			if err != nil || reservation.state == nil || reserved.Outcome != identity.CommitOutcomeInProgress {
				t.Fatal("original dry-run reservation", err)
			}
			id, _ := base64.RawURLEncoding.DecodeString(string(binding.CommandID))
			if mode == "expired-unstarted-recovery" {
				if _, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET lease_until=clock_timestamp()-interval '1 second' WHERE command_id=$1`, id); err != nil {
					t.Fatal(err)
				}
				query, caller := queryInputs(binding)
				result, err := coordinator.RecoverFeatureCommand(ctx, query, caller)
				_, unavailable := errors.AsType[identity.UnavailableError](err)
				if !unavailable || result.Binding != binding || result.Outcome != identity.CommitOutcomeNotCommitted || phase.recoveryCalls != 1 || phase.foreignRecoveryError == nil || phase.applyCalls != 0 || phase.finalCalls != 0 {
					t.Fatal("real recovery lost the original fingerprint or admitted a foreign owner", result.Outcome, err)
				}
				return
			}
			work, err := coordinator.Begin(ctx, reservation)
			if err != nil {
				t.Fatal("original dry-run Work", err)
			}
			defer coordinator.Abort(work, identity.UnavailableError{})
			result, applyErr := coordinator.ApplyFeature(ctx, work, command)
			var executionErr error
			if applyErr != nil {
				result, executionErr = coordinator.Abort(work, applyErr)
			} else {
				result, executionErr = coordinator.Commit(work, result)
			}
			if phase.applyCalls != 1 {
				t.Fatal("regression did not reach the actual native Apply invocation")
			}
			if mode == "confirmed" {
				if executionErr != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Feature.BeforeVersion != 7 || result.Feature.AfterVersion != 7 || phase.stageError != nil || phase.confirmError != nil || phase.finalCalls != 1 {
					t.Fatal("genuine staged and final-read-confirmed dry-run did not commit unchanged", result.Outcome, executionErr)
				}
			} else if executionErr == nil || result.Outcome != identity.CommitOutcomeNotCommitted {
				t.Fatal("missing, foreign or mismatched native result committed", result.Outcome, executionErr)
			}
			requiresStageRejection := mode == "foreign-stage-owner"
			requiresConfirmRejection := mode == "foreign-confirm-owner" || mode == "changed-final-result" || mode == "changed-after-confirmation"
			if requiresStageRejection && phase.stageError == nil || requiresConfirmRejection && phase.confirmError == nil {
				t.Fatal("closed native result witness accepted foreign ownership or changed bytes")
			}
			if mode == "changed-after-confirmation" && !phase.originalConfirmed {
				t.Fatal("regression did not reach a successful original confirmation before changed bytes")
			}
			wantFinal := 1
			if mode == "missing-result" || mode == "foreign-stage-owner" {
				wantFinal = 0
			}
			if phase.finalCalls != wantFinal {
				t.Fatal("failure occurred at an unrelated coordinator phase")
			}
			var results, successAudits, failureAudits, lifecycle int
			var version int64
			var retained []byte
			if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM public.identity_test_scim_dry_run_results WHERE command_id=$1),(SELECT count(*) FROM public.identity_test_audits WHERE command_id=$1 AND succeeded),(SELECT count(*) FROM public.identity_test_audits WHERE command_id=$1 AND NOT succeeded),(SELECT count(*) FROM public.identity_test_lifecycle WHERE command_id=$1),(SELECT version FROM public.identity_test_scim_dry_run_connections WHERE connection_id=$2)`, string(binding.CommandID), binding.RecordID).Scan(&results, &successAudits, &failureAudits, &lifecycle, &version); err != nil {
				t.Fatal(err)
			}
			if version != 7 || lifecycle != 0 {
				t.Fatal("dry-run changed its connection revision or emitted lifecycle effects")
			}
			if mode == "confirmed" {
				if err := pool.Raw().QueryRow(ctx, `SELECT result FROM public.identity_test_scim_dry_run_results WHERE command_id=$1`, string(binding.CommandID)).Scan(&retained); err != nil || !bytes.Equal(retained, []byte("disposable-native-dry-run-result-v1")) || results != 1 || successAudits != 1 || failureAudits != 0 {
					t.Fatal("confirmed dry-run did not atomically retain its exact result and successful audit", err)
				}
			} else if results != 0 || successAudits != 0 || failureAudits != 1 {
				t.Fatal("failed dry-run leaked a provisional result/audit or lost terminal failure evidence", results, successAudits, failureAudits)
			}
			var state string
			if err := pool.Raw().QueryRow(ctx, `SELECT state FROM identity.commands WHERE command_id=$1`, id).Scan(&state); err != nil || (state == "committed") != (mode == "confirmed") {
				t.Fatal("primary journal disagreed with the observed dry-run outcome", state, err)
			}
		})
	}
}
