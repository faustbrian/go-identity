//go:build integration

package mfapostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// Only invocation and audit/outbox persistence are controlled seams. The real
// coordinator owns reservation, Work, primary closure and retained receipts.
// Seeded issuance/proof bytes are storage fixtures, not authenticated session or
// TOTP evidence; this is not the protected public revocation service.
type trustedDeviceRevokeWorkParticipant struct {
	command       identity.Command
	factorID      string
	proofID       string
	device        mfa.TrustedDeviceID
	now           time.Time
	lateFailure   bool
	effect        trustedDeviceRevokeEffect
	finalObserved bool
	recovered     bool
}

func (*trustedDeviceRevokeWorkParticipant) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
}

func (*trustedDeviceRevokeWorkParticipant) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{{Owner: "identity/mfa", OperationID: "identity.mfa.trusted-device-revoke", SchemaID: "mfa-trusted-device-revoke", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}}
}

func (p *trustedDeviceRevokeWorkParticipant) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	spec, ok := command.Feature()
	if !ok || command != p.command || spec.Operation != p.FeatureOperations()[0] || plan.SubjectType != "user" || plan.Lifecycle == nil || plan.Lifecycle.BeforeVersion != 0 || plan.Lifecycle.AfterVersion != 1 {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *trustedDeviceRevokeWorkParticipant) check(ctx context.Context, w kernel.Work, command identity.Command) (identity.CommandBinding, error) {
	if err := w.RequireFeatureExecutionCommand(ctx, p, command); err != nil {
		return identity.CommandBinding{}, err
	}
	binding, registration, _, err := w.FeatureScope(p)
	spec, ok := command.Feature()
	if err != nil || !ok || binding != spec.Binding || registration.Contributor != p.Descriptor() || registration.Operation != p.FeatureOperations()[0] {
		return identity.CommandBinding{}, identity.ForbiddenError{}
	}
	if err := RequireTOTPSessionFactor(ctx, w, p, binding.UserID, p.factorID, TOTPSessionFactorState{EnrollmentVersion: 1, AuthorityVersion: 1}); err != nil {
		return identity.CommandBinding{}, err
	}
	return binding, nil
}

func (p *trustedDeviceRevokeWorkParticipant) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	binding, err := p.check(ctx, w, command)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	foreign := *p
	if _, _, _, err := w.FeatureScope(&foreign); err == nil {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	// This exercises the installed proof-use purpose/FK through the same Work;
	// authentication of the seeded opaque proof remains outside this fixture.
	affected, err := w.Exec(ctx, `UPDATE identity_mfa.factor_verifications
SET used_command_id=$1,used_purpose=$2,used_at=$3
WHERE proof_id=$4 AND tenant_id=$5 AND user_id=$6 AND factor_id=$7
AND enrollment_version=1 AND factor_authority_version=1
AND used_command_id IS NULL AND used_purpose IS NULL AND used_at IS NULL`,
		mustContinuationCommandBytes(string(binding.CommandID)), binding.OperationID, p.now,
		p.proofID, string(binding.TenantID), string(binding.UserID), p.factorID)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if affected != 1 {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	p.effect, err = stageTrustedDeviceRevokeRows(ctx, trustedDeviceRevokeWorkStore(w), binding, p.device, p.now)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if p.effect.AuthorityBefore != 0 || p.effect.AuthorityAfter != 1 || len(p.effect.Rows) != 2 {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	return identity.FeatureReceipt{Operation: p.FeatureOperations()[0], AfterVersion: 1}, nil
}

func (p *trustedDeviceRevokeWorkParticipant) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	binding, err := p.check(ctx, w, command)
	if err != nil {
		return err
	}
	history, err := recoverTrustedDeviceRevokeRows(ctx, trustedDeviceRevokeWorkStore(w).query, binding, p.device)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(history, p.effect) {
		return identity.ForbiddenError{}
	}
	rows, err := w.Query(ctx, `SELECT
(SELECT count(*) FROM identity_mfa.trusted_devices d JOIN identity.commands c
 ON c.tenant_id=d.tenant_id AND c.purpose=d.revoked_purpose AND c.command_id=d.revoked_command_id
 WHERE d.tenant_id=$1 AND d.user_id=$2 AND d.revoked_command_id=$3 AND c.state='committed'),
(SELECT count(*) FROM signup_factor_audits WHERE command_id=$4 AND succeeded),
(SELECT count(*) FROM signup_factor_events WHERE command_id=$4),
(SELECT count(*) FROM identity_mfa.factor_verifications WHERE proof_id=$5 AND used_command_id=$3 AND used_purpose=$6 AND used_at=$7)`,
		string(binding.TenantID), string(binding.UserID), mustContinuationCommandBytes(string(binding.CommandID)), string(binding.CommandID), p.proofID, binding.OperationID, p.now)
	if err != nil {
		return err
	}
	defer rows.Close()
	var devices, audits, events, proofs int
	if !rows.Next() || rows.Scan(&devices, &audits, &events, &proofs) != nil || rows.Next() || rows.Err() != nil || devices != 2 || audits != 1 || events != 1 || proofs != 1 {
		return identity.ForbiddenError{}
	}
	p.finalObserved = true
	if p.lateFailure {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *trustedDeviceRevokeWorkParticipant) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	binding, registration, _, err := w.FeatureScope(p)
	spec, ok := p.command.Feature()
	if err != nil || !ok || binding != spec.Binding || registration.Operation != p.FeatureOperations()[0] {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	effect, err := recoverTrustedDeviceRevokeRows(ctx, trustedDeviceRevokeRecoveryQuery(w), binding, p.device)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	p.recovered = true
	if len(effect.Rows) != 0 {
		return kernel.RecoveryUnknown, nil
	}
	return trustedDeviceRevokeWorkNegativeEvidence(ctx, w, `SELECT EXISTS(SELECT 1 FROM identity_mfa.factor_verifications WHERE tenant_id=$1 AND used_command_id=$2)`,
		string(binding.TenantID), mustContinuationCommandBytes(string(binding.CommandID)))
}

type trustedDeviceRevokeWorkAudit struct{ signupFactorAudit }

func (*trustedDeviceRevokeWorkAudit) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	binding, err := w.Scope()
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	return trustedDeviceRevokeWorkNegativeEvidence(ctx, w, `SELECT EXISTS(SELECT 1 FROM signup_factor_audits WHERE command_id=$1)`, string(binding.CommandID))
}

type trustedDeviceRevokeWorkOutbox struct{ signupFactorOutbox }

func (*trustedDeviceRevokeWorkOutbox) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	binding, err := w.Scope()
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	return trustedDeviceRevokeWorkNegativeEvidence(ctx, w, `SELECT EXISTS(SELECT 1 FROM signup_factor_events WHERE command_id=$1)`, string(binding.CommandID))
}

func trustedDeviceRevokeWorkNegativeEvidence(ctx context.Context, w kernel.RecoveryWork, statement string, args ...any) (kernel.RecoveryStatus, error) {
	rows, err := w.Query(ctx, statement, args...)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	var exists bool
	if !rows.Next() || rows.Scan(&exists) != nil || rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	if exists {
		return kernel.RecoveryUnknown, nil
	}
	return kernel.RecoveryNotCommitted, nil
}

func TestTrustedDeviceRevokeRowsUseActualCoordinatorWorkPostgres(t *testing.T) {
	for _, mode := range []string{"commit", "late-failure", "abandoned"} {
		t.Run(mode, func(t *testing.T) {
			f := newTrustedDeviceRevokeStoreFixture(t)
			installTrustedDeviceRevokeWorkProofHistory(t, f)
			first := insertTrustedDeviceRevokeStoreRow(t, f, "tenant-a", "storage-owner", f.factor, "deployment-a", "active", 11)
			second := insertTrustedDeviceRevokeStoreRow(t, f, "tenant-a", "storage-owner", f.factor, "deployment-b", "active", 29)
			foreignFactor := seedTrustedDeviceRevokeStoreOwner(t, f, "tenant-b", "storage-owner")
			foreign := insertTrustedDeviceRevokeStoreRow(t, f, "tenant-b", "storage-owner", foreignFactor, "deployment-a", "active", 7)
			foreignBefore := trustedDeviceRevokeStoreDevice(t, f, foreign.DeviceID)
			devicesBefore := trustedDeviceRevokeStoreDevices(t, f, "")
			factorsBefore := trustedDeviceRevokeWorkFactorSnapshot(t, f)
			participant := &trustedDeviceRevokeWorkParticipant{factorID: f.factor, now: time.Now().UTC().Truncate(time.Microsecond), lateFailure: mode == "late-failure"}
			participant.proofID = seedTrustedDeviceRevokeWorkProof(t, f)
			repository, err := kernel.NewRepository(f.pool, kernel.Config{MaximumDuration: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			registry, err := kernel.NewContributorRegistry([]kernel.Contributor{repository, &trustedDeviceRevokeWorkAudit{}, &trustedDeviceRevokeWorkOutbox{}, participant})
			if err != nil {
				t.Fatal(err)
			}
			coordinator, err := kernel.NewCoordinator(f.pool, registry, kernel.CoordinatorConfig{MaximumDuration: time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {2}},
				QueryPolicy: &kernel.CommandQueryPolicy{Clock: actionAdmissionClock{}, PolicyVersion: 9, Authorization: actionAdmissionPolicy{outcome: authorization.Allow, revision: 9}}})
			if err != nil {
				t.Fatal(err)
			}
			binding, reservation := reserveTrustedDeviceRevokeWork(t, f, coordinator, registry, participant)
			query, caller := trustedDeviceRevokeWorkQueryInputs(binding)
			if mode == "abandoned" {
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.commands SET lease_until=clock_timestamp()-interval '1 second' WHERE command_id=$1`, mustContinuationCommandBytes(string(binding.CommandID))); err != nil {
					t.Fatal(err)
				}
				result, err := coordinator.RecoverFeatureCommand(f.ctx, query, caller)
				var unavailable identity.UnavailableError
				if !errors.As(err, &unavailable) || result.Outcome != identity.CommitOutcomeNotCommitted || result.Binding != binding || !participant.recovered {
					t.Fatal("original abandoned command did not obtain exact query-only negative evidence", err)
				}
				if trustedDeviceRevokeStoreDevices(t, f, "") != devicesBefore || trustedDeviceRevokeStoreRevision(t, f) != 0 {
					t.Fatal("negative recovery changed active devices or created revocation authority")
				}
			} else {
				work, err := coordinator.Begin(f.ctx, reservation)
				if err != nil {
					t.Fatal(err)
				}
				defer coordinator.Abort(work, identity.UnavailableError{})
				provisional, err := coordinator.ApplyFeature(f.ctx, work, participant.command)
				if err != nil {
					t.Fatal("actual bounded Work rejected scalar batch revocation", err)
				}
				requireTrustedDeviceRevokeStoreEffect(t, participant.effect, binding, "", 0, 1, []trustedDeviceRevokeRow{first, second})
				if trustedDeviceRevokeStoreDevices(t, f, "") != devicesBefore || trustedDeviceRevokeStoreRevision(t, f) != 0 {
					t.Fatal("provisional Work exposed device or authority changes before coordinator closure")
				}
				result, err := coordinator.Commit(work, provisional)
				if !participant.finalObserved {
					t.Fatal("final invocation did not observe original tombstones, journal, proof, audit and outbox together", err)
				}
				if mode == "commit" {
					if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
						t.Fatal("coordinator did not commit the staged original effect", err)
					}
					requireTrustedDeviceRevokeStoreTombstones(t, f, binding, participant.now, 1, []trustedDeviceRevokeRow{first, second})
					if trustedDeviceRevokeStoreRevision(t, f) != 1 {
						t.Fatal("committed batch did not advance one independent owner revision")
					}
				} else if err == nil || result.Outcome != identity.CommitOutcomeNotCommitted || trustedDeviceRevokeStoreDevices(t, f, "") != devicesBefore || trustedDeviceRevokeStoreRevision(t, f) != 0 {
					t.Fatal("forced late failure retained provisional device or authority changes", err)
				}
				recovered, recoveryErr := coordinator.RecoverFeatureCommand(f.ctx, query, caller)
				if !reflect.DeepEqual(recovered, result) || mode == "commit" && recoveryErr != nil || mode == "late-failure" && recoveryErr == nil || participant.recovered {
					t.Fatal("terminal recovery changed the original receipt or reinvoked its native participant", recoveryErr)
				}
				if err := RequireTOTPSessionFactor(f.ctx, work, participant, binding.UserID, f.factor, TOTPSessionFactorState{EnrollmentVersion: 1, AuthorityVersion: 1}); err == nil {
					t.Fatal("closed original Work retained factor authority")
				}
			}
			if trustedDeviceRevokeStoreDevice(t, f, foreign.DeviceID) != foreignBefore || trustedDeviceRevokeWorkFactorSnapshot(t, f) != factorsBefore {
				t.Fatal("Work closure changed foreign device identity or TOTP enrollment, replay state or authority")
			}
			requireTrustedDeviceRevokeWorkPersistence(t, f, binding, participant, mode == "commit")
		})
	}
}

func installTrustedDeviceRevokeWorkProofHistory(t *testing.T, f *trustedDeviceRevokeStorageFixture) {
	t.Helper()
	history, err := (TrustedDeviceRevokeFactorMigrationSource{Base: trustedDeviceRevokeFactorPredecessor(), Version: 9, ValidationVersion: 10, CutoverVersion: 11}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The shared device fixture already installs native authority and TOTP.
	for _, migration := range history[2:] {
		f.apply(t, migration)
	}
	t.Cleanup(func() {
		if _, err := f.pool.Raw().Exec(f.ctx, `DELETE FROM identity_mfa.factor_verifications`); err != nil {
			t.Error("remove owned proof fixtures before factor cleanup", err)
		}
	})
}

func seedTrustedDeviceRevokeWorkProof(t *testing.T, f *trustedDeviceRevokeStorageFixture) string {
	t.Helper()
	raw := trustedDeviceRevokeStoreCommand(t, f, "tenant-a", "identity.mfa.totp-verify")
	proof := base64.RawURLEncoding.EncodeToString(raw)
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.factor_verifications(proof_id,tenant_id,user_id,factor_id,enrollment_version,factor_authority_version,command_id,purpose,record)
VALUES($1,'tenant-a','storage-owner',$2,1,1,$3,'identity.mfa.totp-verify',decode('01','hex'))`, proof, f.factor, raw); err != nil {
		t.Fatal("seed retained opaque factor-proof storage fixture", err)
	}
	return proof
}

func reserveTrustedDeviceRevokeWork(t *testing.T, f *trustedDeviceRevokeStorageFixture, coordinator *kernel.Coordinator, registry *kernel.ContributorRegistry, participant *trustedDeviceRevokeWorkParticipant) (identity.CommandBinding, kernel.Reservation) {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	operation := participant.FeatureOperations()[0]
	binding := identity.CommandBinding{CommandID: id, TenantID: "tenant-a", UserID: "storage-owner", ActorID: "storage-owner", ActorKind: authorization.SubjectUser, RecordID: "storage-owner", OperationID: operation.OperationID, SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion, PolicyID: "device-revoke", PolicyVersion: 1, CorrelationID: string(id)}
	participant.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: operation, Fields: []identity.FeatureField{{Name: "proof-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: participant.proofID}}}})
	if err != nil {
		t.Fatal(err)
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	seed, err := builder.Build(audit.RecordInput{OccurredAt: participant.now, Action: operation.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(binding.ActorID)}, Subject: audit.SubjectInput{Type: "user", ID: string(binding.UserID)},
		Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: "1"},
		Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(id), "aggregate.type": "user", "aggregate.id": string(binding.UserID), "aggregate.before_version": "0", "aggregate.after_version": "1", "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(binding, operation, "user", seed)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := coordinator.PrepareCommandPlan(binding, participant.command, kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: "user", Feature: &kernel.FeatureRegistration{Contributor: participant.Descriptor(), Operation: operation}, Lifecycle: &kernel.LifecyclePlan{EventType: "mfa.trusted-device-revoked.v1", AfterVersion: 1},
		Audits: []kernel.AuditPlan{{EventType: operation.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionClass: "protected", RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}})
	if err != nil {
		t.Fatal("prepare exact registered revocation Work", err)
	}
	reservation, _, err := coordinator.ReserveCommand(f.ctx, binding, participant.command, plan)
	if err != nil {
		t.Fatal("reserve real original command", err)
	}
	return binding, reservation
}

func trustedDeviceRevokeWorkQueryInputs(binding identity.CommandBinding) (identity.RecoveryQuery, authorization.DecisionContext) {
	return identity.RecoveryQuery{CommandID: binding.CommandID, TenantID: binding.TenantID, UserID: binding.UserID, ActorID: binding.ActorID, ActorKind: binding.ActorKind, OperationID: binding.OperationID, RecordID: binding.RecordID},
		authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Subject: authorization.Subject{ID: authorization.SubjectID(binding.ActorID), Kind: binding.ActorKind}, Tenant: authorization.TenantID(binding.TenantID), Action: authorization.Action(binding.OperationID), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(binding.UserID)}}}
}

func trustedDeviceRevokeWorkFactorSnapshot(t *testing.T, f *trustedDeviceRevokeStorageFixture) string {
	t.Helper()
	var snapshot string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT jsonb_agg(to_jsonb(a) ORDER BY tenant_id,user_id)::text FROM identity_mfa.factor_authorities a)||(SELECT jsonb_agg(to_jsonb(t) ORDER BY tenant_id,user_id,factor_id)::text FROM identity_mfa.totp_factors t)`).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func requireTrustedDeviceRevokeWorkPersistence(t *testing.T, f *trustedDeviceRevokeStorageFixture, binding identity.CommandBinding, participant *trustedDeviceRevokeWorkParticipant, committed bool) {
	t.Helper()
	var succeeded, failed, events, used, unused int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
(SELECT count(*) FROM signup_factor_audits WHERE command_id=$1 AND succeeded),
(SELECT count(*) FROM signup_factor_audits WHERE command_id=$1 AND NOT succeeded),
(SELECT count(*) FROM signup_factor_events WHERE command_id=$1),
(SELECT count(*) FROM identity_mfa.factor_verifications WHERE proof_id=$2 AND used_command_id=$3 AND used_purpose=$4 AND used_at=$5),
(SELECT count(*) FROM identity_mfa.factor_verifications WHERE proof_id=$2 AND used_command_id IS NULL AND used_purpose IS NULL AND used_at IS NULL)`,
		string(binding.CommandID), participant.proofID, mustContinuationCommandBytes(string(binding.CommandID)), binding.OperationID, participant.now).Scan(&succeeded, &failed, &events, &used, &unused); err != nil {
		t.Fatal(err)
	}
	if committed && (succeeded != 1 || failed != 0 || events != 1 || used != 1 || unused != 0) || !committed && (succeeded != 0 || failed != 1 || events != 0 || used != 0 || unused != 1) {
		t.Fatal("coordinator closure did not keep proof-use, successful audit and outbox atomic with original devices", succeeded, failed, events, used, unused)
	}
}
