//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Kernel-equivalent interruption witness: actual profile-4 custody and native
// immutable mapping/claim are seeded at the post-retention, pre-attachment
// boundary. The owner uses opaque input, not production TOTP cryptography or a
// real session. Recovery itself uses the actual primary journal and audit path.
func TestTOTPUnattachedEnrollmentRecoveryNativeSettlement(t *testing.T) {
	f, owner, auditing := newTOTPUnattachedEnrollmentFixture(t)
	probe := f.begin(t)
	proof := userAnonymizeTOTPUnattachedEnrollmentRecovery{coordinator: f.coordinator, scope: f.scope, selection: f.selection, original: f.originals[0], owner: owner, matcher: owner}
	key, _ := base64.RawURLEncoding.DecodeString(string(f.originals[0]))
	observed, err := proof.observe(f.ctx, probe, key)
	if err != nil {
		t.Fatal("original native observation failed", err)
	}
	binding, operation, err := decodeObservedScope(observed.scope)
	if err != nil {
		t.Fatal(err)
	}
	plan, preparationOnly, err := observedCommandPlan(binding, operation, observed)
	if err != nil || !preparationOnly {
		t.Fatal("authenticated original declaration failed", err)
	}
	if _, err := f.coordinator.registry.admitFeaturePlanMode(binding, [32]byte(observed.fingerprint), plan, true); err != nil {
		t.Fatal("retained declaration does not match fixture registry", err)
	}
	if err := probe.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	before := f.snapshot(t, f.pool.Raw())
	live := f.begin(t)
	got, err := recoverTOTPUnattachedFixture(f, live, owner)
	if err != nil || got.Held || got.Receipt.Outcome != identity.CommitOutcomeInProgress || f.snapshot(t, live) != before {
		t.Fatal("live original lease was not observational", got, err)
	}
	if err := live.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	staleTOTPUnattachedFixture(t, f)
	stale := f.snapshot(t, f.pool.Raw())
	// An unrelated tenant Work can already own this advisory lock before an
	// anonymization reader takes the subject root. The specialized path must not
	// wait in the opposite order or announce a terminal outcome.
	locked := f.begin(t)
	if _, err := locked.Exec(f.ctx, `SELECT pg_advisory_xact_lock($1)`, kernelWorkTenantLockKey(f.scope.TenantID)); err != nil {
		t.Fatal(err)
	}
	blocked := f.begin(t)
	got, err = recoverTOTPUnattachedFixture(f, blocked, owner)
	assertTOTPUnattachedRecoveryUnknown(t, got, err)
	if err := blocked.Commit(f.ctx); err != nil || f.snapshot(t, f.pool.Raw()) != stale {
		t.Fatal("unavailable tenant fence changed original custody", err)
	}
	if err := locked.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	auditing.fail = true
	failed := f.begin(t)
	got, err = recoverTOTPUnattachedFixture(f, failed, owner)
	assertTOTPUnattachedRecoveryUnknown(t, got, err)
	if err := failed.Commit(f.ctx); err != nil || f.snapshot(t, f.pool.Raw()) != stale {
		t.Fatal("failed mandatory audit left a takeover or terminal receipt", err)
	}
	auditing.fail = false
	rolledBack := f.begin(t)
	got, err = recoverTOTPUnattachedFixture(f, rolledBack, owner)
	if err != nil || got.Held || got.Receipt.Outcome != identity.CommitOutcomeNotCommitted {
		t.Fatal("stale exact native original was not settled", got, err)
	}
	assertTOTPUnattachedSettled(t, f, rolledBack)
	if err := rolledBack.Rollback(f.ctx); err != nil || f.snapshot(t, f.pool.Raw()) != stale {
		t.Fatal("outer rollback did not preserve original pending custody", err)
	}
	for retry := range 2 {
		tx := f.begin(t)
		got, err := recoverTOTPUnattachedFixture(f, tx, owner)
		if err != nil || got.Held || got.Receipt.Outcome != identity.CommitOutcomeNotCommitted || got.Receipt.Binding != owner.original {
			t.Fatal("commit or exact durable retry lost original noncommit", retry, got, err)
		}
		assertTOTPUnattachedSettled(t, f, tx)
		if err := tx.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	if owner.applied != 0 || owner.generated != 0 || owner.restored != 0 || owner.recovered != 0 || owner.calls == 0 {
		t.Fatal("credential-free settlement executed, generated, restored or skipped original authentication")
	}
}

func TestTOTPUnattachedEnrollmentRecoveryNativeRefusals(t *testing.T) {
	for _, variant := range []string{"hold", "other-method", "owner-error", "owner-panic", "foreign-owner", "foreign-user", "contract", "retention", "attached", "factored", "missing-output"} {
		t.Run(variant, func(t *testing.T) {
			f, owner, _ := newTOTPUnattachedEnrollmentFixture(t)
			staleTOTPUnattachedFixture(t, f)
			tx := f.begin(t)
			scope, selection := f.scope, f.selection
			selected := RequestKeyPreparationContributor(owner)
			key, _ := base64.RawURLEncoding.DecodeString(string(f.originals[0]))
			switch variant {
			case "hold":
				if _, err := tx.Exec(f.ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=privacy_epoch+1 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
					t.Fatal(err)
				}
			case "other-method":
				owner.matched = false
			case "owner-error":
				owner.mode = "error"
			case "owner-panic":
				owner.mode = "panic"
			case "foreign-owner":
				selected = &totpUnattachedRecoveryOwner{}
			case "foreign-user":
				scope.UserID = "other"
			case "contract":
				selection.Contract.Version++
			case "retention":
				selection.RetentionPolicyVersion++
			case "attached":
				if _, err := tx.Exec(f.ctx, `UPDATE identity.commands SET command_plan=preparation_declaration WHERE command_id=$1`, key); err != nil {
					t.Fatal(err)
				}
			case "factored":
				if _, err := tx.Exec(f.ctx, `INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,encrypted_secret,created_purpose,created_command_id)
 VALUES($1,$2,$3,1,decode('01','hex'),'identity.mfa.enable',$4)`, string(scope.TenantID), string(scope.UserID), string(f.originals[0]), key); err != nil {
					t.Fatal(err)
				}
			case "missing-output":
				if _, err := tx.Exec(f.ctx, `ALTER TABLE identity.commands DISABLE TRIGGER identity_command_preparation_immutable;
 UPDATE identity.commands SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL WHERE command_id=$1`, pgx.QueryExecModeSimpleProtocol, key); err != nil {
					t.Fatal(err)
				}
			}
			before := f.snapshot(t, tx)
			got, err := f.coordinator.RecoverUserAnonymizeTOTPUnattachedEnrollment(f.ctx, tx, scope, f.originals[0], selection, selected)
			if variant == "hold" {
				if err != nil || !got.Held || got.Receipt != (identity.CommandResult{}) || owner.calls != 0 {
					t.Fatal("hold did not precede input inspection and settlement", got, err)
				}
			} else {
				assertTOTPUnattachedRecoveryUnknown(t, got, err)
			}
			if f.snapshot(t, tx) != before || owner.generated != 0 || owner.restored != 0 || owner.applied != 0 {
				t.Fatal("refused original changed custody or executed enrollment")
			}
		})
	}
}

func TestTOTPUnattachedEnrollmentRecoveryNativePointQueryAtScale(t *testing.T) {
	f, owner, _ := newTOTPUnattachedEnrollmentFixture(t)
	staleTOTPUnattachedFixture(t, f)
	if _, err := f.pool.Raw().Exec(f.ctx, totpAbortedDiscoveryScaleSQL, pgx.QueryExecModeSimpleProtocol,
		string(f.scope.TenantID), string(f.scope.UserID), f.coordinator.requestKeys.Namespace); err != nil {
		t.Fatal("populate existing skewed primary-key corpus", err)
	}
	key, _ := base64.RawURLEncoding.DecodeString(string(f.originals[0]))
	for _, target := range []struct {
		name, tenant string
		key          []byte
		rows         float64
	}{
		{"exact", string(f.scope.TenantID), key, 1},
		{"absent", string(f.scope.TenantID), totpAbortedDiscoveryScaleKey(13000), 0},
		{"foreign", "absent", key, 0},
	} {
		for sample := range 4 {
			tx := f.begin(t)
			codecs := pgtype.NewMap()
			values, oids, formats, err := encodeWorkParameters(codecs, []any{target.key, target.tenant})
			if err != nil {
				t.Fatal(err)
			}
			started := time.Now()
			rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(f.ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+lockTOTPUnattachedEnrollmentRecoverySQL, values, oids, formats, nil))
			wire, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
			var plans []scimStandaloneMappingPlan
			if err != nil || json.Unmarshal(wire, &plans) != nil || len(plans) != 1 || plans[0].Plan.ActualRows != target.rows {
				t.Fatal("native recovery point plan returned wrong rows", err)
			}
			clear(wire)
			assertTOTPEnrollmentOutputPointPlan(t, plans[0].Plan)
			if sample != 0 {
				t.Logf("new journal point case=%s sample=%d SQL=%s OIDs=%v formats=%v server_ms=%g client_explain=%s; unique command/factor probes each at most1 row, bound checked recursively; values withheld", target.name, sample, lockTOTPUnattachedEnrollmentRecoverySQL, oids, formats, plans[0].ExecutionTime, time.Since(started))
			}
			if err := tx.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	for sample := range 4 {
		tx := f.begin(t)
		started := time.Now()
		got, err := recoverTOTPUnattachedFixture(f, tx, owner)
		if err != nil || got.Receipt.Outcome != identity.CommitOutcomeNotCommitted {
			t.Fatal("populated native settlement failed", got, err)
		}
		if sample != 0 {
			t.Logf("full authenticated settlement sample=%d client=%s; warm isolated 12002 mappings and12003 journals, no production/cold-cache/native-crypto/concurrent-load claim; audit and journal writes rolled back each sample", sample, time.Since(started))
		}
		if err := tx.Rollback(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
}

type totpUnattachedRecoveryOwner struct {
	totpAbortedEnrollmentOwner
	applied, generated, restored, recovered int
}

func (*totpUnattachedRecoveryOwner) ValidateFeatureCommand(identity.Command, CommandPlan) error {
	return nil
}

func (o *totpUnattachedRecoveryOwner) ApplyFeature(context.Context, Work, identity.Command) (identity.FeatureReceipt, error) {
	o.applied++
	return identity.FeatureReceipt{}, errors.New("unexpected execution")
}

func (o *totpUnattachedRecoveryOwner) RecoverParticipant(context.Context, RecoveryWork) (RecoveryStatus, error) {
	o.recovered++
	return RecoveryUnknown, errors.New("unexpected domain recovery")
}

func (*totpUnattachedRecoveryOwner) AdmitFeaturePreparation(context.Context, Work, identity.Command) error {
	return errors.New("unexpected admission")
}

func (*totpUnattachedRecoveryOwner) ValidateFeaturePreparation(identity.Command, CommandPlan) error {
	return nil
}

func (o *totpUnattachedRecoveryOwner) GenerateFeaturePreparation(context.Context, identity.Command, uint64) ([]byte, error) {
	o.generated++
	return nil, errors.New("unexpected generation")
}

func (o *totpUnattachedRecoveryOwner) RestoreFeaturePreparation(context.Context, identity.Command, uint64, []byte) (identity.Command, CommandPlan, error) {
	o.restored++
	return identity.Command{}, CommandPlan{}, errors.New("unexpected restore")
}

func newTOTPUnattachedEnrollmentFixture(t *testing.T) (*totpAbortedDiscoveryFixture, *totpUnattachedRecoveryOwner, *anonymousCreationAuditPhase) {
	t.Helper()
	base, _, _ := coordinatorFixture(t)
	owner := &totpUnattachedRecoveryOwner{}
	auditing := &anonymousCreationAuditPhase{}
	registry, err := NewContributorRegistry([]Contributor{&riskPassiveProbe{registryContributor{base.registry.state.entries[0].descriptor}}, auditing, &recoveryLifecyclePhase{}, owner, &commandCounterProbe{}})
	if err != nil {
		t.Fatal(err)
	}
	f := newTOTPAbortedEnrollmentDiscoveryFixture(t, 1, 0, func(o *commandObservation, _ int) {
		binding, operation, err := decodeObservedScope(o.scope)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := decodeFeaturePlan(binding, [32]byte(o.fingerprint), o.declaration)
		if err != nil {
			t.Fatal(err)
		}
		plan.Contributors = registry.Descriptors()
		record, err := securityMutationAudit(t.Context(), binding, 0, 1, time.Now().UTC().Truncate(time.Microsecond), "committed", operation.OperationID, "factor", binding.RecordID, "protected", true)
		if err != nil {
			t.Fatal(err)
		}
		plan.Audits[0].BindingDigest, err = FeatureAuditBindingDigest(binding, *operation, "factor", record)
		if err != nil {
			t.Fatal(err)
		}
		o.declaration, err = encodeFeaturePlan(binding, [32]byte(o.fingerprint), plan)
		if err != nil {
			t.Fatal(err)
		}
		o.state, o.class, o.resultVersion, o.result, o.plan = new("pending"), nil, nil, nil, nil
	})
	owner.totpAbortedEnrollmentOwner = *f.owner.entries[f.originals[0]]
	f.coordinator.registry, f.coordinator.pool = registry, f.pool
	f.coordinator.leaseDuration, f.coordinator.maximumDuration = time.Second, 5*time.Second
	key, _ := base64.RawURLEncoding.DecodeString(string(f.originals[0]))
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE TABLE public.identity_test_audits(event_id text PRIMARY KEY,command_id text NOT NULL,succeeded boolean NOT NULL);
 UPDATE identity.commands SET lease_until=now()+interval '20 seconds' WHERE command_id=$1`, pgx.QueryExecModeSimpleProtocol, key); err != nil {
		t.Fatal(err)
	}
	return f, owner, auditing
}

func staleTOTPUnattachedFixture(t *testing.T, f *totpAbortedDiscoveryFixture) {
	t.Helper()
	key, _ := base64.RawURLEncoding.DecodeString(string(f.originals[0]))
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.commands SET created_at=now()-interval '3 seconds',
 heartbeat_at=now()-interval '2 seconds',updated_at=now()-interval '2 seconds',lease_until=now()-interval '1 second' WHERE command_id=$1`, key); err != nil {
		t.Fatal(err)
	}
}

func recoverTOTPUnattachedFixture(f *totpAbortedDiscoveryFixture, tx pgx.Tx, owner *totpUnattachedRecoveryOwner) (UserAnonymizeTOTPUnattachedEnrollmentRecoveryResult, error) {
	return f.coordinator.RecoverUserAnonymizeTOTPUnattachedEnrollment(f.ctx, tx, f.scope, f.originals[0], f.selection, owner)
}

func assertTOTPUnattachedRecoveryUnknown(t *testing.T, got UserAnonymizeTOTPUnattachedEnrollmentRecoveryResult, err error) {
	t.Helper()
	if err == nil || got.Held || got.Receipt != (identity.CommandResult{}) {
		t.Fatal("ambiguous original returned a terminal recovery result", got, err)
	}
}

func assertTOTPUnattachedSettled(t *testing.T, f *totpAbortedDiscoveryFixture, tx pgx.Tx) {
	t.Helper()
	key, _ := base64.RawURLEncoding.DecodeString(string(f.originals[0]))
	var exact bool
	if err := tx.QueryRow(f.ctx, `SELECT j.state='aborted' AND j.terminal_class='dependency-failure' AND j.command_plan IS NULL
 AND j.generation=4 AND j.attempt=4 AND j.preparation_started_generation=2 AND j.preparation_ciphertext_generation=2
 AND j.preparation_ciphertext=decode(repeat('5a',64),'hex') AND j.preparation_declaration IS NOT NULL
 AND (SELECT count(*)=1 AND bool_and(NOT succeeded) FROM public.identity_test_audits WHERE command_id=$2)
 AND m.request_preparation_ciphertext IS NOT NULL
 AND NOT EXISTS(SELECT 1 FROM identity_mfa.totp_factors WHERE created_command_id=$1)
 AND (SELECT bool_and(state='pending') FROM identity.user_anonymize_cascades)
 FROM identity.commands j JOIN identity.request_key_mappings m USING(command_id) WHERE j.command_id=$1`, key, string(f.originals[0])).Scan(&exact); err != nil || !exact {
		t.Fatal("settlement lost audit, provenance, retained output/input or pending MFA", err)
	}
}
