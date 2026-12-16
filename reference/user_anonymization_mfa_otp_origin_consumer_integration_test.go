//go:build integration

package reference_test

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresUserAnonymizationMFAOTPOriginConsumer(t *testing.T) {
	witness := &referenceMFAOTPOriginConsumerWitness{}
	t.Cleanup(func() {
		if !witness.reached {
			t.Error("genuine OTP-login original consumer callback was never reached")
		}
	})
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeNativeMFAOTPInput: true, anonymizeMFAOTPOriginConsumer: witness,
	}, true)
}

type referenceMFAOTPOriginConsumerContextKey struct{}

type referenceMFAOTPOriginConsumerWitness struct{ reached bool }

// The shared fixture supplies a genuine completed password/OTP browser login
// followed by independent administrator admission. This proves only discovery
// of that committed original: pre-session origins and MFA closure are separate.
func (w *referenceMFAOTPOriginConsumerWitness) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet,
	c reference.StoreConfiguration, admitted identity.CommandResult, original referenceNativeMFAOTPInputOrigin,
) {
	t.Helper()
	w.reached = true
	if admitted.Outcome != identity.CommitOutcomeCommitted || admitted.UserAnonymize == nil || !admitted.UserAnonymize.LegalHold ||
		admitted.Binding.UserID != original.user || admitted.Binding.ActorID == identity.ActorID(original.user) || original.query.CommandID == "" {
		t.Fatal("original discovery requires genuine committed OTP custody and independent held admission")
	}
	if c.Session == nil || c.UserAnonymization == nil || c.Session.Native.Execution.Repository.Schema != original.sessionSchema {
		t.Fatal("original discovery requires the currently selected native session repository")
	}
	repository, err := sessionpg.NewRepository(f.pool, c.Session.Native.Execution.Repository)
	if err != nil {
		t.Fatal("construct the actual selected session repository", err)
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := backend.ForNamespace("identity_mfa_otp_origin_consumer")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(sessionpg.UserAnonymizeCacheTargetMigrationSource{Schema: original.sessionSchema, Version: 1}, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("install the existing full subject/session index after genuine issuance", err)
	}
	if err := repository.CheckUserAnonymizeMFAOTPInputStorage(ctx); err != nil {
		t.Fatal("validate actual selected retained issuance storage", err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: admitted.UserAnonymize.CascadeID, Generation: admitted.UserAnonymize.Generation}
	selection := kernel.UserAnonymizeConsumerSelection{ID: "identity/mfa", Contract: c.UserAnonymization.ConsumerContracts["identity/mfa"],
		RetentionPolicyVersion: c.UserAnonymization.RetentionPolicyVersion}
	before := observeReferenceNativeMFAOTPInput(t, ctx, f.pool.Raw(), original)
	if !before.wrapped || before.declarationIsFinalPlan || before.cascadeMarked || before.generationMarked {
		t.Fatal("genuine completed OTP original must still retain its undisposed input")
	}
	assertReferenceNativeMFAOTPInputRecovery(t, ctx, features, original)
	if tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID)); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release the disposable target fixture hold", err)
	}
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, false)
	for _, commit := range []bool{false, true} {
		func() {
			bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			tx, err := f.pool.Raw().Begin(bounded)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
				defer stop()
				_ = tx.Rollback(release)
			}()
			admission, err := kernel.LockUserAnonymizeConsumerAdmission(bounded, tx, scope, selection)
			if err != nil || admission.Held {
				t.Fatal("lock the exact current frozen MFA admission before candidate discovery", err)
			}
			originals, more, err := repository.ReadUserAnonymizeMFAOTPLoginOriginals(bounded, tx, scope, 1024)
			if err != nil || more || len(originals) != 1 || originals[0] != original.query.CommandID {
				t.Fatal("retained subject issuance did not select the actual committed OTP completion original", err)
			}
			if observeReferenceNativeMFAOTPInput(t, bounded, tx, original) != before {
				t.Fatal("candidate discovery mutated the original OTP declaration or retained lineage")
			}
			var alive int
			if err := tx.QueryRow(bounded, `SELECT 1`).Scan(&alive); err != nil || alive != 1 {
				t.Fatal("candidate discovery closed the caller's borrowed transaction", err)
			}
			if commit {
				err = tx.Commit(bounded)
			} else {
				err = tx.Rollback(bounded)
			}
			if err != nil {
				t.Fatal("settle the caller-owned candidate read", err)
			}
		}()
		if observeReferenceNativeMFAOTPInput(t, ctx, f.pool.Raw(), original) != before ||
			observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
			t.Fatal("candidate discovery changed custody or terminalized the pending admission")
		}
		assertReferenceNativeMFAOTPInputRecovery(t, ctx, features, original)
	}
}
