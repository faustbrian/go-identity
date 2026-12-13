//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresUserAnonymizationNativeTOTPURIOutputErasure(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeNativeTOTPURIOutput: true,
	}, true)
}

func proveReferenceNativeTOTPURIOutputErasure(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet,
	config reference.StoreConfiguration, admitted identity.CommandResult, enrollment referenceNativeEnrollmentRecoveryOrigin,
) {
	t.Helper()
	if admitted.Outcome != identity.CommitOutcomeCommitted || admitted.UserAnonymize == nil || !admitted.UserAnonymize.LegalHold ||
		admitted.Binding.ActorID == identity.ActorID(admitted.Binding.UserID) || enrollment.query.UserID != admitted.Binding.UserID {
		t.Fatal("URI disposal requires the genuine held target and independent administrator")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: admitted.UserAnonymize.CascadeID, Generation: admitted.UserAnonymize.Generation}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := backend.ForNamespace("identity_totp_uri_output_disposition")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(kernel.UserAnonymizeTOTPURIOutputMigrationSource{Version: 1, ValidationVersion: 2}, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("install disposition after the genuine provisioning reveals", err)
	}
	admin := identity.UserID(admitted.Binding.ActorID)
	target := observeReferenceTOTPURIOutput(t, ctx, f.pool.Raw(), scope, scope.UserID)
	adminBefore := observeReferenceTOTPURIOutput(t, ctx, f.pool.Raw(), scope, admin)
	if !target.output || target.marked || !adminBefore.output || adminBefore.marked || target.original == adminBefore.original ||
		target.original == enrollment.query.CommandID || target.factor != enrollment.query.RecordID {
		t.Fatal("native provisioning outputs must be distinct from each other and the original enrollment")
	}
	owner, err := features.MFAProvisioningURI()
	if err != nil {
		t.Fatal(err)
	}
	recovery := enrollment.query
	recovery.OperationID, recovery.CommandID = "identity.mfa.totp-uri", target.original
	caller := enrollment.caller.Clone()
	caller.Request.Action = "identity.mfa.totp-uri"
	assertReceipt := func() {
		t.Helper()
		result, err := owner.RecoverTotpUri(ctx, recovery, caller)
		if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.URI.URI != "" {
			t.Fatal("provisioning recovery lost the original receipt or returned URI material", err)
		}
	}
	stage := func(tx pgx.Tx, original identity.CommandID, want kernel.UserAnonymizeTOTPURIOutputStatus) {
		t.Helper()
		call, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		result, err := kernel.StageUserAnonymizeTOTPURIOutputErasure(call, tx, scope, original, kernel.UserAnonymizeTOTPURIOutputSelection{
			Contract: config.UserAnonymization.ConsumerContracts["identity/mfa"], RetentionPolicyVersion: config.UserAnonymization.RetentionPolicyVersion,
		})
		if err != nil || result.Status != want {
			t.Fatalf("native URI disposition returned status %d, want %d: %v", result.Status, want, err)
		}
	}
	begin := func() pgx.Tx {
		t.Helper()
		tx, err := f.pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
		return tx
	}
	assertReceipt()
	tx := begin()
	stage(tx, target.original, kernel.UserAnonymizeTOTPURIOutputHeld)
	if err := tx.Commit(ctx); err != nil || observeReferenceTOTPURIOutput(t, ctx, f.pool.Raw(), scope, scope.UserID) != target {
		t.Fatal("the hold did not preserve original URI output", err)
	}
	if tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID)); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release the lawful hold", err)
	}
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, false)
	disposed := target
	disposed.output, disposed.marked = false, true
	for _, commit := range []bool{false, true, true} {
		tx = begin()
		stage(tx, adminBefore.original, kernel.UserAnonymizeTOTPURIOutputAbsent)
		stage(tx, enrollment.query.CommandID, kernel.UserAnonymizeTOTPURIOutputAbsent)
		stage(tx, target.original, kernel.UserAnonymizeTOTPURIOutputStaged)
		if observeReferenceTOTPURIOutput(t, ctx, tx, scope, scope.UserID) != disposed || observeReferenceTOTPURIOutput(t, ctx, tx, scope, admin) != adminBefore {
			t.Fatal("URI disposal changed original or unrelated custody outside generated output")
		}
		assertReferenceNativeTOTPPending(t, ctx, tx, scope)
		want := target
		if commit {
			err = tx.Commit(ctx)
			want = disposed
		} else {
			err = tx.Rollback(ctx)
		}
		if err != nil || observeReferenceTOTPURIOutput(t, ctx, f.pool.Raw(), scope, scope.UserID) != want ||
			observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
			t.Fatal("URI disposal changed committed custody, admission or retry state", err)
		}
		assertReceipt()
	}
}

type referenceTOTPURIOutputSnapshot struct {
	original       identity.CommandID
	factor, digest string
	output, marked bool
}

func observeReferenceTOTPURIOutput(t *testing.T, ctx context.Context, q referenceNativeTOTPQuery, scope kernel.UserAnonymizeCascadeScope, user identity.UserID) referenceTOTPURIOutputSnapshot {
	t.Helper()
	var key []byte
	var out referenceTOTPURIOutputSnapshot
	err := q.QueryRow(ctx, `SELECT c.command_id,f.factor_id,c.preparation_ciphertext IS NOT NULL,
 COALESCE(c.totp_uri_output_erased_cascade_id=$3 AND c.totp_uri_output_erased_generation::text=$4,false),
 encode(sha256(convert_to(jsonb_build_array(to_jsonb(c)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation',
 'totp_uri_output_erased_cascade_id','totp_uri_output_erased_generation'],to_jsonb(f),to_jsonb(k))::text,'UTF8')),'hex')
 FROM identity_mfa.totp_factors f
 JOIN identity.commands c ON (c.tenant_id,c.purpose,c.command_id)=(f.tenant_id,f.reveal_purpose,f.reveal_command_id)
 JOIN identity.identity_command_id_claims k ON (k.tenant_id,k.purpose,k.command_id)=(c.tenant_id,c.purpose,c.command_id)
 WHERE f.tenant_id=$1 AND f.user_id=$2 AND f.reveal_consumed AND f.reveal_purpose='identity.mfa.totp-uri'`,
		string(scope.TenantID), string(user), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)).Scan(&key, &out.factor, &out.output, &out.marked, &out.digest)
	if err != nil || len(key) != 16 || len(out.digest) != 64 {
		t.Fatal("observe the exact native provisioning output and retained original custody", err)
	}
	out.original = identity.CommandID(base64.RawURLEncoding.EncodeToString(key))
	return out
}
