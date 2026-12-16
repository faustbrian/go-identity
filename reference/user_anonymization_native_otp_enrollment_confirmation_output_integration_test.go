//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// Test-only original captured directly after the normal public OtpVerify call.
// This is not a feature, cleanup authority, or a replacement for native custody.
type referenceOTPEnrollmentConfirmationOriginal struct {
	tenant           identity.TenantID
	user             identity.UserID
	command          identity.CommandID
	factor           string
	retained, native string
}

// Call at mfa_otp_enrollment_integration_test.go immediately after the normal
// confirmation succeeds, using its local id and check.FactorID. Do not recover
// the original command from a later current-factor pointer or manufacture rows.
func captureReferenceOTPEnrollmentConfirmationOriginal(t *testing.T, ctx context.Context, f liveStores,
	tenant identity.TenantID, user identity.UserID, original identity.CommandID, factor string,
) referenceOTPEnrollmentConfirmationOriginal {
	t.Helper()
	out := referenceOTPEnrollmentConfirmationOriginal{tenant: tenant, user: user, command: original, factor: factor}
	retained, native, output := out.observe(t, ctx, f)
	if !output || len(retained) != 64 || len(native) != 64 {
		t.Fatal("normal OTP confirmation did not retain both custody owners")
	}
	out.retained, out.native = retained, native
	return out
}

func (o referenceOTPEnrollmentConfirmationOriginal) observe(t *testing.T, ctx context.Context, f liveStores) (string, string, bool) {
	t.Helper()
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(o.command))
	if err != nil {
		t.Fatal("invalid captured original")
	}
	var retained, native string
	var output bool
	err = f.pool.Raw().QueryRow(ctx, `SELECT c.preparation_ciphertext IS NOT NULL,
 encode(sha256(convert_to(jsonb_build_array(
 to_jsonb(c)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation',
 'otp_enrollment_confirmation_output_erased_cascade_id','otp_enrollment_confirmation_output_erased_generation'],to_jsonb(k),
 f.activation_command_id,f.activation_before_version,f.activation_authority_before,f.confirmed_at,
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY namespace,route_id) FROM identity.request_key_mappings r WHERE r.tenant_id=c.tenant_id AND r.command_id=c.command_id)
 )::text,'UTF8')),'hex'),
 encode(sha256(convert_to(to_jsonb(ch)::text,'UTF8')),'hex')
 FROM identity.commands c
 JOIN identity.identity_command_id_claims k USING(tenant_id,purpose,command_id)
 JOIN identity_mfa.otp_factors f ON f.tenant_id=c.tenant_id AND f.activation_command_id=c.command_id AND f.activation_purpose=c.purpose
 JOIN otp_store.challenges ch ON ch.tenant_id=c.tenant_id AND ch.consumer_command_id=c.command_id AND ch.consumer_purpose=c.purpose
 WHERE c.tenant_id=$1 AND c.command_id=$2 AND c.purpose='identity.mfa.otp-verify'
 AND c.state='committed' AND c.terminal_class='committed' AND c.preparation_profile=4
 AND f.user_id=$3 AND f.factor_id=$4 AND f.created_purpose='identity.mfa.enable'
 AND f.created_command_id<>c.command_id AND f.last_send_command_id<>c.command_id
 AND f.confirmed_at IS NOT NULL AND ch.state='finalized' AND ch.consumer_envelope IS NOT NULL`,
		string(o.tenant), key, string(o.user), o.factor).Scan(&output, &retained, &native)
	if err != nil {
		t.Fatal("observe exactly captured confirmation custody", err)
	}
	return retained, native, output
}

// The same genuine RED journey now invokes only the exact committed initial
// confirmation duplicate owner, without changing native OTP custody.
func (o referenceOTPEnrollmentConfirmationOriginal) proveOutputErasure(t *testing.T, ctx context.Context, f liveStores,
	c reference.StoreConfiguration, admitted identity.CommandResult,
) {
	t.Helper()
	if admitted.Outcome != identity.CommitOutcomeCommitted || admitted.UserAnonymize == nil || !admitted.UserAnonymize.LegalHold ||
		admitted.UserAnonymize.Status != identity.RevocationPending || admitted.Binding.TenantID != o.tenant || admitted.Binding.UserID != o.user ||
		admitted.Binding.ActorID == identity.ActorID(o.user) {
		t.Fatal("confirmation witness requires a genuinely independent held admission")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: o.tenant, UserID: o.user, CascadeID: admitted.UserAnonymize.CascadeID, Generation: admitted.UserAnonymize.Generation}
	selection := kernel.UserAnonymizeConsumerSelection{ID: "identity/mfa", Contract: c.UserAnonymization.ConsumerContracts["identity/mfa"], RetentionPolicyVersion: c.UserAnonymization.RetentionPolicyVersion}
	installReferenceOTPConfirmationOutputDisposition(t, ctx, f)
	stage := func(tx pgx.Tx, want kernel.UserAnonymizeOTPEnrollmentConfirmationOutputStatus) {
		t.Helper()
		call, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		got, err := kernel.StageUserAnonymizeOTPEnrollmentConfirmationOutputErasure(call, tx, scope, o.command, kernel.UserAnonymizeOTPEnrollmentConfirmationOutputSelection{Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion})
		if err != nil || got.Status != want {
			t.Fatal("exact initial confirmation duplicate disposition", err)
		}
	}
	tx, err := f.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	page, err := mfapg.EraseUserAnonymizeOTPFactorPage(ctx, tx, scope, selection, mfapg.UserAnonymizeOTPFactorPage{Limit: 2})
	if err != nil || !page.Held {
		_ = tx.Rollback(ctx)
		t.Fatal("existing native page did not honor independent current hold", err)
	}
	stage(tx, kernel.UserAnonymizeOTPEnrollmentConfirmationOutputHeld)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if retained, native, output := o.observe(t, ctx, f); !output || retained != o.retained || native != o.native {
		t.Fatal("hold changed original confirmation custody")
	}
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(o.tenant), string(o.user))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release isolated target hold through fixture authority", err)
	}
	tx, err = f.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	page, err = mfapg.EraseUserAnonymizeOTPFactorPage(ctx, tx, scope, selection, mfapg.UserAnonymizeOTPFactorPage{Limit: 2})
	if err != nil || page.Held || page.Erased != 2 || page.More {
		_ = tx.Rollback(ctx)
		t.Fatal("existing admitted native cleanup did not erase both actual target factors", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(o.command))
	if err != nil {
		t.Fatal("captured confirmation ID invalid")
	}
	var originalRevoked bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT state=3 AND identifier_id IS NULL AND identifier_version IS NULL AND verification_version IS NULL
 FROM identity_mfa.otp_factors WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3 AND activation_command_id=$4`,
		string(o.tenant), string(o.user), o.factor, key).Scan(&originalRevoked); err != nil || !originalRevoked {
		t.Fatal("existing cleanup did not revoke the exactly captured original factor", err)
	}
	// A borrowed disposition never commits for its caller. Prove rollback, then
	// model a lost acknowledgement after a real primary commit and retry the
	// exact original scope without regenerating either owner's envelope.
	for _, mode := range []string{"rollback", "lost-acknowledgement", "retry"} {
		tx, err := f.pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		stage(tx, kernel.UserAnonymizeOTPEnrollmentConfirmationOutputStaged)
		stage(tx, kernel.UserAnonymizeOTPEnrollmentConfirmationOutputStaged)
		if mode == "rollback" {
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		} else if mode == "lost-acknowledgement" {
			lost := referenceOTPConfirmationLostAcknowledgementTx{Tx: tx}
			if err := lost.Commit(ctx); !errors.Is(err, errOTPConfirmationAcknowledgementLost) {
				t.Fatal("modelled commit acknowledgement boundary", err)
			}
		} else if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		retained, native, output := o.observe(t, ctx, f)
		if retained != o.retained || native != o.native || output != (mode == "rollback") {
			t.Fatal("rollback, lost acknowledgement or retry changed either original custody owner")
		}
	}
	retained, native, output := o.observe(t, ctx, f)
	if retained != o.retained || native != o.native {
		t.Fatal("existing cleanup changed credential-free receipt, input or OTP-owned consuming envelope/history")
	}
	if output {
		t.Fatal("M37: committed OTP enrollment confirmation retains MFA-owned duplicate generated preparation after admitted native cleanup")
	}
}

func TestReferencePostgresUserAnonymizationNativeOTPEnrollmentConfirmationOutputErasure(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeNativeOTPEnrollmentConfirmationOutput: true,
	}, true)
}

func installReferenceOTPConfirmationOutputDisposition(t *testing.T, ctx context.Context, f liveStores) {
	t.Helper()
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	// Namespaced ledgers reserve a suffix; keep the application namespace <=46.
	ledger, err := backend.ForNamespace("reference_otp_confirm_output")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(kernel.UserAnonymizeOTPEnrollmentConfirmationOutputMigrationSource{Version: 1, ValidationVersion: 2}, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("install initial confirmation duplicate disposition after genuine original", err)
	}
}

var errOTPConfirmationAcknowledgementLost = errors.New("fixture commit acknowledgement unavailable")

// Only the primary transaction's acknowledgement is doubled. The real commit
// happens first. This proves safe re-entry, not a real network-failure claim.
type referenceOTPConfirmationLostAcknowledgementTx struct{ pgx.Tx }

func (tx referenceOTPConfirmationLostAcknowledgementTx) Commit(ctx context.Context) error {
	if err := tx.Tx.Commit(ctx); err != nil {
		return err
	}
	return errOTPConfirmationAcknowledgementLost
}
