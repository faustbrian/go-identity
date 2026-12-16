//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"reflect"
	"strconv"
	"testing"
	"time"

	bearer "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresUserAnonymizationNativeTrustedDeviceRevokeOutputErasure(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, activeStepUp: true, trustedDeviceRevokeStepUp: true,
		passkey: true, passkeyTOTP: true, passkeySessionHTTP: true, userAnonymization: true,
		anonymizeNativeTOTPProofOrigin: true, anonymizeNativeTrustedDeviceOutput: true,
		anonymizeNativeTrustedDeviceRevokeOutput: true,
		passwordTOTPTrustedDevice:                &referencePasswordTOTPTrustedDeviceFixture{},
	}, true)
}

func installReferenceTrustedDeviceRevokeProofOriginIndex(t *testing.T, ctx context.Context, f liveStores) {
	t.Helper()
	var factors migrations.Source = mfapg.MigrationSource{Version: 1}
	factors = mfapg.ContinuationMigrationSource{Base: factors, Version: 2}
	factors = mfapg.TOTPFactorMigrationSource{Base: factors, Version: 3}
	factors = mfapg.RecoveryMigrationSource{Base: factors, Version: 4}
	factors = mfapg.URIRevealMigrationSource{Base: factors, Version: 5}
	factors = mfapg.TOTPActivationMigrationSource{Base: factors, Version: 6}
	factors = mfapg.PasswordContinuationMigrationSource{Base: factors, Version: 7}
	factors = mfapg.FactorVerificationMigrationSource{Base: factors, Version: 8}
	factors = mfapg.EmailChangeFactorMigrationSource{Base: factors, Version: 13}
	factors = mfapg.TrustedDeviceRevokeFactorMigrationSource{Base: factors, Version: 14, ValidationVersion: 15, CutoverVersion: 16}
	history, err := (mfapg.TrustedDeviceRevokeProofOriginIndexMigrationSource{Base: factors, Version: 17}).Load(ctx)
	if err != nil || len(history) == 0 || history[len(history)-1].TransactionMode() != migrations.TransactionModeNone {
		t.Fatal("load native revoke proof-origin index after its exact selected history", err)
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	// Reference applied the registered MFA prefix already. Only its optional
	// concurrent stage belongs to this witness's separate native ledger.
	ledger, err := backend.ForNamespace("reference_mfa_revoke_proof_origin_index")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(migrationCheckPrefix(history[len(history)-1:]), ledger)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := runner.Up(ctx); err != nil || len(out.Records()) != 1 {
		t.Fatal("install distinct native revoke proof-origin index", err)
	}
}

type referenceRetainedTrustedDeviceRevokeOrigin struct {
	query   identity.RecoveryQuery
	caller  authorization.DecisionContext
	device  mfa.TrustedDeviceID
	receipt mfa.TrustedDeviceRevokeResult
}

func prepareReferenceRetainedTrustedDeviceRevoke(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet,
	human organizationTestHuman, factor mfa.FactorID, code, origin string,
) (referenceNativeTOTPProofOrigin, referenceRetainedTrustedDeviceRevokeOrigin) {
	t.Helper()
	proofOrigin, proof := prepareReferenceNativeTOTPProofOriginForPurpose(t, ctx, f, features, human, factor, code, origin, "identity.mfa.trusted-device-revoke")
	// Select the one actual device issued by this target's native password/MFA
	// completion. This read supplies a revoke request, not retrospective ownership.
	rows, err := f.pool.Raw().Query(ctx, `SELECT device_id FROM identity_mfa.trusted_devices
 WHERE tenant_id=$1 AND user_id=$2 AND state='active' ORDER BY device_id LIMIT 2`, otpTenant, string(human.user))
	if err != nil {
		t.Fatal(err)
	}
	var devices []mfa.TrustedDeviceID
	for rows.Next() {
		var device string
		if err := rows.Scan(&device); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		devices = append(devices, mfa.TrustedDeviceID(device))
	}
	rowErr := rows.Err()
	rows.Close()
	if rowErr != nil || len(devices) != 1 {
		t.Fatal("target must have exactly one genuinely issued native device", rowErr)
	}
	service, err := features.MFATrustedDeviceRevocation()
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := session.ParseCSRFToken(human.csrf)
	if err != nil || len(human.cookies) != 1 {
		t.Fatal("genuine target session and synchronizer missing", err)
	}
	caller := referenceTrustedDeviceRevokeCaller(human.user, "identity.mfa.trusted-device-revoke")
	request := mfa.TrustedDeviceRevokeRequest{TenantID: otpTenant, CommandID: command, DeviceID: devices[0], FactorProof: proof.Proof,
		Session: bearer.NewBearerCredential(human.cookies[0].Value), CSRFToken: csrf, Caller: caller, Origin: origin, Network: "127.0.0.1"}
	if err := request.Validate(); err != nil {
		t.Fatal(err)
	}
	result, err := service.TrustedDeviceRevoke(ctx, request)
	requireReferenceTrustedDeviceRevokeResult(t, result, err, command, 1, 1)
	requireReferenceTrustedDeviceRevokeTombstone(t, ctx, f, devices[0], command, 1)
	requireReferenceTrustedDeviceRevokeProofUse(t, ctx, f, proof.Proof.ID, command)
	return proofOrigin, referenceRetainedTrustedDeviceRevokeOrigin{
		query:  identity.RecoveryQuery{CommandID: command, TenantID: otpTenant, UserID: human.user, ActorID: identity.ActorID(human.user), ActorKind: authorization.SubjectUser, OperationID: "identity.mfa.trusted-device-revoke", RecordID: string(human.user)},
		caller: caller, device: devices[0], receipt: result,
	}
}

func proveReferenceRetainedTrustedDeviceRevokeOutputErasure(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet,
	c reference.StoreConfiguration, admitted identity.CommandResult, proof referenceNativeTOTPProofOrigin, original referenceRetainedTrustedDeviceRevokeOrigin,
) {
	t.Helper()
	if admitted.Validate() != nil || admitted.Outcome != identity.CommitOutcomeCommitted || admitted.UserAnonymize == nil ||
		!admitted.UserAnonymize.LegalHold || admitted.UserAnonymize.Status != identity.RevocationPending ||
		admitted.Binding.TenantID != original.query.TenantID || admitted.Binding.UserID != original.query.UserID ||
		admitted.Binding.ActorID == original.query.ActorID || proof.query.UserID != original.query.UserID ||
		original.query.CommandID == "" || original.device == "" {
		t.Fatal("original revoke is not tied to an independently admitted held target")
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(original.query.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: admitted.UserAnonymize.CascadeID, Generation: admitted.UserAnonymize.Generation}
	type snapshot struct {
		output, generation                                     bool
		outputDigest, custody, erasedCascade, erasedGeneration string
	}
	observe := func(q referenceNativeTOTPQuery) snapshot {
		t.Helper()
		var got snapshot
		call, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		err := q.QueryRow(call, `SELECT c.preparation_ciphertext IS NOT NULL,
 c.preparation_ciphertext_generation IS NOT NULL,
 encode(sha256(convert_to(jsonb_build_array(c.preparation_ciphertext,c.preparation_ciphertext_generation)::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_array(
 to_jsonb(c)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation','trusted_device_revoke_output_erased_cascade_id','trusted_device_revoke_output_erased_generation'],
 to_jsonb(k),to_jsonb(d),to_jsonb(v)-'record')::text,'UTF8')),'hex'),
 COALESCE(to_jsonb(c)->>'trusted_device_revoke_output_erased_cascade_id',''),
 COALESCE(to_jsonb(c)->>'trusted_device_revoke_output_erased_generation','')
 FROM identity.commands c JOIN identity.identity_command_id_claims k USING(tenant_id,purpose,command_id)
 JOIN identity_mfa.factor_verifications v ON (v.tenant_id,v.used_purpose,v.used_command_id)=(c.tenant_id,c.purpose,c.command_id)
 JOIN identity_mfa.trusted_devices d ON (d.tenant_id,d.revoked_purpose,d.revoked_command_id)=(c.tenant_id,c.purpose,c.command_id)
 WHERE c.tenant_id=$1 AND c.command_id=$2 AND c.purpose='identity.mfa.trusted-device-revoke'
 AND v.user_id=$3 AND v.proof_id=$4 AND d.user_id=$3 AND d.device_id=$5 AND d.revocation_authority_version=1`,
			string(original.query.TenantID), key, string(original.query.UserID), string(proof.query.CommandID), string(original.device)).
			Scan(&got.output, &got.generation, &got.outputDigest, &got.custody, &got.erasedCascade, &got.erasedGeneration)
		if err != nil || len(got.custody) != 64 || len(got.outputDigest) != 64 {
			t.Fatal("exact native committed revoke lineage missing", err)
		}
		return got
	}
	owner, err := features.MFATrustedDeviceRevocation()
	if err != nil {
		t.Fatal(err)
	}
	requireReceipt := func() {
		t.Helper()
		recovered, err := owner.RecoverTrustedDeviceRevoke(ctx, original.query, original.caller)
		requireReferenceTrustedDeviceRevokeResult(t, recovered, err, original.query.CommandID, 1, 1)
		if !reflect.DeepEqual(recovered, original.receipt) {
			t.Fatal("credential-free native recovery changed the original revoke receipt")
		}
	}
	before := observe(f.pool.Raw())
	if !before.output || !before.generation || before.erasedCascade != "" || before.erasedGeneration != "" {
		t.Fatal("original native revoke must predate selected output disposal")
	}
	requireReceipt()

	// The production migration source owns the schema. Its consumed-proof index
	// must already have been installed by the selected forward migration graph.
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := backend.ForNamespace("identity_mfa_revoke_output")
	if err != nil {
		t.Fatal("select the revoke-output migration ledger", err)
	}
	runner, err := migrations.NewRunner(kernel.UserAnonymizeTrustedDeviceRevokeOutputMigrationSource{Version: 1, ValidationVersion: 2}, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil || observe(f.pool.Raw()) != before {
		t.Fatal("selected output migration changed original revoke custody", err)
	}
	begin := func() pgx.Tx {
		t.Helper()
		tx, err := f.pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			clean, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
			defer cancel()
			_ = tx.Rollback(clean)
		})
		return tx
	}
	stage := func(tx pgx.Tx, want kernel.UserAnonymizeTrustedDeviceRevokeOutputStatus) {
		t.Helper()
		call, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		result, err := kernel.StageUserAnonymizeTrustedDeviceRevokeOutputErasure(call, tx, scope, original.query.CommandID,
			kernel.UserAnonymizeTrustedDeviceRevokeOutputSelection{
				Contract:               c.UserAnonymization.ConsumerContracts["identity/mfa"],
				RetentionPolicyVersion: c.UserAnonymization.RetentionPolicyVersion,
			})
		if err != nil || result.Status != want {
			t.Fatalf("native revoke output disposition status %d, want %d: %v", result.Status, want, err)
		}
	}
	tx := begin()
	stage(tx, kernel.UserAnonymizeTrustedDeviceRevokeOutputHeld)
	if observe(tx) != before {
		t.Fatal("held output stage changed original custody")
	}
	if err := tx.Commit(ctx); err != nil || observe(f.pool.Raw()) != before {
		t.Fatal("held output no-op changed durable original custody", err)
	}
	requireReceipt()

	// Keep the incumbent signed-record hold, release, rollback, commit, retry,
	// source-denial and historical-proof recovery journey intact.
	proof.proveDisposal(t, ctx, f, features, c, admitted)
	assertReferenceNativeTOTPPending(t, ctx, f.pool.Raw(), scope)
	var proofRetained bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT record IS NOT NULL FROM identity_mfa.factor_verifications
 WHERE tenant_id=$1 AND user_id=$2 AND proof_id=$3`,
		string(proof.query.TenantID), string(proof.query.UserID), string(proof.query.CommandID)).Scan(&proofRetained); err != nil || proofRetained {
		t.Fatal("incumbent native proof cleanup did not actually erase the original signed record", err)
	}
	if observe(f.pool.Raw()) != before {
		t.Fatal("signed-proof disposal changed original revoke copied output or immutable custody")
	}
	requireReceipt()

	want := before
	want.output, want.generation = false, false
	want.erasedCascade, want.erasedGeneration = string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)
	if err := f.pool.Raw().QueryRow(ctx, `SELECT encode(sha256(convert_to(jsonb_build_array(NULL::bytea,NULL::numeric)::text,'UTF8')),'hex')`).Scan(&want.outputDigest); err != nil {
		t.Fatal(err)
	}
	tx = begin()
	stage(tx, kernel.UserAnonymizeTrustedDeviceRevokeOutputStaged)
	if observe(tx) != want {
		t.Fatal("staged output disposal changed more than original copied output and exact disposition marker")
	}
	if err := tx.Rollback(ctx); err != nil || observe(f.pool.Raw()) != before {
		t.Fatal("borrowed transaction did not roll back copied-output disposition", err)
	}
	requireReceipt()
	for range 2 {
		tx = begin()
		stage(tx, kernel.UserAnonymizeTrustedDeviceRevokeOutputStaged)
		if observe(tx) != want {
			t.Fatal("exact output stage or retry changed retained native custody")
		}
		if err := tx.Commit(ctx); err != nil || observe(f.pool.Raw()) != want {
			t.Fatal("committed exact output disposition or retry lost immutable native custody", err)
		}
		requireReceipt()
		assertReferenceNativeTOTPPending(t, ctx, f.pool.Raw(), scope)
	}
}
