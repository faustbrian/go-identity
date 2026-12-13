//go:build integration

package reference_test

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresUserAnonymizationNativeTrustedDeviceOutputErasure(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeNativeTrustedDeviceOutput: true,
		passwordTOTPTrustedDevice: &referencePasswordTOTPTrustedDeviceFixture{},
	}, true)
}

// The shared HTTPS producer must request genuine password/TOTP device issuance
// before admitting this held target. This witness creates no device, credential
// or anonymization authority and leaves administrator custody unchanged.
func proveReferenceNativeTrustedDeviceOutputErasure(t *testing.T, ctx context.Context, f liveStores,
	config reference.StoreConfiguration, admitted identity.CommandResult,
) {
	t.Helper()
	receipt := admitted.UserAnonymize
	if admitted.Validate() != nil || admitted.Outcome != identity.CommitOutcomeCommitted || receipt == nil || !receipt.LegalHold ||
		receipt.Status != identity.RevocationPending || admitted.Binding.UserID == "" ||
		admitted.Binding.ActorID == identity.ActorID(admitted.Binding.UserID) || config.UserAnonymization == nil {
		t.Fatal("trusted-device disposal requires the genuine held admission and an independent administrator")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: receipt.CascadeID, Generation: receipt.Generation}
	selection := kernel.UserAnonymizeConsumerSelection{ID: "identity/mfa",
		Contract: config.UserAnonymization.ConsumerContracts["identity/mfa"], RetentionPolicyVersion: config.UserAnonymization.RetentionPolicyVersion}
	schema := config.Session.Native.Execution.Repository.Schema
	if schema == "" {
		t.Fatal("trusted-device witness requires the original native session schema")
	}
	before := observeReferenceNativeTrustedDeviceOutput(t, ctx, f.pool.Raw(), scope, schema)
	if before.state != "active" || before.version != 1 || !before.material || before.empty || before.marked || before.exactMarker {
		t.Fatal("target must retain its genuine original active trusted-device payload before expansion")
	}
	admin := identity.UserID(admitted.Binding.ActorID)
	targetMFA := observeReferenceNativeTOTPFactorSnapshot(t, ctx, f.pool.Raw(), scope.TenantID, scope.UserID, false)
	adminMFA := observeReferenceNativeTOTPFactorSnapshot(t, ctx, f.pool.Raw(), scope.TenantID, admin, false)
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, true)
	assertReferenceNativeTOTPPending(t, ctx, f.pool.Raw(), scope)

	history, err := (mfapg.UserAnonymizeTrustedDeviceMigrationSource{
		Base: mfapg.TrustedDeviceIssueMigrationSource{Version: 1}, Version: 2, ValidationVersion: 3, IndexVersion: 4,
		WithRevocationHistory: false,
	}).Load(ctx)
	if err != nil || len(history) != 4 {
		t.Fatal("load the exact issuance-only native expansion history", err)
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := backend.ForNamespace("identity_mfa_trusted_device_payload_erasure")
	if err != nil {
		t.Fatal(err)
	}
	// The issuance predecessor is already installed in its original Reference
	// namespace. Only append native expansion/validation/concurrent-index stages;
	// the runner preserves their transaction modes and separate commits.
	runner, err := migrations.NewRunner(migrationCheckPrefix(history[1:]), ledger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("install append-only trusted-device payload disposal after genuine issuance", err)
	}
	var installed bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM pg_catalog.pg_constraint WHERE conrelid='identity_mfa.trusted_devices'::regclass
  AND conname='mfa_trusted_device_payload_shape' AND convalidated)
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_index WHERE indexrelid=to_regclass('identity_mfa.mfa_trusted_device_payload_by_user')
  AND indrelid='identity_mfa.trusted_devices'::regclass AND indisvalid AND indisready)
 AND to_regclass('identity_mfa.trusted_device_revocation_authorities') IS NULL`).Scan(&installed); err != nil || !installed {
		t.Fatal("native disposal did not install all stages independently of optional revocation history", err)
	}
	assertCustody := func(q referenceNativeTOTPQuery, want referenceNativeTrustedDeviceOutputSnapshot) {
		t.Helper()
		if observeReferenceNativeTrustedDeviceOutput(t, ctx, q, scope, schema) != want ||
			observeReferenceNativeTOTPFactorSnapshot(t, ctx, q, scope.TenantID, scope.UserID, false) != targetMFA ||
			observeReferenceNativeTOTPFactorSnapshot(t, ctx, q, scope.TenantID, admin, false) != adminMFA {
			t.Fatal("trusted-device disposal changed original issuance/session receipts, unrelated devices or native MFA custody")
		}
		assertReferenceNativeTOTPPending(t, ctx, q, scope)
	}
	assertHistory := func(held bool) {
		t.Helper()
		if observeReferenceSignupOutputAdmission(t, ctx, f, scope, held) != pending {
			t.Fatal("trusted-device disposal acknowledged MFA or changed the original pending admission")
		}
	}
	begin := func() pgx.Tx {
		t.Helper()
		tx, err := f.pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("borrow native trusted-device disposal transaction", err)
		}
		t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
		return tx
	}
	erase := func(tx pgx.Tx, selected kernel.UserAnonymizeConsumerSelection, page mfapg.UserAnonymizeTrustedDevicePage) (mfapg.UserAnonymizeTrustedDevicePageResult, error) {
		bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		return mfapg.EraseUserAnonymizeTrustedDevicePage(bounded, tx, scope, selected, page)
	}
	assertCustody(f.pool.Raw(), before)
	assertHistory(true)
	for range 2 {
		tx := begin()
		page, err := erase(tx, selection, mfapg.UserAnonymizeTrustedDevicePage{Limit: 1})
		if err != nil || page != (mfapg.UserAnonymizeTrustedDevicePageResult{Held: true}) {
			t.Fatal("held native page did not preserve the original device without cursor progress", err)
		}
		assertCustody(tx, before)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal("commit the held native no-op", err)
		}
		assertHistory(true)
	}
	for _, invalidPage := range []bool{true, false} {
		tx := begin()
		pin, input := selection, mfapg.UserAnonymizeTrustedDevicePage{Limit: 1}
		if invalidPage {
			input.Limit = 0
		} else {
			pin.Contract.Version++
		}
		result, err := erase(tx, pin, input)
		var invalid identity.InvalidInputError
		var conflict identity.ConflictError
		if result != (mfapg.UserAnonymizeTrustedDevicePageResult{}) ||
			(invalidPage && (!errors.As(err, &invalid) || fmt.Sprint(err) != "identity: invalid input")) ||
			(!invalidPage && (!errors.As(err, &conflict) || fmt.Sprint(err) != "identity: conflict")) {
			t.Fatal("native operator error projection disclosed custody or manufactured progress")
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		assertCustody(f.pool.Raw(), before)
		assertHistory(true)
	}

	// This is the existing disposable fixture's independent hold authority,
	// never a permission granted by the erasure owner.
	if tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID)); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the genuinely admitted target's current hold", err)
	}
	pending.holdVersion++
	assertHistory(false)
	want := before
	want.state, want.version = "revoked", before.version+1
	want.material, want.empty, want.marked, want.exactMarker = false, true, true, true
	want.materialDigest = before.emptyMaterialDigest
	wantPage := mfapg.UserAnonymizeTrustedDevicePageResult{NextAfter: before.id, Erased: 1}
	for _, commit := range []bool{false, true} {
		tx := begin()
		page, err := erase(tx, selection, mfapg.UserAnonymizeTrustedDevicePage{Limit: 1})
		if err != nil || page != wantPage {
			t.Fatal("released native page did not stage exact original credential disposal", err)
		}
		assertCustody(tx, want)
		assertCustody(f.pool.Raw(), before)
		if commit {
			err = tx.Commit(ctx)
		} else {
			err = tx.Rollback(ctx)
		}
		if err != nil {
			t.Fatal("finish the caller-owned native disposal transaction", err)
		}
		current := before
		if commit {
			current = want
		}
		assertCustody(f.pool.Raw(), current)
		assertHistory(false)
	}
	for _, after := range []mfa.TrustedDeviceID{"", before.id, before.id} {
		tx := begin()
		page, err := erase(tx, selection, mfapg.UserAnonymizeTrustedDevicePage{After: after, Limit: 1})
		if err != nil || page != (mfapg.UserAnonymizeTrustedDevicePageResult{}) {
			t.Fatal("exact native retry or committed cursor reopened disposed custody", err)
		}
		assertCustody(tx, want)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal("commit drained native retry", err)
		}
		assertHistory(false)
	}
	assertCustody(f.pool.Raw(), want)
}

type referenceNativeTrustedDeviceOutputSnapshot struct {
	id                                                           mfa.TrustedDeviceID
	state                                                        string
	version                                                      uint64
	material, empty, marked, exactMarker                         bool
	materialDigest, emptyMaterialDigest, lineageDigest           string
	originalReceiptDigest, sessionCustodyDigest, unrelatedDigest string
}

func observeReferenceNativeTrustedDeviceOutput(t *testing.T, ctx context.Context, q referenceNativeTOTPQuery,
	scope kernel.UserAnonymizeCascadeScope, schema string,
) referenceNativeTrustedDeviceOutputSnapshot {
	t.Helper()
	var result referenceNativeTrustedDeviceOutputSnapshot
	var version string
	var original, bound bool
	// Hash original credential/authority material and complete retained journals
	// inside PostgreSQL. Only presence, non-secret identities and hashes leave it;
	// the snapshot never copies a token, session record or raw original payload.
	statement := strings.ReplaceAll(`SELECT d.device_id,d.state,d.version::text,
 num_nonnulls(d.digest,d.continuation_scope_digest,d.session_digest,d.session_authority)=4,
 num_nonnulls(d.digest,d.continuation_scope_digest,d.session_digest,d.session_authority)=0,
 to_jsonb(d)->>'payload_erased_cascade_id' IS NOT NULL,
 COALESCE(to_jsonb(d)->>'payload_erased_cascade_id'=$3 AND to_jsonb(d)->>'payload_erased_generation'=$4,false),
 c.state='committed' AND c.terminal_class='committed' AND d.issuing_purpose='identity.mfa.totp-verify' AND NOT k.retired,
 COALESCE(d.session_schema=$5 AND s.user_id=d.user_id AND s.session_id=d.session_id AND s.family_id=d.family_id
  AND i.command_id=d.issuing_command_id AND i.purpose=d.issuing_purpose,false),
 encode(sha256(convert_to(jsonb_build_array(d.digest,d.continuation_scope_digest,d.session_digest,d.session_authority)::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_array(NULL::bytea,NULL::bytea,NULL::bytea,NULL::jsonb)::text,'UTF8')),'hex'),
 encode(sha256(convert_to((to_jsonb(d)-ARRAY['digest','continuation_scope_digest','session_digest','session_authority',
  'state','version','payload_erased_cascade_id','payload_erased_generation'])::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_array(to_jsonb(c),to_jsonb(k))::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_array(to_jsonb(s),to_jsonb(i),to_jsonb(f))::text,'UTF8')),'hex'),
 encode(sha256(convert_to(COALESCE((SELECT jsonb_agg(to_jsonb(o)-ARRAY['payload_erased_cascade_id','payload_erased_generation']
  ORDER BY o.tenant_id,o.user_id,o.device_id) FROM identity_mfa.trusted_devices o
  WHERE o.tenant_id<>d.tenant_id OR o.user_id<>d.user_id),'[]'::jsonb)::text,'UTF8')),'hex')
 FROM identity_mfa.trusted_devices d
 JOIN identity.commands c ON (c.tenant_id,c.purpose,c.command_id)=(d.tenant_id,d.issuing_purpose,d.issuing_command_id)
 JOIN identity.identity_command_id_claims k ON (k.tenant_id,k.purpose,k.command_id)=(c.tenant_id,c.purpose,c.command_id)
 LEFT JOIN @schema@.sessions s ON (s.tenant_id,s.user_id,s.session_id)=(d.tenant_id,d.user_id,d.session_id)
 LEFT JOIN @schema@.session_issuances i ON (i.tenant_id,i.user_id,i.session_id,i.family_id)=(d.tenant_id,d.user_id,d.session_id,d.family_id)
 LEFT JOIN @schema@.families f ON (f.tenant_id,f.user_id,f.family_id)=(d.tenant_id,d.user_id,d.family_id)
 WHERE d.tenant_id=$1 AND d.user_id=$2
 AND 1=(SELECT count(*) FROM identity_mfa.trusted_devices n WHERE n.tenant_id=d.tenant_id AND n.user_id=d.user_id)`,
		"@schema@", pgx.Identifier{schema}.Sanitize())
	err := q.QueryRow(ctx, statement, string(scope.TenantID), string(scope.UserID), string(scope.CascadeID),
		strconv.FormatUint(scope.Generation, 10), schema).Scan(&result.id, &result.state, &version,
		&result.material, &result.empty, &result.marked, &result.exactMarker, &original, &bound,
		&result.materialDigest, &result.emptyMaterialDigest, &result.lineageDigest,
		&result.originalReceiptDigest, &result.sessionCustodyDigest, &result.unrelatedDigest)
	if err != nil || !original || !bound || len(result.materialDigest) != 64 || len(result.emptyMaterialDigest) != 64 ||
		len(result.lineageDigest) != 64 || len(result.originalReceiptDigest) != 64 || len(result.sessionCustodyDigest) != 64 || len(result.unrelatedDigest) != 64 {
		t.Fatal("observe the genuine trusted-device issuance, original receipt and ordinary session custody", err)
	}
	if _, err := identity.ParseCommandID(string(result.id)); err != nil {
		t.Fatal("the genuine trusted-device identity is not canonical")
	}
	result.version, err = strconv.ParseUint(version, 10, 64)
	if err != nil || result.version == 0 {
		t.Fatal("the genuine trusted-device version is malformed")
	}
	return result
}
