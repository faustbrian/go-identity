//go:build integration

package reference_test

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
	mfapostgres "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/jackc/pgx/v5"
)

func TestReferencePostgresUserAnonymizationNativeTOTPFactorErasure(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		activeStepUp: true, factorManagement: true,
		userAnonymization: true, anonymizeNativeTOTPFactorErasure: true,
	}, true)
}

func proveReferenceNativeTOTPFactorErasure(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, admitted identity.CommandResult) {
	t.Helper()
	receipt := admitted.UserAnonymize
	if admitted.Outcome != identity.CommitOutcomeCommitted || receipt == nil || !receipt.LegalHold || receipt.Status != identity.RevocationPending ||
		admitted.Binding.UserID == "" || admitted.Binding.ActorID == identity.ActorID(admitted.Binding.UserID) {
		t.Fatal("native TOTP erasure requires the genuine held admission for a distinct enrolled target")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: receipt.CascadeID, Generation: receipt.Generation}
	selection := kernel.UserAnonymizeConsumerSelection{ID: "identity/mfa", Contract: c.UserAnonymization.ConsumerContracts["identity/mfa"],
		RetentionPolicyVersion: c.UserAnonymization.RetentionPolicyVersion}
	admin := identity.UserID(admitted.Binding.ActorID)
	before := observeReferenceNativeTOTPFactor(t, ctx, f.pool.Raw(), scope.TenantID, scope.UserID)
	adminBefore := observeReferenceNativeTOTPFactor(t, ctx, f.pool.Raw(), scope.TenantID, admin)
	if before.state != 2 || !before.secret || !before.replay || before.activeFactors != 1 ||
		adminBefore.state != 2 || !adminBefore.secret || !adminBefore.replay || adminBefore.activeFactors != 1 {
		t.Fatal("the genuine target and unrelated administrator must retain their original activated TOTP factors")
	}
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, true)
	assertReferenceNativeTOTPPending(t, ctx, f.pool.Raw(), scope)
	begin := func() pgx.Tx {
		t.Helper()
		tx, err := f.pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("borrow native TOTP cleanup transaction", err)
		}
		t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
		return tx
	}
	for range 2 {
		tx := begin()
		page, err := mfapostgres.EraseUserAnonymizeTOTPFactorPage(ctx, tx, scope, selection, mfapostgres.UserAnonymizeTOTPFactorPage{Limit: 1})
		if err != nil || page != (mfapostgres.UserAnonymizeTOTPFactorPageResult{Held: true}) ||
			observeReferenceNativeTOTPFactor(t, ctx, tx, scope.TenantID, scope.UserID) != before ||
			observeReferenceNativeTOTPFactor(t, ctx, tx, scope.TenantID, admin) != adminBefore {
			t.Fatal("the current lawful hold did not inhibit exactly the native TOTP partition", err)
		}
		assertReferenceNativeTOTPPending(t, ctx, tx, scope)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal("commit the held no-op", err)
		}
		if observeReferenceSignupOutputAdmission(t, ctx, f, scope, true) != pending {
			t.Fatal("held native TOTP retries changed the original immutable admission")
		}
	}

	// This is the existing disposable Reference fixture's independent hold
	// authority, not a cleanup-owner API or an invented anonymization admission.
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the genuine disposable target's current hold", err)
	}
	pending.holdVersion++
	if observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
		t.Fatal("current hold release changed the original held admission")
	}

	want := before
	want.state, want.secret, want.replay, want.label = 3, false, false, false
	want.materialDigest = before.emptyMaterialDigest
	want.rowVersion++
	want.authorityVersion++
	want.activeFactors--
	wantPage := mfapostgres.UserAnonymizeTOTPFactorPageResult{Examined: 1, Erased: 1, NextFactorID: before.factorID}
	tx := begin()
	page, err := mfapostgres.EraseUserAnonymizeTOTPFactorPage(ctx, tx, scope, selection, mfapostgres.UserAnonymizeTOTPFactorPage{Limit: 1})
	if err != nil || page != wantPage || observeReferenceNativeTOTPFactor(t, ctx, tx, scope.TenantID, scope.UserID) != want ||
		observeReferenceNativeTOTPFactor(t, ctx, tx, scope.TenantID, admin) != adminBefore {
		t.Fatal("released bounded native page did not stage exactly the target factor's erasure and revocation", err)
	}
	assertReferenceNativeTOTPPending(t, ctx, tx, scope)
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal("roll back caller-owned TOTP erasure", err)
	}
	if observeReferenceNativeTOTPFactor(t, ctx, f.pool.Raw(), scope.TenantID, scope.UserID) != before ||
		observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
		t.Fatal("provisional TOTP erasure escaped its borrowed transaction's rollback")
	}

	tx = begin()
	page, err = mfapostgres.EraseUserAnonymizeTOTPFactorPage(ctx, tx, scope, selection, mfapostgres.UserAnonymizeTOTPFactorPage{Limit: 1})
	if err != nil || page != wantPage {
		t.Fatal("released native page was not repeatable after caller rollback", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit exactly the native TOTP partition", err)
	}
	for range 2 {
		tx = begin()
		page, err = mfapostgres.EraseUserAnonymizeTOTPFactorPage(ctx, tx, scope, selection, mfapostgres.UserAnonymizeTOTPFactorPage{Limit: 1})
		if err != nil || page != (mfapostgres.UserAnonymizeTOTPFactorPageResult{Examined: 1, NextFactorID: before.factorID}) ||
			observeReferenceNativeTOTPFactor(t, ctx, tx, scope.TenantID, scope.UserID) != want ||
			observeReferenceNativeTOTPFactor(t, ctx, tx, scope.TenantID, admin) != adminBefore {
			t.Fatal("native TOTP replay changed retained history, unrelated material or factor authority twice", err)
		}
		assertReferenceNativeTOTPPending(t, ctx, tx, scope)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal("commit the already-erased native page", err)
		}
	}
	tx = begin()
	page, err = mfapostgres.EraseUserAnonymizeTOTPFactorPage(ctx, tx, scope, selection,
		mfapostgres.UserAnonymizeTOTPFactorPage{AfterFactorID: before.factorID, Limit: 1})
	if err != nil || page != (mfapostgres.UserAnonymizeTOTPFactorPageResult{}) {
		t.Fatal("the exact bounded native cursor did not drain", err)
	}
	assertReferenceNativeTOTPPending(t, ctx, tx, scope)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit the drained native page", err)
	}
	if observeReferenceNativeTOTPFactor(t, ctx, f.pool.Raw(), scope.TenantID, scope.UserID) != want ||
		observeReferenceNativeTOTPFactor(t, ctx, f.pool.Raw(), scope.TenantID, admin) != adminBefore ||
		observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
		t.Fatal("native TOTP-only erasure changed unrelated custody or the original pending admission")
	}
}

type referenceNativeTOTPQuery interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

type referenceNativeTOTPFactorSnapshot struct {
	factorID, retainedDigest, otherMFADigest string
	materialDigest, emptyMaterialDigest      string
	state, activeFactors                     int
	rowVersion, authorityVersion             uint64
	secret, replay, label                    bool
}

func observeReferenceNativeTOTPFactor(t *testing.T, ctx context.Context, q referenceNativeTOTPQuery, tenant identity.TenantID, user identity.UserID) referenceNativeTOTPFactorSnapshot {
	t.Helper()
	return observeReferenceNativeTOTPFactorSnapshot(t, ctx, q, tenant, user, true)
}

func observeReferenceNativeTOTPFactorSnapshot(t *testing.T, ctx context.Context, q referenceNativeTOTPQuery, tenant identity.TenantID, user identity.UserID, requirePresentationMetadata bool) referenceNativeTOTPFactorSnapshot {
	t.Helper()
	var result referenceNativeTOTPFactorSnapshot
	var originals, activated, hasLabel bool
	// Digest original ciphertext and recovery custody in PostgreSQL; only
	// presence, exact retained identity and non-secret comparison hashes leave it.
	// The OTP erasure fixture uses a real TOTP administrator without selecting
	// TOTP management; the TOTP erasure fixture still requires its label column.
	err := q.QueryRow(ctx, `SELECT t.factor_id,t.state,t.row_version::bigint,
 a.version::bigint,a.active_factors,t.encrypted_secret IS NOT NULL,t.last_step IS NOT NULL,
 COALESCE(to_jsonb(t)->>'label','')<>'',to_jsonb(t) ? 'label',
 t.confirmed_at IS NOT NULL AND t.reveal_consumed,
 c.state='committed' AND c.terminal_class='committed' AND c.purpose='identity.mfa.enable',
 encode(sha256(convert_to(jsonb_build_array(t.encrypted_secret,t.last_step,COALESCE(to_jsonb(t)->>'label',''))::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_array(NULL::bytea,NULL::numeric,''::text)::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_object(
 'factor',to_jsonb(t)-ARRAY['state','row_version','encrypted_secret','last_step','label'],
 'authority',to_jsonb(a)-ARRAY['version','active_factors'],
 'enrollment',to_jsonb(c),
 'registration',(SELECT jsonb_agg(to_jsonb(b) ORDER BY b.command_id) FROM identity.registration_bindings b
  WHERE b.tenant_id=t.tenant_id AND b.user_id=t.user_id)
 )::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_object(
 'recovery_sets',(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM identity_mfa.recovery_sets r
  WHERE r.tenant_id=t.tenant_id AND r.user_id=t.user_id),
 'recovery_codes',(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM identity_mfa.recovery_codes r
  JOIN identity_mfa.recovery_sets s USING(tenant_id,set_id) WHERE s.tenant_id=t.tenant_id AND s.user_id=t.user_id),
 'continuations',(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM identity_mfa.continuations r
  WHERE r.tenant_id=t.tenant_id AND r.user_id=t.user_id)
 )::text,'UTF8')),'hex')
 FROM identity_mfa.totp_factors t JOIN identity_mfa.factor_authorities a USING(tenant_id,user_id)
 JOIN identity.commands c ON (c.tenant_id,c.purpose,c.command_id)=(t.tenant_id,t.created_purpose,t.created_command_id)
 WHERE t.tenant_id=$1 AND t.user_id=$2
 AND 1=(SELECT count(*) FROM identity_mfa.totp_factors x WHERE x.tenant_id=t.tenant_id AND x.user_id=t.user_id)`,
		string(tenant), string(user)).Scan(&result.factorID, &result.state, &result.rowVersion,
		&result.authorityVersion, &result.activeFactors, &result.secret, &result.replay, &result.label,
		&hasLabel, &activated, &originals, &result.materialDigest, &result.emptyMaterialDigest, &result.retainedDigest, &result.otherMFADigest)
	if err != nil || !activated || !originals || (requirePresentationMetadata && !hasLabel) || len(result.materialDigest) != 64 || len(result.emptyMaterialDigest) != 64 ||
		len(result.retainedDigest) != 64 || len(result.otherMFADigest) != 64 {
		t.Fatal("genuine native enrollment lost original committed activation, identity or retained custody", err)
	}
	return result
}

func assertReferenceNativeTOTPPending(t *testing.T, ctx context.Context, q referenceNativeTOTPQuery, scope kernel.UserAnonymizeCascadeScope) {
	t.Helper()
	var pending bool
	// The mandatory authorization owner composes the owner-application chain,
	// but TOTP-only erasure applies nothing for identity/mfa.
	err := q.QueryRow(ctx, `SELECT a.state='pending' AND
 NOT EXISTS(SELECT 1 FROM identity.user_anonymize_consumer_applications x
  WHERE (x.tenant_id,x.cascade_id,x.generation)=(a.tenant_id,a.cascade_id,a.generation) AND x.consumer_id='identity/mfa') AND
 EXISTS(SELECT 1 FROM identity.user_anonymize_consumers p
  WHERE (p.tenant_id,p.cascade_id,p.generation)=(a.tenant_id,a.cascade_id,a.generation)
  AND p.consumer_id='identity/mfa')
 FROM identity.user_anonymize_cascades a WHERE a.tenant_id=$1 AND a.user_id=$2 AND a.cascade_id=$3
 AND a.generation=$4`, string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), int64(scope.Generation)).Scan(&pending)
	if err != nil || !pending {
		t.Fatal("TOTP-only material erasure acknowledged MFA or completed the original pending cascade", err)
	}
}
