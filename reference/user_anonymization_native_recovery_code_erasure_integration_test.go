//go:build integration

package reference_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapostgres "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/jackc/pgx/v5"
)

func TestReferencePostgresUserAnonymizationNativeRecoveryCodeErasure(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeNativeRecoveryCodeErasure: true,
	}, true)
}

type referenceNativeEnrollmentRecoveryOrigin struct {
	query    identity.RecoveryQuery
	caller   authorization.DecisionContext
	original mfa.EnableResult
}

// The producer supplies the scope from its genuine enrollment response and
// authenticated original caller; no password, code or command is manufactured.
func captureReferenceNativeEnrollmentRecovery(t *testing.T, ctx context.Context, features reference.FeatureSet, query identity.RecoveryQuery, caller authorization.DecisionContext) referenceNativeEnrollmentRecoveryOrigin {
	t.Helper()
	if query.OperationID != "identity.mfa.enable" || query.CommandID == "" || query.RecordID == "" ||
		query.UserID == "" || query.ActorID != identity.ActorID(query.UserID) || query.ActorKind != authorization.SubjectUser {
		t.Fatal("original enrollment recovery requires the genuine observed command, factor and authenticated user")
	}
	origin := referenceNativeEnrollmentRecoveryOrigin{query: query, caller: caller.Clone(),
		original: mfa.EnableResult{CommandID: query.CommandID, Outcome: identity.CommitOutcomeCommitted}}
	origin.assertRecovery(t, ctx, features)
	return origin
}

func (o referenceNativeEnrollmentRecoveryOrigin) assertRecovery(t *testing.T, ctx context.Context, features reference.FeatureSet) {
	t.Helper()
	owner, err := features.MFAEnrollment()
	if err != nil {
		t.Fatal("genuine Reference enrollment recovery owner unavailable", err)
	}
	got, err := owner.RecoverEnable(ctx, o.query, o.caller)
	if errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("current result-access authorization denies the original enrollment query; retained storage history is not public recovery proof")
	}
	if err != nil || !reflect.DeepEqual(got, o.original) {
		t.Fatal("proof-free original enrollment recovery lost its exact historical receipt or disclosed enrollment material", err)
	}
}

func proveReferenceNativeRecoveryCodeErasure(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, admitted identity.CommandResult, origin referenceNativeEnrollmentRecoveryOrigin) {
	t.Helper()
	receipt := admitted.UserAnonymize
	if admitted.Outcome != identity.CommitOutcomeCommitted || receipt == nil || !receipt.LegalHold || receipt.Status != identity.RevocationPending ||
		admitted.Binding.UserID == "" || admitted.Binding.ActorID == identity.ActorID(admitted.Binding.UserID) ||
		origin.query.UserID != admitted.Binding.UserID || origin.query.TenantID != admitted.Binding.TenantID {
		t.Fatal("recovery-code erasure requires the genuine held admission and that target's original enrollment scope")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: receipt.CascadeID, Generation: receipt.Generation}
	selection := kernel.UserAnonymizeConsumerSelection{ID: "identity/mfa", Contract: c.UserAnonymization.ConsumerContracts["identity/mfa"],
		RetentionPolicyVersion: c.UserAnonymization.RetentionPolicyVersion}
	admin := identity.UserID(admitted.Binding.ActorID)
	before := observeReferenceNativeRecoverySet(t, ctx, f.pool.Raw(), scope.TenantID, scope.UserID)
	adminBefore := observeReferenceNativeRecoverySet(t, ctx, f.pool.Raw(), scope.TenantID, admin)
	if before.setID != origin.query.RecordID || before.commandID != origin.query.CommandID || before.state != 2 ||
		before.codeCount != 10 || before.codes != before.codeCount || before.present != before.codes ||
		adminBefore.state != 2 || adminBefore.codeCount != 10 || adminBefore.present != adminBefore.codes {
		t.Fatal("genuine target and unrelated administrator lack their own original active recovery sets and digests")
	}
	origin.assertRecovery(t, ctx, features)
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, true)
	assertReferenceNativeTOTPPending(t, ctx, f.pool.Raw(), scope)
	begin := func() pgx.Tx {
		t.Helper()
		tx, err := f.pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("borrow native recovery cleanup transaction", err)
		}
		t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
		return tx
	}
	for range 2 {
		tx := begin()
		page, err := mfapostgres.EraseUserAnonymizeRecoveryPage(ctx, tx, scope, selection, mfapostgres.UserAnonymizeRecoveryPage{})
		if err != nil || page != (mfapostgres.UserAnonymizeRecoveryPageResult{Held: true}) ||
			observeReferenceNativeRecoverySet(t, ctx, tx, scope.TenantID, scope.UserID) != before ||
			observeReferenceNativeRecoverySet(t, ctx, tx, scope.TenantID, admin) != adminBefore {
			t.Fatal("current lawful hold did not preserve the exact original recovery custody", err)
		}
		assertReferenceNativeTOTPPending(t, ctx, tx, scope)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal("commit the held recovery no-op", err)
		}
		origin.assertRecovery(t, ctx, features)
		if observeReferenceSignupOutputAdmission(t, ctx, f, scope, true) != pending {
			t.Fatal("held recovery retry or original receipt recovery changed the immutable admission")
		}
	}

	// This is the established disposable fixture's independent hold authority,
	// not a cleanup grant or a replacement for genuine committed admission.
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the genuine disposable target's current hold", err)
	}
	pending.holdVersion++
	if observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
		t.Fatal("current hold release changed the original pending admission")
	}
	want := before
	want.state, want.present, want.materialDigest = 3, 0, before.emptyMaterialDigest
	want.rowVersion++
	want.authorityVersion++
	wantPage := mfapostgres.UserAnonymizeRecoveryPageResult{Examined: 1, Retired: true, ErasedCodes: uint16(before.codes), NextSetID: before.setID}
	tx := begin()
	page, err := mfapostgres.EraseUserAnonymizeRecoveryPage(ctx, tx, scope, selection, mfapostgres.UserAnonymizeRecoveryPage{})
	if err != nil || page != wantPage || observeReferenceNativeRecoverySet(t, ctx, tx, scope.TenantID, scope.UserID) != want ||
		observeReferenceNativeRecoverySet(t, ctx, tx, scope.TenantID, admin) != adminBefore {
		t.Fatal("released one-set page did not stage exact digest erasure while retaining original lineage", err)
	}
	assertReferenceNativeTOTPPending(t, ctx, tx, scope)
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal("roll back caller-owned recovery erasure", err)
	}
	if observeReferenceNativeRecoverySet(t, ctx, f.pool.Raw(), scope.TenantID, scope.UserID) != before ||
		observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
		t.Fatal("provisional recovery erasure escaped its borrowed transaction's rollback")
	}
	origin.assertRecovery(t, ctx, features)
	tx = begin()
	page, err = mfapostgres.EraseUserAnonymizeRecoveryPage(ctx, tx, scope, selection, mfapostgres.UserAnonymizeRecoveryPage{})
	if err != nil || page != wantPage {
		t.Fatal("released one-set recovery page was not repeatable after rollback", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit only the original target recovery set's digest erasure", err)
	}
	origin.assertRecovery(t, ctx, features)
	for range 2 {
		tx = begin()
		page, err = mfapostgres.EraseUserAnonymizeRecoveryPage(ctx, tx, scope, selection, mfapostgres.UserAnonymizeRecoveryPage{})
		if err != nil || page != (mfapostgres.UserAnonymizeRecoveryPageResult{Examined: 1, NextSetID: before.setID}) ||
			observeReferenceNativeRecoverySet(t, ctx, tx, scope.TenantID, scope.UserID) != want ||
			observeReferenceNativeRecoverySet(t, ctx, tx, scope.TenantID, admin) != adminBefore {
			t.Fatal("exact recovery replay changed retained code/set history, unrelated custody or authority twice", err)
		}
		assertReferenceNativeTOTPPending(t, ctx, tx, scope)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal("commit the already-erased recovery page", err)
		}
		origin.assertRecovery(t, ctx, features)
	}
	tx = begin()
	page, err = mfapostgres.EraseUserAnonymizeRecoveryPage(ctx, tx, scope, selection, mfapostgres.UserAnonymizeRecoveryPage{AfterSetID: before.setID})
	if err != nil || page != (mfapostgres.UserAnonymizeRecoveryPageResult{}) {
		t.Fatal("the exact one-set recovery cursor did not drain", err)
	}
	assertReferenceNativeTOTPPending(t, ctx, tx, scope)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit the drained recovery page", err)
	}
	if observeReferenceNativeRecoverySet(t, ctx, f.pool.Raw(), scope.TenantID, scope.UserID) != want ||
		observeReferenceNativeRecoverySet(t, ctx, f.pool.Raw(), scope.TenantID, admin) != adminBefore ||
		observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
		t.Fatal("recovery-only erasure changed original custody or acknowledged the pending account cascade")
	}
	origin.assertRecovery(t, ctx, features)
}

type referenceNativeRecoverySetSnapshot struct {
	setID                                    string
	commandID                                identity.CommandID
	retainedDigest, materialDigest           string
	emptyMaterialDigest                      string
	rowVersion, authorityVersion             uint64
	state, codeCount, codes, present, burned int
}

func observeReferenceNativeRecoverySet(t *testing.T, ctx context.Context, q referenceNativeTOTPQuery, tenant identity.TenantID, user identity.UserID) referenceNativeRecoverySetSnapshot {
	t.Helper()
	var result referenceNativeRecoverySetSnapshot
	var original bool
	// Compare actual digests and immutable burn/creation history inside the
	// database. Neither recovery-code digests nor encrypted output are returned.
	err := q.QueryRow(ctx, `SELECT s.set_id,
 translate(rtrim(encode(s.created_command_id,'base64'),'='),'+/','-_'),
 s.row_version::bigint,a.version::bigint,s.state,s.code_count,
 (SELECT count(*) FROM identity_mfa.recovery_codes c WHERE c.tenant_id=s.tenant_id AND c.set_id=s.set_id),
 (SELECT count(*) FROM identity_mfa.recovery_codes c WHERE c.tenant_id=s.tenant_id AND c.set_id=s.set_id AND c.digest IS NOT NULL),
 (SELECT count(*) FROM identity_mfa.recovery_codes c WHERE c.tenant_id=s.tenant_id AND c.set_id=s.set_id AND c.consumed_at IS NOT NULL),
 s.created_purpose='identity.mfa.enable' AND s.factor_id=s.set_id AND c.state='committed' AND c.terminal_class='committed',
 encode(sha256(convert_to(jsonb_build_object(
 'set',to_jsonb(s)-ARRAY['state','row_version'],
 'codes',(SELECT jsonb_agg(to_jsonb(k)-'digest' ORDER BY k.code_index) FROM identity_mfa.recovery_codes k
  WHERE k.tenant_id=s.tenant_id AND k.set_id=s.set_id),
 'factor',to_jsonb(t),'authority',to_jsonb(a)-'version','enrollment',to_jsonb(c)
 )::text,'UTF8')),'hex'),
 (SELECT encode(sha256(convert_to(jsonb_agg(k.digest ORDER BY k.code_index)::text,'UTF8')),'hex')
  FROM identity_mfa.recovery_codes k WHERE k.tenant_id=s.tenant_id AND k.set_id=s.set_id),
 (SELECT encode(sha256(convert_to(jsonb_agg(NULL::bytea ORDER BY k.code_index)::text,'UTF8')),'hex')
  FROM identity_mfa.recovery_codes k WHERE k.tenant_id=s.tenant_id AND k.set_id=s.set_id)
 FROM identity_mfa.recovery_sets s JOIN identity_mfa.factor_authorities a USING(tenant_id,user_id)
 JOIN identity_mfa.totp_factors t ON (t.tenant_id,t.user_id,t.factor_id)=(s.tenant_id,s.user_id,s.factor_id)
 JOIN identity.commands c ON (c.tenant_id,c.purpose,c.command_id)=(s.tenant_id,s.created_purpose,s.created_command_id)
 WHERE s.tenant_id=$1 AND s.user_id=$2
 AND 1=(SELECT count(*) FROM identity_mfa.recovery_sets x WHERE x.tenant_id=s.tenant_id AND x.user_id=s.user_id)`,
		string(tenant), string(user)).Scan(&result.setID, &result.commandID, &result.rowVersion, &result.authorityVersion,
		&result.state, &result.codeCount, &result.codes, &result.present, &result.burned, &original,
		&result.retainedDigest, &result.materialDigest, &result.emptyMaterialDigest)
	if err != nil || !original || len(result.retainedDigest) != 64 || len(result.materialDigest) != 64 || len(result.emptyMaterialDigest) != 64 {
		t.Fatal("genuine enrollment lost its original recovery set, committed command or retained code custody", err)
	}
	return result
}
