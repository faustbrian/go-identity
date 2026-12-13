//go:build integration

package mfapostgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"sort"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// Continuations and their distinct original journals are canonical synthetic
// native storage fixtures, not a public authentication ceremony. The actual
// kernel Request creates the anonymization receipt, cascade and frozen consumer
// admission. Password/passkey and audit/outbox adapters are the trusted fixture
// collaborators from the OTP public-admission test, not production providers.
func TestUserAnonymizeContinuationScopePublicAdmission(t *testing.T) {
	base := ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}
	f := newSSOOIDCJITFactorMigrationFixture(t, base)
	user, signup := f.prepare(t, "identity.password.signup")
	ids := []mfa.ContinuationID{
		insertContinuationScopeAdmissionOriginal(t, f, user, signup, true),
		insertContinuationScopeAdmissionOriginal(t, f, user, signup, false),
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	other, otherSignup := f.prepare(t, "identity.password.signup")
	foreign := insertContinuationScopeAdmissionOriginal(t, f, other, otherSignup, true)
	scope, selection, receipt, commandID := prepareContinuationScopeErasureAdmission(t, f, user)
	page := UserAnonymizeContinuationScopePage{Limit: 1}

	begin := func() pgx.Tx {
		t.Helper()
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
		return tx
	}
	snapshot := func(tx pgx.Tx, material bool) string {
		t.Helper()
		var value string
		if err := tx.QueryRow(f.ctx, continuationScopeAdmissionSnapshotSQL, material).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	foreignSnapshot := func(tx pgx.Tx) string {
		t.Helper()
		var value string
		if err := tx.QueryRow(f.ctx, `SELECT to_jsonb(c)::text FROM identity_mfa.continuations c
 WHERE tenant_id='tenant-a' AND continuation_id=$1`, string(foreign)).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}

	tx := begin()
	before := snapshot(tx, true)
	locked, err := kernel.LockUserAnonymizeConsumerAdmission(f.ctx, tx, scope, selection)
	if err != nil || !locked.Held || locked.HoldVersion != 9 || locked.CommandID != commandID ||
		locked.UserVersion != receipt.UserVersion || locked.PrivacyEpoch != receipt.PrivacyEpoch || locked.EventID == "" {
		t.Fatal("consumer did not lock the real committed original and current hold", err)
	}
	held, err := EraseUserAnonymizeContinuationScopePage(f.ctx, tx, scope, selection, page)
	if err != nil || held != (UserAnonymizeContinuationScopePageResult{Held: true}) || snapshot(tx, true) != before {
		t.Fatal("held public page required cleanup schema, disclosed progress or changed native history", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}

	// This explicit fixture-only release is not a public legal-hold ceremony.
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=10
 WHERE tenant_id='tenant-a' AND user_id=$1 AND legal_hold AND legal_hold_version=9`, user); err != nil {
		t.Fatal(err)
	}
	tx = begin()
	before = snapshot(tx, true)
	missing, err := EraseUserAnonymizeContinuationScopePage(f.ctx, tx, scope, selection, page)
	if !errors.Is(err, identity.UnavailableError{}) || missing != (UserAnonymizeContinuationScopePageResult{}) || snapshot(tx, true) != before {
		t.Fatal("released public page silently accepted absent optional cleanup schema", err)
	}
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}

	history, err := (UserAnonymizeContinuationScopeMigrationSource{Base: base, Version: 3, IndexVersion: 4}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history[2:] {
		f.apply(t, migration)
	}

	for _, variant := range []struct {
		name string
		edit func(*kernel.UserAnonymizeCascadeScope, *kernel.UserAnonymizeConsumerSelection)
	}{
		{"foreign subject", func(s *kernel.UserAnonymizeCascadeScope, _ *kernel.UserAnonymizeConsumerSelection) {
			s.UserID = identity.UserID(other)
		}},
		{"different frozen contract", func(_ *kernel.UserAnonymizeCascadeScope, s *kernel.UserAnonymizeConsumerSelection) {
			s.Contract.Fingerprint[0] ^= 0x80
		}},
	} {
		t.Run(variant.name, func(t *testing.T) {
			tx := begin()
			before := snapshot(tx, true)
			selected, pinned := scope, selection
			variant.edit(&selected, &pinned)
			got, err := EraseUserAnonymizeContinuationScopePage(f.ctx, tx, selected, pinned, page)
			if err == nil || got != (UserAnonymizeContinuationScopePageResult{}) || snapshot(tx, true) != before {
				t.Fatal("public page admitted unrelated scope or consumer contract", err)
			}
			if err := tx.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
		})
	}

	tx = begin()
	before, retained, foreignBefore := snapshot(tx, true), snapshot(tx, false), foreignSnapshot(tx)
	wantFirst := UserAnonymizeContinuationScopePageResult{NextAfter: ids[0], More: true, Erased: 1}
	first, err := EraseUserAnonymizeContinuationScopePage(f.ctx, tx, scope, selection, page)
	if err != nil || first != wantFirst || snapshot(tx, false) != retained || foreignSnapshot(tx) != foreignBefore {
		t.Fatal("public page did not erase exactly one target while retaining native history", err)
	}
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}

	tx = begin()
	if snapshot(tx, true) != before {
		t.Fatal("provisional public cleanup escaped caller rollback")
	}
	locked, err = kernel.LockUserAnonymizeConsumerAdmission(f.ctx, tx, scope, selection)
	if err != nil || locked.Held || locked.HoldVersion != 10 || locked.CommandID != commandID {
		t.Fatal("restarted consumer lost the original admission or current released hold", err)
	}
	first, err = EraseUserAnonymizeContinuationScopePage(f.ctx, tx, scope, selection, page)
	if err != nil || first != wantFirst {
		t.Fatal("restarted page did not recover rolled-back material", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}

	// Use a fresh transaction after the first commit and resume from its confirmed
	// cursor; no in-memory service state or whole-MFA acknowledgement is involved.
	tx = begin()
	second, err := EraseUserAnonymizeContinuationScopePage(f.ctx, tx, scope, selection,
		UserAnonymizeContinuationScopePage{After: first.NextAfter, Limit: 1})
	if err != nil || second != (UserAnonymizeContinuationScopePageResult{NextAfter: ids[1], Erased: 1}) ||
		snapshot(tx, false) != retained || foreignSnapshot(tx) != foreignBefore {
		t.Fatal("resumed target cleanup changed retained state, attempts, effects or foreign material", err)
	}
	var disposed int
	if err := tx.QueryRow(f.ctx, `SELECT count(*) FROM identity_mfa.continuations
 WHERE tenant_id=$1 AND user_id=$2 AND original_scope IS NULL AND scope_erased_cascade_id=$3
 AND scope_erased_generation=$4::text::numeric AND scope_erased_primary_digest IS NULL`,
		string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), "1").Scan(&disposed); err != nil || disposed != len(ids) {
		t.Fatal("cleanup did not retain the exact cascade marker on every target original", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}

	// Treat the last commit acknowledgement as lost and restart from the empty
	// cursor. Durable absence reconciles without restoring bytes or minting work.
	tx = begin()
	before = snapshot(tx, true)
	retried, err := EraseUserAnonymizeContinuationScopePage(f.ctx, tx, scope, selection, page)
	if err != nil || retried != (UserAnonymizeContinuationScopePageResult{}) || snapshot(tx, true) != before ||
		snapshot(tx, false) != retained || foreignSnapshot(tx) != foreignBefore {
		t.Fatal("public re-entry did not reconcile durable absence without acknowledgement or effects", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
}

func insertContinuationScopeAdmissionOriginal(t *testing.T, f *ssoOIDCJITFactorMigrationFixture, user string, signup []byte, challenged bool) mfa.ContinuationID {
	t.Helper()
	parent := insertUserAnonymizeTOTPVerificationJournal(t, f, "identity.magic-link.consume")
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	spec, err := continuationFixture(t).Bindings()
	if err != nil {
		t.Fatal(err)
	}
	spec.ID, spec.TenantID, spec.SubjectID = mfa.ContinuationID(id), "tenant-a", identity.SubjectID(user)
	spec.SourcePreAuthID = identity.PreAuthTransactionID(base64.RawURLEncoding.EncodeToString(parent))
	original, err := mfa.NewPartialAuthContinuation(spec)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := encodeContinuationScope(original)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	digest, err := original.ScopeDigest()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.factor_authorities
 (tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 VALUES('tenant-a',$1,7,0,$2,'identity.password.signup') ON CONFLICT(tenant_id,user_id) DO NOTHING`, user, signup); err != nil {
		t.Fatal(err)
	}
	state, version, remaining := int16(mfa.Pending), int64(1), int32(3)
	if challenged {
		state, version, remaining = int16(mfa.Challenged), 2, 2
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.continuations
 (tenant_id,user_id,continuation_id,source_preauth_id,origin_command_id,origin_purpose,origin_fingerprint,
 origin_generation,scope_digest,original_scope,state,version,max_attempts,attempts_remaining,issued_at,expires_at)
 VALUES('tenant-a',$1,$2,$3,$4,'identity.magic-link.consume',decode(repeat('01',32),'hex'),1,$5,$6,$7,$8,3,$9,$10,$11)`,
		user, string(spec.ID), string(spec.SourcePreAuthID), parent, digest[:], wire, state, version, remaining, spec.IssuedAt, spec.ExpiresAt); err != nil {
		t.Fatal("seed canonical retained continuation and its original attempt budget", err)
	}
	return spec.ID
}

func prepareContinuationScopeErasureAdmission(t *testing.T, f *ssoOIDCJITFactorMigrationFixture, user string) (kernel.UserAnonymizeCascadeScope, kernel.UserAnonymizeConsumerSelection, identity.UserAnonymizeReceipt, identity.CommandID) {
	t.Helper()
	accounts := kernel.AccountMigrationSource{Base: kernel.CredentialMigrationSource{
		Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 11}, Version: 12}
	prepared := kernel.AdmissionPreparationMigrationSource{Base: kernel.PreparationMigrationSource{Base: accounts, Version: 13}, Version: 14}
	privacy := kernel.PrivacyExportMigrationSource{Base: prepared, Version: 15}
	fence := kernel.UserAnonymizeFenceMigrationSource{Base: privacy, Version: 16, ValidationVersion: 17}
	cascade := kernel.UserAnonymizeCascadeMigrationSource{Base: fence, Version: 18}
	history, err := (kernel.DirectoryAuthorityMigrationSource{Base: cascade, Version: 19,
		GlobalAuthorityID: "deployment", TenantIDs: []identity.TenantID{"tenant-a"}}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if migration.Version() > 14 {
			f.apply(t, migration)
		}
	}
	authorizationSchema, err := authority.AuthoritySchemaMigration(20)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, authorizationSchema.Up+`
INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a','anonymize-admin','active',1);
INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled)
 VALUES('tenant-a','anonymize-admin','original-password',1,'identity/password',1,true);
INSERT INTO authorization_subject_authorities(tenant_id,policy_namespace,subject_id,version)
 VALUES('tenant-a','identity-self','anonymize-admin',1);
CREATE TABLE public.otp_erasure_password(consumed boolean NOT NULL);
INSERT INTO public.otp_erasure_password VALUES(false);
CREATE TABLE public.otp_erasure_passkey(version integer NOT NULL);
INSERT INTO public.otp_erasure_passkey VALUES(1);
CREATE TABLE public.otp_erasure_audits(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE);
CREATE TABLE public.otp_erasure_events(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE,
 cascade_id text NOT NULL,generation numeric NOT NULL);`); err != nil {
		t.Fatal("install shared trusted fixture collaborators and native caller authority", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET version=3,authority_version=5,privacy_epoch=7,
 legal_hold=true,legal_hold_version=9 WHERE tenant_id='tenant-a' AND user_id=$1`, user); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO authorization_subject_authorities(tenant_id,policy_namespace,subject_id,version)
 VALUES('tenant-a','identity-self',$1,6)`, user); err != nil {
		t.Fatal(err)
	}
	contracts := make(map[string]kernel.StatusConsumerContract)
	for i, owner := range identity.UserAnonymizeConsumers() {
		contracts[owner] = kernel.StatusConsumerContract{Version: uint32(i) + 1, Fingerprint: sha256.Sum256([]byte(owner))}
	}
	manifest, err := kernel.UserAnonymizeConsumerManifestDigest(contracts)
	if err != nil {
		t.Fatal(err)
	}
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	spec := identity.UserAnonymizeCommandSpec{Binding: identity.CommandBinding{
		CommandID: commandID, TenantID: "tenant-a", UserID: identity.UserID(user), ActorID: "anonymize-admin",
		ActorKind: authorization.SubjectUser, OperationID: identity.UserAnonymizeOperation, SchemaID: identity.UserAnonymizeSchema,
		SchemaVersion: 1, PolicyID: "privacy-policy", PolicyVersion: 3, CorrelationID: "continuation-scope-erasure"},
		ExpectedUserVersion: 3, ExpectedAuthorityVersion: 5, ExpectedPrivacyEpoch: 7, ExpectedLegalHoldVersion: 9,
		RetentionPolicyVersion: 11, Reason: "retention-expired", ConsumerManifestSHA256: manifest}
	command, err := identity.NewUserAnonymizeCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	repository, err := kernel.NewRepository(f.pool, kernel.Config{MaximumDuration: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{repository, &otpErasureAdmissionAudit{}, &otpErasureAdmissionLifecycle{}})
	if err != nil {
		t.Fatal(err)
	}
	policy := &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 3, Authorization: otpErasureAdmissionPolicy{}}
	coordinator, err := kernel.NewCoordinator(f.pool, registry, kernel.CoordinatorConfig{
		MaximumDuration: 2 * time.Second, LeaseDuration: 5 * time.Second, CurrentFingerprintKeyVersion: 1,
		RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, AdmissionPolicy: policy, QueryPolicy: policy})
	if err != nil {
		t.Fatal(err)
	}
	proof := &otpErasureAdmissionPassword{deadline: time.Now().UTC().Add(time.Minute)}
	service, err := kernel.NewUserAnonymizeService(coordinator, repository, kernel.UserAnonymizeServiceConfig[struct{}]{
		RetentionPolicyVersion: 11, MaximumCascadeDuration: time.Hour, ConsumerContracts: contracts,
		PreparePassword: func(context.Context, identity.Command, struct{}) (kernel.UserAnonymizePasswordAdmission, error) {
			return proof, nil
		},
		AdvanceFactor: func(ctx context.Context, work kernel.UserAnonymizeAuthorityWork) error {
			bound, err := work.TargetFor("identity/mfa")
			if err != nil || bound != spec {
				return identity.UnavailableError{}
			}
			count, err := work.Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1
 WHERE tenant_id=$1 AND user_id=$2 AND version=7`, string(bound.Binding.TenantID), string(bound.Binding.UserID))
			if err != nil || count != 1 {
				return identity.UnavailableError{}
			}
			return nil
		},
		AdvancePasskey: func(ctx context.Context, work kernel.UserAnonymizeAuthorityWork) error {
			bound, err := work.TargetFor("passkey")
			if err != nil || bound != spec {
				return identity.UnavailableError{}
			}
			count, err := work.Exec(ctx, `UPDATE public.otp_erasure_passkey SET version=2 WHERE version=1`)
			if err != nil || count != 1 {
				return identity.UnavailableError{}
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.Request(f.ctx, command, struct{}{})
	if err != nil || result.Validate() != nil || result.Outcome != identity.CommitOutcomeCommitted || result.UserAnonymize == nil {
		t.Fatal("actual native Request did not commit the original consumer admission", err)
	}
	receipt := *result.UserAnonymize
	if !receipt.LegalHold || receipt.LegalHoldVersion != 9 || receipt.Generation != 1 || receipt.UserVersion != 4 ||
		receipt.AuthorityVersion != 6 || receipt.PrivacyEpoch != 8 || receipt.ConsumerManifestSHA256 != manifest || proof.consumed != 1 {
		t.Fatal("native Request did not retain the exact held authority, manifest or consumed proof")
	}
	return kernel.UserAnonymizeCascadeScope{TenantID: "tenant-a", UserID: identity.UserID(user), CascadeID: receipt.CascadeID, Generation: receipt.Generation},
		kernel.UserAnonymizeConsumerSelection{ID: "identity/mfa", Contract: contracts["identity/mfa"], RetentionPolicyVersion: 11}, receipt, commandID
}

const continuationScopeAdmissionSnapshotSQL = `SELECT jsonb_build_object(
 'continuations',(SELECT jsonb_agg(CASE WHEN $1::boolean THEN to_jsonb(c)
   ELSE to_jsonb(c)-ARRAY['original_scope','scope_erased_cascade_id','scope_erased_generation','scope_erased_primary_digest'] END
   ORDER BY tenant_id,continuation_id) FROM identity_mfa.continuations c),
 'factor_authority',(SELECT jsonb_agg(to_jsonb(a) ORDER BY tenant_id,user_id) FROM identity_mfa.factor_authorities a),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'commands',(SELECT jsonb_agg(to_jsonb(j) ORDER BY tenant_id,purpose,command_id) FROM identity.commands j),
 'claims',(SELECT jsonb_agg(to_jsonb(c) ORDER BY command_id) FROM identity.identity_command_id_claims c),
 'cascades',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,cascade_id,generation) FROM identity.user_anonymize_cascades c),
 'consumers',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,cascade_id,generation,ordinal) FROM identity.user_anonymize_consumers c),
 'authorization',(SELECT jsonb_agg(to_jsonb(a) ORDER BY tenant_id,policy_namespace,subject_id) FROM authorization_subject_authorities a),
 'password',(SELECT jsonb_agg(to_jsonb(p)) FROM public.otp_erasure_password p),
 'passkey',(SELECT jsonb_agg(to_jsonb(p)) FROM public.otp_erasure_passkey p),
 'audits',(SELECT jsonb_agg(to_jsonb(a) ORDER BY event_id) FROM public.otp_erasure_audits a),
 'events',(SELECT jsonb_agg(to_jsonb(e) ORDER BY event_id) FROM public.otp_erasure_events e)
)::text`
