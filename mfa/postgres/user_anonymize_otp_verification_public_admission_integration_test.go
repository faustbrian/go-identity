//go:build integration

package mfapostgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// The password/passkey markers and audit/outbox sinks are trusted fixture
// adapters, as in the kernel's native admission test. The actual kernel service
// and coordinator create the original cascade, journal, manifest and barriers;
// no committed anonymization rows are planted. OTP originals use the existing
// independently signed synthetic native tuples. The package-local OTP service
// below contains only frozen verification keys for its public erasure method:
// this is not an OTP constructor, fresh OTP ceremony or Reference-profile proof.
type otpErasureAdmissionPassword struct {
	deadline time.Time
	consumed int
}

func (*otpErasureAdmissionPassword) CustodyDigest() ([32]byte, error) {
	return [32]byte{31}, nil
}

func (p *otpErasureAdmissionPassword) Deadline() (time.Time, error) {
	return p.deadline, nil
}

func (p *otpErasureAdmissionPassword) ConsumeUserAnonymizePassword(ctx context.Context, w kernel.UserAnonymizePasswordWork) error {
	spec, digest, err := w.Intent()
	if err != nil || digest != ([32]byte{31}) {
		return identity.UnavailableError{}
	}
	directory := kernel.DirectoryAuthorityAdmission{Query: kernel.DirectoryAuthorityQuery{
		GlobalAuthorityID: "deployment", TenantID: spec.Binding.TenantID}, GlobalVersion: 1, TenantVersion: 1}
	credential := kernel.CredentialAdmission{Credential: identity.CredentialRef{TenantID: spec.Binding.TenantID,
		UserID: identity.UserID(spec.Binding.ActorID), ID: "original-password", Kind: identity.CredentialPassword,
		Owner: "identity/password", Version: 1}, UserAuthorityVersion: 1, IdentifierAuthorityVersion: 1, CredentialAuthorityVersion: 1}
	actor := kernel.UserAuthorizationAdmission{Scope: authority.AuthorityScope{
		TenantID: "tenant-a", PolicyNamespace: "identity-self", SubjectID: "anonymize-admin"}, Version: 1}
	if err := w.RequireOriginal(ctx, directory, credential, actor); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil || !now.Before(p.deadline) {
		return identity.ForbiddenError{}
	}
	if _, err := w.Exec(ctx, `UPDATE public.otp_erasure_password SET consumed=true WHERE NOT consumed`); err != nil {
		return err
	}
	p.consumed++
	return nil
}

type otpErasureAdmissionAudit struct{}

func (*otpErasureAdmissionAudit) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1}
}

func (*otpErasureAdmissionAudit) PersistAudits(ctx context.Context, w kernel.Work) error {
	staged, err := w.StagedAudits()
	if err != nil || len(staged) != 1 || staged[0].Plan.RetentionPolicyVersion != 11 {
		return identity.UnavailableError{}
	}
	r := staged[0].Record
	_, err = w.Exec(ctx, `INSERT INTO public.otp_erasure_audits(event_id,command_id) VALUES($1,$2)`, r.ID(), r.Attributes()["command.id"])
	return err
}

type otpErasureAdmissionLifecycle struct{}

func (*otpErasureAdmissionLifecycle) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "outbox/postgres", ContractID: "identity.lifecycle", Version: 1}
}

func (*otpErasureAdmissionLifecycle) PersistLifecycle(ctx context.Context, w kernel.Work) error {
	staged, err := w.StagedLifecycle()
	if err != nil || len(staged) != 1 || staged[0].OperationID != identity.UserAnonymizeOperation ||
		staged[0].CascadeID == "" || staged[0].CascadeGeneration != 1 {
		return identity.UnavailableError{}
	}
	e := staged[0]
	_, err = w.Exec(ctx, `INSERT INTO public.otp_erasure_events(event_id,command_id,cascade_id,generation)
 VALUES($1,$2,$3,$4::numeric)`, e.ID, string(e.CommandID), string(e.CascadeID), e.CascadeGeneration)
	return err
}

type otpErasureAdmissionPolicy struct{}

func (otpErasureAdmissionPolicy) Decide(_ context.Context, caller authorization.DecisionContext) (authorization.Decision, error) {
	return authorization.Decision{Outcome: authorization.Allow, Revision: caller.PolicyRevision}, nil
}

func TestUserAnonymizeOTPVerificationPublicAdmission(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, userAnonymizeOTPVerificationHistory())
	user, signup := f.prepare(t, "identity.password.signup")
	id := insertUserAnonymizeOTPVerification(t, f, user, signup, "identity.mfa.factor-update")
	other, otherSignup := f.prepare(t, "identity.password.signup")
	foreign := insertUserAnonymizeOTPVerification(t, f, other, otherSignup, "identity.mfa.disable")

	// Extend the exact kernel prefix installed by newOAuthSigninFactorStore;
	// do not reinstall or rewrite its already-applied native migrations.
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
INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('tenant-a','anonymize-admin','active',1);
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
		t.Fatal("seed trusted fixture adapters and native actor authority", err)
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
		SchemaVersion: 1, PolicyID: "privacy-policy", PolicyVersion: 3, CorrelationID: "otp-erasure-admission"},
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
	proof := &otpErasureAdmissionPassword{deadline: time.Now().UTC().Add(time.Minute)}
	preparations := 0
	compose := func(policyVersion uint64) *kernel.UserAnonymizeService[struct{}] {
		t.Helper()
		policy := &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: policyVersion, Authorization: otpErasureAdmissionPolicy{}}
		coordinator, err := kernel.NewCoordinator(f.pool, registry, kernel.CoordinatorConfig{
			MaximumDuration: 2 * time.Second, LeaseDuration: 5 * time.Second, CurrentFingerprintKeyVersion: 1,
			RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, AdmissionPolicy: policy, QueryPolicy: policy})
		if err != nil {
			t.Fatal(err)
		}
		service, err := kernel.NewUserAnonymizeService(coordinator, repository, kernel.UserAnonymizeServiceConfig[struct{}]{
			RetentionPolicyVersion: 11, MaximumCascadeDuration: time.Hour, ConsumerContracts: contracts,
			PreparePassword: func(context.Context, identity.Command, struct{}) (kernel.UserAnonymizePasswordAdmission, error) {
				preparations++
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
			t.Fatal("construct actual native anonymization service", err)
		}
		return service
	}
	result, err := compose(3).Request(f.ctx, command, struct{}{})
	if err != nil || result.Validate() != nil || result.Outcome != identity.CommitOutcomeCommitted || result.UserAnonymize == nil {
		t.Fatal("native request did not commit original admission", err)
	}
	receipt := result.UserAnonymize
	if !receipt.LegalHold || receipt.LegalHoldVersion != 9 || receipt.Generation != 1 || receipt.UserVersion != 4 ||
		receipt.AuthorityVersion != 6 || receipt.PrivacyEpoch != 8 || receipt.ConsumerManifestSHA256 != manifest || preparations != 1 || proof.consumed != 1 {
		t.Fatal("original held admission lost its exact authority, manifest or proof")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: "tenant-a", UserID: identity.UserID(user), CascadeID: receipt.CascadeID, Generation: receipt.Generation}
	selection := kernel.UserAnonymizeConsumerSelection{ID: "identity/mfa", Contract: contracts["identity/mfa"], RetentionPolicyVersion: 11}
	service := &OTPActiveStepUpService{state: &otpActiveState{config: OTPActiveStepUpConfig{VerificationKeys: userAnonymizeOTPVerificationKeys()}}}
	page := UserAnonymizeOTPVerificationPage{Limit: 64}
	snapshot := func(tx pgx.Tx, retainMaterial bool) string {
		t.Helper()
		var value string
		if err := tx.QueryRow(f.ctx, otpErasureAdmissionSnapshotSQL, retainMaterial).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	begin := func() pgx.Tx {
		t.Helper()
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
		return tx
	}

	tx := begin()
	before := snapshot(tx, true)
	locked, err := kernel.LockUserAnonymizeConsumerAdmission(f.ctx, tx, scope, selection)
	if err != nil || !locked.Held || locked.HoldVersion != 9 || locked.CommandID != commandID ||
		locked.UserVersion != receipt.UserVersion || locked.PrivacyEpoch != receipt.PrivacyEpoch || locked.EventID == "" {
		t.Fatal("consumer did not lock original committed admission and live hold", err)
	}
	held, err := service.EraseUserAnonymizeOTPVerificationPage(f.ctx, tx, scope, selection, page)
	if err != nil || held != (UserAnonymizeOTPVerificationPageResult{Held: true}) || snapshot(tx, true) != before {
		t.Fatal("public held page returned a cursor/effect or changed native state", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	for _, variant := range []struct {
		name string
		edit func(*kernel.UserAnonymizeCascadeScope, *kernel.UserAnonymizeConsumerSelection)
	}{
		{"tenant", func(s *kernel.UserAnonymizeCascadeScope, _ *kernel.UserAnonymizeConsumerSelection) {
			s.TenantID = "other-tenant"
		}},
		{"subject", func(s *kernel.UserAnonymizeCascadeScope, _ *kernel.UserAnonymizeConsumerSelection) {
			s.UserID = identity.UserID(other)
		}},
		{"cascade", func(s *kernel.UserAnonymizeCascadeScope, _ *kernel.UserAnonymizeConsumerSelection) {
			s.CascadeID = identity.CascadeID(id)
		}},
		{"generation", func(s *kernel.UserAnonymizeCascadeScope, _ *kernel.UserAnonymizeConsumerSelection) { s.Generation++ }},
		{"owner", func(_ *kernel.UserAnonymizeCascadeScope, p *kernel.UserAnonymizeConsumerSelection) {
			p.ID = "identity/session"
		}},
		{"contract version", func(_ *kernel.UserAnonymizeCascadeScope, p *kernel.UserAnonymizeConsumerSelection) {
			p.Contract.Version++
		}},
		{"contract fingerprint", func(_ *kernel.UserAnonymizeCascadeScope, p *kernel.UserAnonymizeConsumerSelection) {
			p.Contract.Fingerprint[0] ^= 0x80
		}},
		{"retention revision", func(_ *kernel.UserAnonymizeCascadeScope, p *kernel.UserAnonymizeConsumerSelection) {
			p.RetentionPolicyVersion++
		}},
	} {
		t.Run("reject "+variant.name, func(t *testing.T) {
			tx := begin()
			before := snapshot(tx, true)
			selected, pin := scope, selection
			variant.edit(&selected, &pin)
			got, err := service.EraseUserAnonymizeOTPVerificationPage(f.ctx, tx, selected, pin, page)
			if err == nil || got != (UserAnonymizeOTPVerificationPageResult{}) || snapshot(tx, true) != before {
				t.Fatal("mismatched public selection disclosed progress or changed native state", err)
			}
			if err := tx.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
		})
	}

	// This explicit fixture-only hold release is not a public hold ceremony.
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=10
 WHERE tenant_id='tenant-a' AND user_id=$1 AND legal_hold AND legal_hold_version=9`, user); err != nil {
		t.Fatal("release test hold", err)
	}
	for _, commit := range []bool{false, true} {
		tx := begin()
		before, retained := snapshot(tx, true), snapshot(tx, false)
		locked, err := kernel.LockUserAnonymizeConsumerAdmission(f.ctx, tx, scope, selection)
		if err != nil || locked.Held || locked.HoldVersion != 10 || locked.CommandID != commandID {
			t.Fatal("public page did not observe released current hold", err)
		}
		got, err := service.EraseUserAnonymizeOTPVerificationPage(f.ctx, tx, scope, selection, page)
		if err != nil || got.Held || got.More || got.Examined != 1 || got.Erased != 1 || got.NextProofID != id || snapshot(tx, false) != retained {
			t.Fatal("public page failed exact material erasure or rewrote retained state", err)
		}
		if commit {
			err = tx.Commit(f.ctx)
		} else {
			err = tx.Rollback(f.ctx)
		}
		if err != nil {
			t.Fatal(err)
		}
		if !commit {
			read := begin()
			if snapshot(read, true) != before {
				t.Fatal("public erasure escaped caller rollback")
			}
			if err := read.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Re-entry after a lost commit acknowledgement must reconcile native absence
	// without rewriting history or claiming whole-MFA completion.
	tx = begin()
	before = snapshot(tx, true)
	retried, err := service.EraseUserAnonymizeOTPVerificationPage(f.ctx, tx, scope, selection, page)
	if err != nil || retried.Held || retried.More || retried.Examined != 1 || retried.Erased != 0 || retried.NextProofID != id || snapshot(tx, true) != before {
		t.Fatal("public retry did not reconcile durable material absence", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	source, err := NewOTPFactorVerificationSource(f.pool, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := source.Reauthentication(f.ctx, auth.ProofID(id)); !errors.Is(err, auth.ErrInvalidProof) || !reflect.DeepEqual(got, auth.SignedReauthenticationRecord{}) {
		t.Fatal("fresh native source disclosed disposed signed proof", err)
	}
	if got, err := source.Reauthentication(f.ctx, auth.ProofID(foreign)); err != nil || got.CredentialID != foreign {
		t.Fatal("target erasure changed another subject's original", err)
	}

	proof.deadline = time.Now().UTC().Add(-time.Hour)
	caller := authorization.DecisionContext{PolicyRevision: 4, Request: authorization.Request{Tenant: "tenant-a",
		Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "anonymize-admin"}, Action: identity.UserAnonymizeOperation,
		Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)}}}
	recovered, err := compose(4).Recover(f.ctx, spec.Binding, caller)
	if err != nil || !reflect.DeepEqual(recovered, result) || preparations != 1 || proof.consumed != 1 {
		t.Fatal("credential-free native recovery did not retain the exact original admission receipt", err)
	}
	tx = begin()
	if snapshot(tx, true) != before {
		t.Fatal("native receipt recovery duplicated or rewrote admission or erasure")
	}
}

const otpErasureAdmissionSnapshotSQL = `SELECT jsonb_build_object(
 'proofs',(SELECT jsonb_agg(CASE WHEN $1::boolean THEN to_jsonb(v) ELSE to_jsonb(v)-'record' END ORDER BY proof_id) FROM identity_mfa.otp_factor_verifications v),
 'factors',(SELECT jsonb_agg(to_jsonb(f) ORDER BY tenant_id,user_id,factor_id) FROM identity_mfa.otp_factors f),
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
