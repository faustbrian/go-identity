//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

const referenceAnonymizationChangedPassword = "synthetic-anonymization-changed-password"

func TestReferencePostgresUserAnonymizationPasswordChangeOutputs(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizePasswordChangeOutputs: true,
	}, true)
}

type referenceAnonymizationPasswordChangeOutput struct {
	original password.ChangeResult
	query    identity.RecoveryQuery
	caller   authorization.DecisionContext
}

// Run before passkey registration or MFA enrollment: native session preservation
// intentionally supports only the original single-factor password profile.
func prepareReferenceAnonymizationPasswordChangeOutput(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, target organizationTestHuman) referenceAnonymizationPasswordChangeOutput {
	t.Helper()
	if len(target.cookies) != 1 {
		t.Fatal("native change requires the genuine registered target session")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(target.cookies[0].Value)
	if err != nil {
		t.Fatal("native change source token is unavailable")
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	current, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !current.Authenticated || current.ValidateAt(time.Now()) != nil {
		t.Fatal("native change requires current source authority", err)
	}
	binding, err := current.Session.Bindings()
	if err != nil || binding.UserID != target.user || binding.SessionID != target.sessionID {
		t.Fatal("native change source is not the selected registered target", err)
	}
	csrf, err := session.ParseCSRFToken(target.csrf)
	if err != nil {
		t.Fatal("native change requires the original session synchronizer")
	}
	verifier, err := features.CookiePasswordVerification()
	if err != nil {
		t.Fatal(err)
	}
	previous, err := primitive.NewSecret([]byte("synthetic-registration-password"))
	if err != nil {
		t.Fatal(err)
	}
	defer previous.Destroy()
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{
		Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(target.user)},
		Action: "identity.password.verify", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(target.user)},
		Environment: authorization.Environment{Time: time.Now().UTC()},
	}}
	verified, err := verifier.Verify(ctx, password.CookieVerificationRequest{Request: password.VerificationRequest{
		TenantID: otpTenant, Session: auth.NewBearerCredential(target.cookies[0].Value), Password: previous,
		Target: password.VerificationTarget{Purpose: "identity.password.verify", Action: "identity.password.change", Audience: "reference-password-change"},
		Caller: caller, Network: "127.0.0.1", Device: "reference-anonymization-password-change",
	}, CSRFToken: csrf})
	if err != nil || verified.Outcome != identity.CommitOutcomeCommitted || verified.Proof.Proof.ID == "" {
		t.Fatal("real target password proof did not commit", err)
	}
	changed, err := primitive.NewSecret([]byte(referenceAnonymizationChangedPassword))
	if err != nil {
		t.Fatal(err)
	}
	defer changed.Destroy()
	key, err := identity.NewIdempotencyKey([]byte("reference-anonymization-password-change"))
	if err != nil {
		t.Fatal(err)
	}
	owner, err := features.CookiePasswordChange()
	if err != nil {
		t.Fatal(err)
	}
	caller.Request.Action = "identity.password.change"
	request := password.CookieChangeRequest{Request: password.ChangeRequest{
		TenantID: otpTenant, Session: auth.NewBearerCredential(target.cookies[0].Value), Proof: verified.Proof,
		Password: changed, Caller: caller, Network: "127.0.0.1", IdempotencyKey: key, RevokePolicy: session.NewPreserveSessionsPolicy(),
	}, CSRFToken: csrf}
	if fixture, ok := ctx.Value(referencePasswordChangePreparationRecoveryContextKey{}).(*referencePasswordChangePreparationRecoveryFixture); ok {
		fixture.prove(t, ctx, f, features, owner, request, target.user, identity.CredentialID(binding.Authentication.CredentialID))
	}
	if fixture, ok := ctx.Value(referencePasswordChangeUnclaimedInputContextKey{}).(*referencePasswordChangeUnclaimedInputFixture); ok {
		fixture.prepare(t, ctx, f, owner, request, target.user)
	}
	original, err := owner.Change(ctx, request)
	if err != nil || original.CommandID == "" || original.Outcome != identity.CommitOutcomeCommitted || original.CredentialVersion != current.Session.EffectiveCredentialVersion()+1 || !original.AuthorityInvalidated {
		t.Fatal("real target keyed password replacement did not commit", err)
	}
	if replay, err := owner.Change(ctx, request); err != nil || !samePasswordChangeResult(replay, original) {
		t.Fatal("real target keyed password replacement did not preserve its original receipt", err)
	}
	preserved := organizationHumanFromSession(t, ctx, sessions, target.cookies, target.csrf)
	if preserved.user != target.user || preserved.sessionID != target.sessionID {
		t.Fatal("native password replacement did not preserve the selected enrollment session")
	}
	fixture := referenceAnonymizationPasswordChangeOutput{original: original, caller: caller, query: identity.RecoveryQuery{
		CommandID: original.CommandID, TenantID: otpTenant, UserID: target.user, ActorID: identity.ActorID(target.user),
		ActorKind: authorization.SubjectUser, OperationID: "identity.password.change", RecordID: binding.Authentication.CredentialID,
	}}
	fixture.assertRecovery(t, ctx, features)
	fixture.observeCustody(t, ctx, f)
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(original.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var outputPresent bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT preparation_ciphertext IS NOT NULL AND octet_length(preparation_ciphertext)>0
 AND preparation_ciphertext_generation=preparation_started_generation
 FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.password.change' AND command_id=$2`,
		string(fixture.query.TenantID), command).Scan(&outputPresent); err != nil || !outputPresent {
		t.Fatal("genuine keyed change did not retain its generated output with original preparation provenance", err)
	}
	return fixture
}

func installReferenceUserAnonymizationPasswordChangeOriginIndex(t *testing.T, ctx context.Context, stores reference.StoreSet, features reference.FeatureSet, pool *database.Pool, input bool) {
	t.Helper()
	index := stores.UserAnonymizationPasswordChangeOutputMigrationSource
	if input {
		index = stores.UserAnonymizationPasswordChangeInputMigrationSource
	}
	installReferencePasswordAnonymizationOriginIndex(t, ctx, features, pool, index, reference.UserAnonymizationPasswordChangeOutputIndexNamespace)
}

func installReferenceUserAnonymizationPasswordResetCompletionOriginIndex(t *testing.T, ctx context.Context, stores reference.StoreSet, features reference.FeatureSet, pool *database.Pool) {
	t.Helper()
	installReferencePasswordAnonymizationOriginIndex(t, ctx, features, pool, stores.UserAnonymizationPasswordResetCompletionOutputMigrationSource, reference.UserAnonymizationPasswordResetCompletionOutputIndexNamespace)
}

func installReferencePasswordAnonymizationOriginIndex(t *testing.T, ctx context.Context, features reference.FeatureSet, pool *database.Pool, index func() (migrations.Source, error), namespace string) {
	t.Helper()
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("selected password worker initialized without its concurrent subject index")
	}
	source, err := index()
	if err != nil {
		t.Fatal(err)
	}
	history, err := source.Load(ctx)
	if err != nil || len(history) != 1 || history[0].TransactionMode() != migrations.TransactionModeNone {
		t.Fatal("password origin index entered transactional history", err)
	}
	db := stdlib.OpenDBFromPool(pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace(namespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("install the real concurrent password origin index", err)
	}
}

// This releases the fixture's current hold permanently, so other assertions
// depending on the held admission must run first. The cascade remains pending.
func (s referenceAnonymizationPasswordChangeOutput) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, admitted identity.CommandResult) {
	t.Helper()
	if fixture, ok := ctx.Value(referencePasswordChangeUnclaimedInputContextKey{}).(*referencePasswordChangeUnclaimedInputFixture); ok {
		fixture.prove(t, ctx, f, features, s, admitted)
		return
	}
	r := admitted.UserAnonymize
	if s.original.CommandID == "" || r == nil || !r.LegalHold || r.Status != identity.RevocationPending || admitted.Binding.UserID != s.query.UserID {
		t.Fatal("output cleanup requires the original target change and real held anonymization admission")
	}
	worker, err := features.UserAnonymizationPasswordChangeOutputs()
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID, CascadeID: r.CascadeID, Generation: r.Generation}
	before, outputBefore := s.observeCustody(t, ctx, f)
	for range 2 {
		got, err := worker.Sweep(ctx, scope, "", 1)
		if err != nil || got != (reference.UserAnonymizationPasswordChangeOutputSweepResult{Held: true}) {
			t.Fatal("current hold did not inhibit real password-change output disposition", err)
		}
		retained, output := s.observeCustody(t, ctx, f)
		if !bytes.Equal(retained, before) || !bytes.Equal(output, outputBefore) {
			t.Fatal("held dispatch changed the original output or retained history")
		}
		s.assertRecovery(t, ctx, features)
	}
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the real disposable target's current hold", err)
	}
	want := reference.UserAnonymizationPasswordChangeOutputSweepResult{NextAfter: s.original.CommandID, Disposed: 1}
	for range 2 {
		got, err := worker.Sweep(ctx, scope, "", 1)
		if err != nil || got != want {
			t.Fatal("bounded dispatch or its exact retry lost the original disposition", err)
		}
		retained, output := s.observeCustody(t, ctx, f)
		if !bytes.Equal(retained, before) || bytes.Equal(output, outputBefore) {
			t.Fatal("output disposition changed retained input, receipt or native replacement custody")
		}
		s.assertRecovery(t, ctx, features)
	}
	got, err := worker.Sweep(ctx, scope, s.original.CommandID, 1)
	if err != nil || got != (reference.UserAnonymizationPasswordChangeOutputSweepResult{}) {
		t.Fatal("bounded cursor did not drain without repeating work", err)
	}
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(s.original.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var disposed bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT preparation_ciphertext IS NULL AND preparation_ciphertext_generation IS NULL
 AND password_change_output_erased_cascade_id=$3 AND password_change_output_erased_generation=$4::numeric
 FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.password.change' AND command_id=$2`,
		string(scope.TenantID), command, string(scope.CascadeID), scope.Generation).Scan(&disposed); err != nil || !disposed {
		t.Fatal("bounded worker did not dispose the exact generated output in the admitted generation", err)
	}
}

func (s referenceAnonymizationPasswordChangeOutput) assertRecovery(t *testing.T, ctx context.Context, features reference.FeatureSet) {
	t.Helper()
	owner, err := features.PasswordChange()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := owner.Recover(ctx, s.query, s.caller); err != nil || !samePasswordChangeResult(got, s.original) {
		t.Fatal("authorized code-free native recovery lost the original password-change receipt", err)
	}
}

func (s referenceAnonymizationPasswordChangeOutput) observeCustody(t *testing.T, ctx context.Context, f liveStores) ([]byte, []byte) {
	t.Helper()
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(s.original.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var retained, output []byte
	var committed, input, replacement bool
	err = f.pool.Raw().QueryRow(ctx, `SELECT
 j.state='committed' AND j.terminal_class='committed',
 EXISTS(SELECT 1 FROM identity.request_key_mappings m WHERE m.tenant_id=j.tenant_id AND m.command_id=j.command_id AND m.request_preparation_ciphertext IS NOT NULL),
 EXISTS(SELECT 1 FROM identity_password.replacements r WHERE (r.tenant_id,r.purpose,r.command_id)=(j.tenant_id,j.purpose,j.command_id) AND r.user_id=$4),
 sha256(convert_to(jsonb_build_object(
 'command',to_jsonb(j)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation','password_change_output_erased_cascade_id','password_change_output_erased_generation'],
 'input',(SELECT to_jsonb(m) FROM identity.request_key_mappings m WHERE m.tenant_id=$1 AND m.command_id=$2),
 'kernel_replacement',(SELECT to_jsonb(r) FROM identity.credential_replacements r WHERE r.tenant_id=$1 AND r.command_id=$3),
 'native_replacement',(SELECT to_jsonb(r) FROM identity_password.replacements r WHERE r.tenant_id=$1 AND r.command_id=$2),
 'proof',(SELECT to_jsonb(p) FROM identity_password.reauthentication_records p WHERE p.tenant_id=$1 AND p.consumed_command_id=$2),
 'audit',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM audit.identity_command_bindings a WHERE a.command_id=$2),
 'events',(SELECT jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text) FROM public.identity_outbox_bindings e WHERE e.command_id=$2)
 )::text,'UTF8')),
 sha256(convert_to(jsonb_build_array(j.preparation_ciphertext,j.preparation_ciphertext_generation)::text,'UTF8'))
 FROM identity.commands j WHERE j.tenant_id=$1 AND j.purpose='identity.password.change' AND j.command_id=$2`,
		string(s.query.TenantID), command, string(s.original.CommandID), string(s.query.UserID)).Scan(&committed, &input, &replacement, &retained, &output)
	if err != nil || !committed || !input || !replacement || len(retained) != 32 || len(output) != 32 {
		t.Fatal("genuine native change lost committed receipt, retained input or replacement custody", err)
	}
	return retained, output
}
