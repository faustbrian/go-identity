//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

func TestReferencePostgresPasswordChangePreparationNegativeRecovery(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizePasswordChangeOutputs: true,
		passwordChangePreparationRecovery: &referencePasswordChangePreparationRecoveryFixture{},
	}, true)
}

type referencePasswordChangePreparationRecoveryContextKey struct{}
type referencePasswordChangeOutputStoredContextKey struct{}
type referencePasswordChangeOutputCommitContextKey struct{}

type referencePasswordChangePreparationRecoveryFixture struct {
	discoverAfterAdmission                bool
	armed, stored, committed, interrupted atomic.Bool
	eraseAfterAdmission                   bool
	query                                 identity.RecoveryQuery
	caller                                authorization.DecisionContext
	negative                              password.ChangeResult
}

func (p *referencePasswordChangePreparationRecoveryFixture) tracePrimary(t *testing.T, ctx context.Context, pool *database.Pool) *database.Pool {
	t.Helper()
	traced, err := database.Connect(ctx, database.Config{DSN: pool.Raw().Config().ConnConfig.ConnString(), MaxConns: pool.Raw().Config().MaxConns, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.Tracer = p
		return nil
	}})
	if err != nil {
		t.Fatal("connect the owned password-change preparation transport", err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := traced.Close(bounded); err != nil {
			t.Error("close the owned password-change preparation transport", err)
		}
	})
	return traced
}

func (p *referencePasswordChangePreparationRecoveryFixture) TraceQueryStart(ctx context.Context, _ *pgx.Conn, query pgx.TraceQueryStartData) context.Context {
	if !p.armed.Load() {
		return ctx
	}
	if strings.HasPrefix(query.SQL, "UPDATE identity.commands SET preparation_ciphertext=$4,preparation_ciphertext_generation=generation") {
		return context.WithValue(ctx, referencePasswordChangeOutputStoredContextKey{}, true)
	}
	if p.stored.Load() && !p.committed.Load() && strings.EqualFold(query.SQL, "commit") {
		return context.WithValue(ctx, referencePasswordChangeOutputCommitContextKey{}, true)
	}
	// attachFeaturePreparation reads this only after retainFeaturePreparation's
	// acknowledged commit. Cancel the read, never output retention or its commit.
	attachment := strings.HasPrefix(query.SQL, "SELECT preparation_ciphertext,preparation_ciphertext_generation::text,command_plan FROM identity.commands WHERE")
	if p.committed.Load() && attachment && p.interrupted.CompareAndSwap(false, true) {
		stopped, cancel := context.WithCancel(ctx)
		cancel()
		return stopped
	}
	return ctx
}

func (p *referencePasswordChangePreparationRecoveryFixture) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, query pgx.TraceQueryEndData) {
	if query.Err != nil {
		return
	}
	if stored, _ := ctx.Value(referencePasswordChangeOutputStoredContextKey{}).(bool); stored {
		p.stored.Store(true)
	}
	if committed, _ := ctx.Value(referencePasswordChangeOutputCommitContextKey{}).(bool); committed {
		p.committed.Store(true)
	}
}

func (p *referencePasswordChangePreparationRecoveryFixture) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, owner password.CookieChangeService, request password.CookieChangeRequest, user identity.UserID, credential identity.CredentialID) {
	t.Helper()
	before := observeReferencePasswordChangePreparationKeepers(t, ctx, f, user)
	key, err := identity.NewIdempotencyKey([]byte("reference-password-change-unattached-negative-recovery"))
	if err != nil {
		t.Fatal(err)
	}
	request.Request.IdempotencyKey = key
	p.armed.Store(true)
	original, interrupted := owner.Change(ctx, request)
	p.armed.Store(false)
	if interrupted == nil || original.CommandID == "" || original.Outcome != identity.CommitOutcomeUnknown || original.CredentialVersion != 0 || original.AuthorityInvalidated ||
		!p.stored.Load() || !p.committed.Load() || !p.interrupted.Load() {
		t.Fatal("genuine protected password change did not stop after output commit and before final attachment")
	}
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(original.CommandID))
	if err != nil || len(command) != 16 {
		t.Fatal("interrupted genuine change lost its original canonical command")
	}
	query := identity.RecoveryQuery{CommandID: original.CommandID, TenantID: request.Request.TenantID, UserID: user,
		ActorID: identity.ActorID(user), ActorKind: authorization.SubjectUser, OperationID: "identity.password.change", RecordID: string(credential)}
	live := observeReferencePasswordChangePreparation(t, ctx, f, query)
	if live.state != "pending" || live.profile != 4 || live.hasPlan || !live.hasDeclaration || !live.hasOutput || !live.hasInput ||
		live.generation != "1" || live.started != "1" || live.outputGeneration != "1" || live.audits != 0 || live.events != 0 ||
		observeReferencePasswordChangePreparationKeepers(t, ctx, f, user) != before {
		t.Fatal("interruption did not preserve the genuine original unattached profile-4 preparation and untouched protected effects")
	}
	var proofUnconsumed bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT consumed_command_id IS NULL FROM identity_password.reauthentication_records
 WHERE tenant_id=$1 AND user_id=$2 AND proof_id=$3`, string(query.TenantID), string(user), string(request.Request.Proof.Proof.ID)).Scan(&proofUnconsumed); err != nil || !proofUnconsumed {
		t.Fatal("interrupted preparation consumed its genuine one-use proof", err)
	}
	// Reopen the supported consumer port. Recovery receives only original scope
	// and current disclosure policy, not the password, proof, cookie or retry key.
	recovery, err := features.CookiePasswordChange()
	if err != nil {
		t.Fatal(err)
	}
	got, err := recovery.Recover(ctx, query, request.Request.Caller)
	if err != nil || got != (password.ChangeResult{CommandID: original.CommandID, Outcome: identity.CommitOutcomeInProgress}) ||
		observeReferencePasswordChangePreparation(t, ctx, f, query) != live || observeReferencePasswordChangePreparationKeepers(t, ctx, f, user) != before {
		t.Fatal("live original preparation recovery was not observational", err)
	}
	// Only the abandoned journal's local clock fixture changes. Its original
	// declaration, input, output and provenance remain native persisted values.
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.commands SET created_at=clock_timestamp()-interval '10 minutes',
 heartbeat_at=clock_timestamp()-interval '2 seconds',updated_at=clock_timestamp()-interval '2 seconds',
 lease_until=clock_timestamp()-interval '1 second'
 WHERE command_id=$1 AND tenant_id=$2 AND purpose='identity.password.change' AND state='pending' AND command_plan IS NULL`, command, string(query.TenantID))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("expire only the exact abandoned password-change journal", err)
	}
	expired := observeReferencePasswordChangePreparation(t, ctx, f, query)
	for _, change := range []func(*identity.RecoveryQuery){
		func(q *identity.RecoveryQuery) { q.TenantID = "other" },
		func(q *identity.RecoveryQuery) { q.UserID = "other" },
		func(q *identity.RecoveryQuery) { q.ActorID = "other" },
		func(q *identity.RecoveryQuery) { q.RecordID = "other" },
	} {
		foreign := query
		change(&foreign)
		caller := request.Request.Caller.Clone()
		caller.Request.Tenant = authorization.TenantID(foreign.TenantID)
		caller.Request.Subject.ID = authorization.SubjectID(foreign.ActorID)
		caller.Request.Resource.ID = authorization.ResourceID(foreign.UserID)
		denied, err := recovery.Recover(ctx, foreign, caller)
		if err == nil || denied != (password.ChangeResult{}) || observeReferencePasswordChangePreparation(t, ctx, f, query) != expired ||
			observeReferencePasswordChangePreparationKeepers(t, ctx, f, user) != before {
			t.Fatal("wrong-scope recovery disclosed or changed the abandoned original")
		}
	}
	got, err = recovery.Recover(ctx, query, request.Request.Caller)
	if !errors.As(err, new(identity.UnavailableError)) || got != (password.ChangeResult{CommandID: original.CommandID, Outcome: identity.CommitOutcomeNotCommitted}) {
		t.Fatal("expired exact preparation did not retain its original negative receipt", err)
	}
	settled := observeReferencePasswordChangePreparation(t, ctx, f, query)
	if settled.state != "aborted" || settled.terminal != "dependency-failure" || settled.hasPlan || !settled.hasDeclaration || !settled.hasOutput || !settled.hasInput ||
		settled.generation != "2" || settled.started != live.started || settled.outputGeneration != live.outputGeneration || settled.custody != live.custody ||
		settled.otherCommands != live.otherCommands || settled.audits != 1 || settled.failedAudits != 1 || settled.events != 0 ||
		observeReferencePasswordChangePreparationKeepers(t, ctx, f, user) != before {
		t.Fatal("negative recovery changed custody, generated a replacement, consumed proof, changed sessions or omitted the original protected failure audit")
	}
	for range 2 {
		again, err := recovery.Recover(ctx, query, request.Request.Caller)
		if !errors.As(err, new(identity.UnavailableError)) || again != got || observeReferencePasswordChangePreparation(t, ctx, f, query) != settled ||
			observeReferencePasswordChangePreparationKeepers(t, ctx, f, user) != before {
			t.Fatal("repeated original recovery changed its negative receipt, audit or protected effects", err)
		}
	}
	if p.eraseAfterAdmission {
		p.query, p.caller, p.negative = query, request.Request.Caller.Clone(), got
	}
}

type referencePasswordChangePreparationSnapshot struct {
	state, terminal, generation, started, outputGeneration string
	journal, custody, otherCommands                        string
	profile                                                int16
	hasPlan, hasDeclaration, hasOutput, hasInput           bool
	audits, failedAudits, events                           int
}

func observeReferencePasswordChangePreparation(t *testing.T, ctx context.Context, f liveStores, query identity.RecoveryQuery) referencePasswordChangePreparationSnapshot {
	t.Helper()
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(query.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var got referencePasswordChangePreparationSnapshot
	err = f.pool.Raw().QueryRow(ctx, referencePasswordChangePreparationSnapshotSQL, string(query.TenantID), command, string(query.UserID), int16(audit.OutcomeFailed), query.RecordID).Scan(
		&got.state, &got.terminal, &got.generation, &got.started, &got.outputGeneration, &got.profile,
		&got.hasPlan, &got.hasDeclaration, &got.hasOutput, &got.hasInput, &got.journal, &got.custody, &got.otherCommands,
		&got.audits, &got.failedAudits, &got.events)
	if err != nil {
		t.Fatal("observe the exact original native password-change preparation", err)
	}
	return got
}

const referencePasswordChangePreparationSnapshotSQL = `SELECT
 j.state,coalesce(j.terminal_class,''),j.generation::text,coalesce(j.preparation_started_generation::text,''),
 coalesce(j.preparation_ciphertext_generation::text,''),j.preparation_profile,
 j.command_plan IS NOT NULL,j.preparation_declaration IS NOT NULL,octet_length(j.preparation_ciphertext)>0,
 octet_length(m.request_preparation_ciphertext)>0,
 encode(sha256(convert_to(jsonb_build_object('journal',to_jsonb(j),
 'audits',(SELECT jsonb_agg(jsonb_build_array(to_jsonb(b),to_jsonb(a)) ORDER BY a.record_id)
 FROM audit.identity_command_bindings b JOIN audit.records a ON a.record_id=b.event_id WHERE b.command_id=$2))::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_array(j.preparation_profile,j.preparation_declaration,j.preparation_ciphertext,
 j.preparation_started_generation,j.preparation_ciphertext_generation,to_jsonb(m),to_jsonb(c))::text,'UTF8')),'hex'),
 encode(sha256(convert_to((SELECT coalesce(jsonb_agg(to_jsonb(o) ORDER BY o.command_id),'[]'::jsonb)
 FROM identity.commands o WHERE o.tenant_id=$1 AND o.command_id<>$2)::text,'UTF8')),'hex'),
 (SELECT count(*) FROM audit.identity_command_bindings b WHERE b.command_id=$2),
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records a ON a.record_id=b.event_id
 WHERE b.command_id=$2 AND a.tenant_id=$1 AND a.actor_id=$3 AND a.action='identity.password.change' AND a.outcome=$4
 AND a.subject_type='credential' AND a.subject_id=$5
 AND convert_from(a.canonical_record,'UTF8')::jsonb #>> '{attributes,retention.class}'='protected'),
 (SELECT count(*) FROM public.identity_outbox_bindings e WHERE e.command_id=$2)
 FROM identity.commands j JOIN identity.identity_command_id_claims c USING(command_id)
 JOIN identity.request_key_mappings m USING(command_id)
 WHERE j.command_id=$2 AND j.tenant_id=$1 AND j.purpose='identity.password.change'
 AND m.route_id='identity.password.change' AND m.actor_id=$3`

func observeReferencePasswordChangePreparationKeepers(t *testing.T, ctx context.Context, f liveStores, user identity.UserID) string {
	t.Helper()
	var digest string
	err := f.pool.Raw().QueryRow(ctx, `SELECT encode(sha256(convert_to(jsonb_build_object(
 'user',(SELECT to_jsonb(u) FROM identity.users u WHERE u.tenant_id=$1 AND u.user_id=$2),
 'references',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.credential_id) FROM identity.credential_references c WHERE c.tenant_id=$1 AND c.user_id=$2),
 'password',(SELECT to_jsonb(c) FROM identity_password.credentials c WHERE c.tenant_id=$1 AND c.user_id=$2),
 'proofs',(SELECT jsonb_agg(to_jsonb(p) ORDER BY p.proof_id) FROM identity_password.reauthentication_records p WHERE p.tenant_id=$1 AND p.user_id=$2),
 'kernel_replacements',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.command_id) FROM identity.credential_replacements r WHERE r.tenant_id=$1 AND r.user_id=$2),
 'native_replacements',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.command_id) FROM identity_password.replacements r WHERE r.tenant_id=$1 AND r.user_id=$2),
 'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY s.session_id) FROM session_store.sessions s WHERE s.tenant_id=$1 AND s.user_id=$2),
 'families',(SELECT jsonb_agg(to_jsonb(s) ORDER BY s.family_id) FROM session_store.families s WHERE s.tenant_id=$1 AND s.user_id=$2),
 'session_effects',(SELECT jsonb_agg(to_jsonb(s) ORDER BY s.command_id) FROM session_store.password_changes s WHERE s.tenant_id=$1 AND s.user_id=$2)
 )::text,'UTF8')),'hex')`, otpTenant, string(user)).Scan(&digest)
	if err != nil || len(digest) != 64 {
		t.Fatal("observe original password, one-use proof and session custody without exposing their values", err)
	}
	return digest
}
