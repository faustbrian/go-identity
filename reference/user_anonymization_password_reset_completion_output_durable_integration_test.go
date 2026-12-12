//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

func TestReferencePostgresUserAnonymizationPasswordResetCompletionOutputDurable(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizePasswordResetCompletionOutputs: true, anonymizePendingStatus: true,
		anonymizePasswordResetCompletionOutputDurable: &referenceResetCompletionOutputDurableFixture{},
	}, true)
}

type referenceResetCompletionOutputDurableFixture struct{ fault completionCommitFault }

// Reuse the existing final-COMMIT transport; select only this family's actual
// progress UPDATE. No custody, receipt, output or pending admission is fabricated.
func (p *referenceResetCompletionOutputDurableFixture) tracePrimary(t *testing.T, ctx context.Context, pool *database.Pool) *database.Pool {
	t.Helper()
	traced, err := database.Connect(ctx, database.Config{DSN: pool.Raw().Config().ConnConfig.ConnString(), MaxConns: 4, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeDescribeExec
		c.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := p.fault.dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &referenceResetCompletionOutputCommitConn{completionCommitConn: conn.(*completionCommitConn)}, nil
		}
		return nil
	}})
	if err != nil {
		t.Fatal("owned reset-output fault connection unavailable")
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := traced.Close(bounded); err != nil {
			t.Error("owned reset-output fault connection cleanup failed")
		}
	})
	return traced
}

type referenceResetCompletionOutputCommitConn struct{ *completionCommitConn }

func (c *referenceResetCompletionOutputCommitConn) Write(p []byte) (int, error) {
	if c.fault.armed.Load() && bytes.Contains(p, []byte("UPDATE identity.user_anonymize_consumers\n SET password_reset_completion_output_after=")) {
		c.mutation.Store(true)
	}
	return c.completionCommitConn.Write(p)
}

type referenceResetCompletionOutputSnapshot struct {
	retained  string
	output    string
	generated bool
	marked    bool
}

func observeReferenceResetCompletionOutput(t *testing.T, ctx context.Context, f liveStores, scope kernel.UserAnonymizeCascadeScope, actor identity.UserID, original referenceResetCompletionOutputOriginal) referenceResetCompletionOutputSnapshot {
	t.Helper()
	var got referenceResetCompletionOutputSnapshot
	if err := f.pool.Raw().QueryRow(ctx, referenceResetCompletionOutputCustodySQL,
		string(scope.TenantID), original.command, string(scope.UserID), string(actor), string(original.requestCommand), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)).
		Scan(&got.retained, &got.output, &got.generated, &got.marked); err != nil {
		t.Fatal("observe original reset output and retained native custody", err)
	}
	return got
}

func (p *referenceResetCompletionOutputDurableFixture) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, scope kernel.UserAnonymizeCascadeScope, actor identity.UserID, originals [2]referenceResetCompletionOutputOriginal) {
	t.Helper()
	if p == nil || originals[0].original.CommandID == originals[1].original.CommandID || originals[0].query.UserID != scope.UserID || originals[1].query.UserID != scope.UserID {
		t.Fatal("durable witness requires two independent genuine target reset completions")
	}
	if bytes.Compare(originals[0].command, originals[1].command) > 0 {
		originals[0], originals[1] = originals[1], originals[0]
	}
	worker, err := features.UserAnonymizationPasswordResetCompletionOutputs()
	if err != nil {
		t.Fatal(err)
	}
	var before [2]referenceResetCompletionOutputSnapshot
	for i, original := range originals {
		before[i] = observeReferenceResetCompletionOutput(t, ctx, f, scope, actor, original)
		if !before[i].generated || before[i].marked {
			t.Fatal("original native reset did not retain generated output before durable dispatch")
		}
	}
	keepers := observeReferenceResetCompletionDurableKeepers(t, ctx, f, scope, originals)
	assertCustody := func(disposed int) {
		t.Helper()
		for i, original := range originals {
			after := observeReferenceResetCompletionOutput(t, ctx, f, scope, actor, original)
			wantDisposed := i < disposed
			if after.retained != before[i].retained || after.generated == wantDisposed || after.marked != wantDisposed || (after.output != before[i].output) != wantDisposed {
				t.Fatal("durable reset output dispatch changed retained custody or the wrong original")
			}
		}
		if got := observeReferenceResetCompletionDurableKeepers(t, ctx, f, scope, originals); got != keepers {
			t.Fatal("output progress changed inputs, another family, pending admission, consumer acknowledgement or account status")
		}
	}
	if got, err := worker.DurableProgress(ctx, scope); err != nil || got != (kernel.UserAnonymizePasswordResetCompletionOutputProgress{Held: true}) {
		t.Fatal("held durable observation exposed scheduling state", err)
	}
	if got, err := worker.SweepDurable(ctx, scope, "", 1); err != nil || got != (passwordpg.UserAnonymizePasswordResetCompletionOutputProgressResult{Held: true}) {
		t.Fatal("held durable dispatch did not preserve original output", err)
	}
	stale := scope
	stale.Generation++
	if got, err := worker.DurableProgress(ctx, stale); err == nil || got != (kernel.UserAnonymizePasswordResetCompletionOutputProgress{}) {
		t.Fatal("held progress admitted a stale generation")
	}
	assertCustody(0)
	setReferenceResetCompletionOutputHold(t, ctx, f, scope, false)
	assertCustody(0)
	if got, err := worker.DurableProgress(ctx, scope); err != nil || got != (kernel.UserAnonymizePasswordResetCompletionOutputProgress{}) {
		t.Fatal("newly selected durable reset family did not retain its empty predecessor", err)
	}

	// Close before COMMIT to prove that even already staged output and progress
	// roll back together. The public worker must withhold every provisional field.
	p.fault.beforeCommit = true
	p.fault.armed.Store(true)
	failed, err := worker.SweepDurable(ctx, scope, "", 1)
	p.fault.armed.Store(false)
	if !errors.As(err, new(identity.UnavailableError)) || failed != (passwordpg.UserAnonymizePasswordResetCompletionOutputProgressResult{}) || !p.fault.hit.Load() {
		t.Fatal("failed commit exposed provisional reset output counts or cursor", err)
	}
	if got, err := worker.DurableProgress(ctx, scope); err != nil || got != (kernel.UserAnonymizePasswordResetCompletionOutputProgress{}) {
		t.Fatal("rolled-back output advanced durable progress", err)
	}
	assertCustody(0)

	// Let the real COMMIT succeed but drop its reply using the same transport.
	// A fresh handle, not the failed return or old caller cursor, owns recovery.
	p.fault.beforeCommit = false
	p.fault.hit.Store(false)
	p.fault.armed.Store(true)
	unknown, err := worker.SweepDurable(ctx, scope, "", 1)
	p.fault.armed.Store(false)
	if !errors.As(err, new(identity.UnavailableError)) || unknown != (passwordpg.UserAnonymizePasswordResetCompletionOutputProgressResult{}) || !p.fault.hit.Load() {
		t.Fatal("lost successful COMMIT reply exposed a provisional reset output result", err)
	}
	fresh, err := features.UserAnonymizationPasswordResetCompletionOutputs()
	if err != nil {
		t.Fatal(err)
	}
	first, err := fresh.DurableProgress(ctx, scope)
	if err != nil || first.After != originals[0].original.CommandID || first.Exhausted || first.Held || first.UpdatedAt.IsZero() {
		t.Fatal("fresh worker did not recover the genuinely committed output boundary", err)
	}
	assertCustody(1)
	if got, err := fresh.SweepDurable(ctx, scope, "", 1); !errors.As(err, new(identity.ConflictError)) || got != (passwordpg.UserAnonymizePasswordResetCompletionOutputProgressResult{}) {
		t.Fatal("stale predecessor consumed the next independent output")
	}
	if got, err := fresh.DurableProgress(ctx, scope); err != nil || got != first {
		t.Fatal("stale retry advanced stored reset progress", err)
	}
	assertCustody(1)
	setReferenceResetCompletionOutputHold(t, ctx, f, scope, true)
	keepers.privacyEpoch++
	assertCustody(1)
	if got, err := fresh.DurableProgress(ctx, scope); err != nil || got != (kernel.UserAnonymizePasswordResetCompletionOutputProgress{Held: true}) {
		t.Fatal("current hold exposed previously committed reset progress", err)
	}
	if got, err := fresh.SweepDurable(ctx, scope, first.After, 1); err != nil || got != (passwordpg.UserAnonymizePasswordResetCompletionOutputProgressResult{Held: true}) {
		t.Fatal("current hold consumed the next reset completion", err)
	}
	assertCustody(1)
	setReferenceResetCompletionOutputHold(t, ctx, f, scope, false)
	assertCustody(1)
	if got, err := fresh.DurableProgress(ctx, scope); err != nil || got != first {
		t.Fatal("hold release changed the committed predecessor", err)
	}
	want := passwordpg.UserAnonymizePasswordResetCompletionOutputProgressResult{After: originals[1].original.CommandID, Exhausted: true, Disposed: 1}
	if got, err := fresh.SweepDurable(ctx, scope, first.After, 1); err != nil || got != want {
		t.Fatal("second genuine reset output did not commit family-only exhaustion", err)
	}
	last, err := fresh.DurableProgress(ctx, scope)
	if err != nil || last.After != want.After || !last.Exhausted || last.Held || last.UpdatedAt.Before(first.UpdatedAt) {
		t.Fatal("exhaustion did not retain the exact stored original", err)
	}
	if got, err := fresh.SweepDurable(ctx, scope, first.After, 1); !errors.As(err, new(identity.ConflictError)) || got != (passwordpg.UserAnonymizePasswordResetCompletionOutputProgressResult{}) {
		t.Fatal("exhaustion accepted a stale predecessor")
	}
	if got, err := fresh.SweepDurable(ctx, scope, last.After, 1); err != nil || got != (passwordpg.UserAnonymizePasswordResetCompletionOutputProgressResult{After: last.After, Exhausted: true}) {
		t.Fatal("exact exhausted retry repeated a reset output page", err)
	}
	if got, err := fresh.Sweep(ctx, scope, "", 1); err != nil || got != (reference.UserAnonymizationPasswordResetCompletionOutputSweepResult{NextAfter: originals[0].original.CommandID, More: true, Disposed: 1}) {
		t.Fatal("durable selection changed the compatibility Sweep", err)
	}
	if got, err := fresh.DurableProgress(ctx, scope); err != nil || got != last {
		t.Fatal("compatibility Sweep or exhausted retry changed durable progress", err)
	}
	assertCustody(2)
	reset, err := features.PasswordReset()
	if err != nil {
		t.Fatal(err)
	}
	for _, original := range originals {
		if retried, err := reset.ResetComplete(ctx, original.complete); !errors.As(err, new(identity.UnavailableError)) || retried.CommandID != original.original.CommandID || retried.Outcome != identity.CommitOutcomeUnknown || retried.CredentialVersion != 0 || retried.SessionsRevoked {
			t.Fatal("disposed output regenerated or fabricated an initiating reset receipt")
		}
		if recovered, err := reset.RecoverResetComplete(ctx, original.query, original.complete.Caller); err != nil || recovered != original.original {
			t.Fatal("durable output disposal changed original proof-free reset recovery", err)
		}
	}
	assertCustody(2)
}

func setReferenceResetCompletionOutputHold(t *testing.T, ctx context.Context, f liveStores, scope kernel.UserAnonymizeCascadeScope, held bool) {
	t.Helper()
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=$3,legal_hold_version=legal_hold_version+1,
 privacy_epoch=privacy_epoch+CASE WHEN $3 THEN 1 ELSE 0 END
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold<>$3`, string(scope.TenantID), string(scope.UserID), held)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("change only the real disposable target's current hold", err)
	}
}

type referenceResetCompletionDurableKeeperSnapshot struct {
	retained string
	// Hold placement advances this fence; each sweep must preserve it exactly.
	privacyEpoch uint64
}

func observeReferenceResetCompletionDurableKeepers(t *testing.T, ctx context.Context, f liveStores, scope kernel.UserAnonymizeCascadeScope, originals [2]referenceResetCompletionOutputOriginal) referenceResetCompletionDurableKeeperSnapshot {
	t.Helper()
	var pending bool
	var got referenceResetCompletionDurableKeeperSnapshot
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 u.status='suspended' AND u.privacy_disposition='anonymization-pending' AND a.state='pending',
 u.privacy_epoch::bigint,
 encode(sha256(convert_to(jsonb_build_object(
 'account',to_jsonb(u)-ARRAY['legal_hold','legal_hold_version','privacy_epoch'],
 'cascade',to_jsonb(a),
 'consumers',(SELECT jsonb_agg(to_jsonb(c)-ARRAY['password_reset_completion_output_after','password_reset_completion_output_exhausted','password_reset_completion_output_updated_at'] ORDER BY c.ordinal)
  FROM identity.user_anonymize_consumers c WHERE (c.tenant_id,c.cascade_id,c.generation)=(a.tenant_id,a.cascade_id,a.generation)),
 'other_outputs',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.command_id) FROM identity.commands c WHERE c.tenant_id=$1 AND c.command_id NOT IN($5,$6)),
 'inputs',(SELECT jsonb_agg(to_jsonb(m) ORDER BY m.command_id) FROM identity.request_key_mappings m WHERE m.tenant_id=$1),
 'replacements',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.command_id) FROM identity_password.replacements r WHERE r.tenant_id=$1)
 )::text,'UTF8')),'hex')
 FROM identity.users u JOIN identity.user_anonymize_cascades a USING(tenant_id,user_id)
 WHERE u.tenant_id=$1 AND u.user_id=$2 AND a.cascade_id=$3 AND a.generation=$4::text::numeric`,
		string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), originals[0].command, originals[1].command).Scan(&pending, &got.privacyEpoch, &got.retained); err != nil || !pending || got.privacyEpoch == 0 || len(got.retained) != 64 {
		t.Fatal("observe unchanged pending account, consumer, input and keeper custody", err)
	}
	return got
}
