//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

func TestReferencePostgresUserAnonymizationPasswordResetRequestOutputDurable(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeQueuedResetDelivery: true, anonymizePasswordResetRequestOutputs: true,
		anonymizePasswordResetRequestOutputDurable: &referenceResetRequestOutputDurableFixture{},
	}, true)
}

type referenceResetRequestOutputDurableFixture struct {
	fault        completionCommitFault
	beforeCommit atomic.Bool
}

// Select only this family's actual progress UPDATE in the existing final-COMMIT
// transport. Every grant, retired delivery and pending admission remains real.
func (p *referenceResetRequestOutputDurableFixture) tracePrimary(t *testing.T, ctx context.Context, pool *database.Pool) *database.Pool {
	t.Helper()
	traced, err := database.Connect(ctx, database.Config{DSN: pool.Raw().Config().ConnConfig.ConnString(), MaxConns: 4, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeDescribeExec
		c.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := p.fault.dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &referenceResetRequestOutputCommitConn{completionCommitConn: conn.(*completionCommitConn), beforeCommit: &p.beforeCommit}, nil
		}
		return nil
	}})
	if err != nil {
		t.Fatal("owned reset-request output fault connection unavailable")
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := traced.Close(bounded); err != nil {
			t.Error("owned reset-request output fault connection cleanup failed")
		}
	})
	return traced
}

type referenceResetRequestOutputCommitConn struct {
	*completionCommitConn
	beforeCommit    *atomic.Bool
	requestMutation atomic.Bool
}

func (c *referenceResetRequestOutputCommitConn) Write(p []byte) (int, error) {
	if len(p) >= 5 && p[0] == 'Q' && bytes.EqualFold(p[5:], []byte("rollback\x00")) {
		c.requestMutation.Store(false)
	}
	if c.fault.armed.Load() && bytes.Contains(p, []byte("UPDATE identity.user_anonymize_consumers\n SET password_reset_request_output_after=")) {
		c.requestMutation.Store(true)
		c.mutation.Store(true)
	}
	// pgx may finish asyncClose after the failed call returns. Keep this
	// fixture's mutable commit choice atomic instead of changing the generic
	// transport's immutable profile while that connection is still unwinding.
	if c.beforeCommit.Load() && c.fault.armed.Load() && c.requestMutation.Load() && len(p) >= 5 && p[0] == 'Q' && bytes.EqualFold(p[5:], []byte("commit\x00")) && c.fault.hit.CompareAndSwap(false, true) {
		_ = c.Conn.Close()
		return 0, io.ErrUnexpectedEOF
	}
	return c.completionCommitConn.Write(p)
}

func (p *referenceResetRequestOutputDurableFixture) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, scope kernel.UserAnonymizeCascadeScope, command identity.CommandID) {
	t.Helper()
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(command))
	if p == nil || err != nil || len(key) != 16 {
		t.Fatal("durable reset-request witness requires the original native command")
	}
	worker, err := features.UserAnonymizationPasswordResetRequestOutputs()
	if err != nil {
		t.Fatal(err)
	}
	observe := func() referenceResetRequestOutputSnapshot {
		t.Helper()
		var got referenceResetRequestOutputSnapshot
		var original, pending bool
		if err := f.pool.Raw().QueryRow(ctx, referenceResetRequestOutputCustodySQL,
			string(scope.TenantID), key, string(scope.UserID), string(command), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)).Scan(
			&original, &pending, &got.retainedDigest, &got.outputDigest, &got.generated, &got.marked, &got.exactMarker); err != nil || !original || !pending || len(got.retainedDigest) != 64 || len(got.outputDigest) != 64 {
			t.Fatal("original reset request lost native grant, retired delivery, retained custody or pending admission", err)
		}
		return got
	}
	before := observe()
	if !before.generated || before.marked || before.exactMarker {
		t.Fatal("genuine reset request lost generated output before durable dispatch")
	}
	keepers := observeReferenceResetRequestOutputDurableKeepers(t, ctx, f, scope, key)
	assertCustody := func(disposed bool) {
		t.Helper()
		after := observe()
		if after.retainedDigest != before.retainedDigest || after.generated == disposed || after.marked != disposed || after.exactMarker != disposed || (after.outputDigest != before.outputDigest) != disposed {
			t.Fatal("durable reset-request dispatch changed retained custody or the wrong output")
		}
		if got := observeReferenceResetRequestOutputDurableKeepers(t, ctx, f, scope, key); got != keepers {
			t.Fatal("request output progress changed inputs, delivery, another family, pending admission, consumer acknowledgement or account status")
		}
	}
	setReferenceResetCompletionOutputHold(t, ctx, f, scope, true)
	keepers.privacyEpoch++
	if got, err := worker.DurableProgress(ctx, scope); err != nil || got != (kernel.UserAnonymizePasswordResetRequestOutputProgress{Held: true}) {
		t.Fatal("held durable reset-request observation exposed scheduling state", err)
	}
	if got, err := worker.SweepDurable(ctx, scope, "", 1); err != nil || got != (passwordpg.UserAnonymizePasswordResetRequestOutputProgressResult{Held: true}) {
		t.Fatal("held durable reset-request dispatch did not preserve original output", err)
	}
	stale := scope
	stale.Generation++
	if got, err := worker.DurableProgress(ctx, stale); err == nil || got != (kernel.UserAnonymizePasswordResetRequestOutputProgress{}) {
		t.Fatal("held durable reset-request progress admitted a stale generation")
	}
	assertCustody(false)
	setReferenceResetCompletionOutputHold(t, ctx, f, scope, false)
	assertCustody(false)
	if got, err := worker.DurableProgress(ctx, scope); err != nil || got != (kernel.UserAnonymizePasswordResetRequestOutputProgress{}) {
		t.Fatal("newly selected durable reset-request family lost its empty text predecessor", err)
	}

	p.beforeCommit.Store(true)
	p.fault.armed.Store(true)
	failed, err := worker.SweepDurable(ctx, scope, "", 1)
	p.fault.armed.Store(false)
	if !errors.As(err, new(identity.UnavailableError)) || failed != (passwordpg.UserAnonymizePasswordResetRequestOutputProgressResult{}) || !p.fault.hit.Load() {
		t.Fatal("failed commit exposed provisional reset-request output counts or cursor", err)
	}
	fresh, err := features.UserAnonymizationPasswordResetRequestOutputs()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := fresh.DurableProgress(ctx, scope); err != nil || got != (kernel.UserAnonymizePasswordResetRequestOutputProgress{}) {
		t.Fatal("rolled-back request output advanced durable progress", err)
	}
	assertCustody(false)

	p.beforeCommit.Store(false)
	p.fault.hit.Store(false)
	p.fault.armed.Store(true)
	unknown, err := fresh.SweepDurable(ctx, scope, "", 1)
	p.fault.armed.Store(false)
	if !errors.As(err, new(identity.UnavailableError)) || unknown != (passwordpg.UserAnonymizePasswordResetRequestOutputProgressResult{}) || !p.fault.hit.Load() {
		t.Fatal("lost successful COMMIT reply exposed a provisional reset-request output result", err)
	}
	restarted, err := features.UserAnonymizationPasswordResetRequestOutputs()
	if err != nil {
		t.Fatal(err)
	}
	last, err := restarted.DurableProgress(ctx, scope)
	if err != nil || last.After != command || !last.Exhausted || last.Held || last.UpdatedAt.IsZero() {
		t.Fatal("fresh reset-request worker did not recover the genuinely committed text cursor boundary", err)
	}
	assertCustody(true)
	if got, err := restarted.SweepDurable(ctx, scope, "", 1); !errors.As(err, new(identity.ConflictError)) || got != (passwordpg.UserAnonymizePasswordResetRequestOutputProgressResult{}) {
		t.Fatal("exhausted reset-request output accepted the stale predecessor")
	}
	if got, err := restarted.DurableProgress(ctx, scope); err != nil || got != last {
		t.Fatal("stale retry advanced stored reset-request output progress", err)
	}
	setReferenceResetCompletionOutputHold(t, ctx, f, scope, true)
	keepers.privacyEpoch++
	assertCustody(true)
	if got, err := restarted.DurableProgress(ctx, scope); err != nil || got != (kernel.UserAnonymizePasswordResetRequestOutputProgress{Held: true}) {
		t.Fatal("current hold exposed previously committed reset-request progress", err)
	}
	if got, err := restarted.SweepDurable(ctx, scope, last.After, 1); err != nil || got != (passwordpg.UserAnonymizePasswordResetRequestOutputProgressResult{Held: true}) {
		t.Fatal("current hold exposed exhausted reset-request progress", err)
	}
	assertCustody(true)
	setReferenceResetCompletionOutputHold(t, ctx, f, scope, false)
	if got, err := restarted.SweepDurable(ctx, scope, last.After, 1); err != nil || got != (passwordpg.UserAnonymizePasswordResetRequestOutputProgressResult{After: last.After, Exhausted: true}) {
		t.Fatal("exact exhausted retry repeated a reset-request output page", err)
	}
	if got, err := restarted.Sweep(ctx, scope, "", 1); err != nil || got != (reference.UserAnonymizationPasswordResetRequestOutputSweepResult{NextAfter: command, Disposed: 1}) {
		t.Fatal("durable reset-request selection changed compatibility Sweep", err)
	}
	if got, err := restarted.Sweep(ctx, scope, command, 1); err != nil || got != (reference.UserAnonymizationPasswordResetRequestOutputSweepResult{}) {
		t.Fatal("compatibility reset-request cursor did not drain without repeating work", err)
	}
	if got, err := restarted.DurableProgress(ctx, scope); err != nil || got != last {
		t.Fatal("compatibility Sweep or exhausted retry changed durable reset-request progress", err)
	}
	assertCustody(true)
}

type referenceResetRequestOutputDurableKeeperSnapshot struct {
	retained     string
	privacyEpoch uint64
}

func observeReferenceResetRequestOutputDurableKeepers(t *testing.T, ctx context.Context, f liveStores, scope kernel.UserAnonymizeCascadeScope, command []byte) referenceResetRequestOutputDurableKeeperSnapshot {
	t.Helper()
	var pending bool
	var got referenceResetRequestOutputDurableKeeperSnapshot
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 u.status='suspended' AND u.privacy_disposition='anonymization-pending' AND a.state='pending',
 u.privacy_epoch::bigint,
 encode(sha256(convert_to(jsonb_build_object(
 'account',to_jsonb(u)-ARRAY['legal_hold','legal_hold_version','privacy_epoch'],
 'cascade',to_jsonb(a),
 'consumers',(SELECT jsonb_agg(to_jsonb(c)-ARRAY['password_reset_request_output_after','password_reset_request_output_exhausted','password_reset_request_output_updated_at'] ORDER BY c.ordinal)
  FROM identity.user_anonymize_consumers c WHERE (c.tenant_id,c.cascade_id,c.generation)=(a.tenant_id,a.cascade_id,a.generation)),
 'other_outputs',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.command_id) FROM identity.commands c WHERE c.tenant_id=$1 AND c.command_id<>$5),
 'inputs',(SELECT jsonb_agg(to_jsonb(m) ORDER BY m.command_id) FROM identity.request_key_mappings m WHERE m.tenant_id=$1),
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY g.capability_id) FROM public.capability_identity_one_use g WHERE g.tenant_id=$1),
 'delivery',(SELECT jsonb_agg(to_jsonb(d) ORDER BY d.deployment,d.effect_id) FROM identity.delivery_intents d WHERE d.tenant_id=$1),
 'replacements',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.command_id) FROM identity_password.replacements r WHERE r.tenant_id=$1)
 )::text,'UTF8')),'hex')
 FROM identity.users u JOIN identity.user_anonymize_cascades a USING(tenant_id,user_id)
 WHERE u.tenant_id=$1 AND u.user_id=$2 AND a.cascade_id=$3 AND a.generation=$4::text::numeric`,
		string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), command).Scan(&pending, &got.privacyEpoch, &got.retained); err != nil || !pending || got.privacyEpoch == 0 || len(got.retained) != 64 {
		t.Fatal("observe unchanged pending request account, consumers, input, delivery and keeper custody", err)
	}
	return got
}
