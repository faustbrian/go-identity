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

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

func TestReferencePostgresUserAnonymizationPhoneResetRequestOutputDurable(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, phoneEnrollment: true, phonePassword: true, phoneTOTP: true,
		phonePasswordReset: true, mfaEnrollment: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizePhoneResetCompletionOutputs: true, anonymizePendingStatus: true,
		phoneResetRequestOutputs:                &referencePhoneResetRequestOutputFixture{},
		anonymizePhoneResetRequestOutputDurable: &referencePhoneResetRequestOutputDurableFixture{},
	}, true)
}

type referencePhoneResetRequestOutputDurableFixture struct {
	fault        completionCommitFault
	beforeCommit atomic.Bool
}

// Select only this family's actual progress UPDATE in the existing final-COMMIT
// transport. Every grant, SMS challenge, delivery and pending admission is real.
func (p *referencePhoneResetRequestOutputDurableFixture) tracePrimary(t *testing.T, ctx context.Context, pool *database.Pool) *database.Pool {
	t.Helper()
	traced, err := database.Connect(ctx, database.Config{DSN: pool.Raw().Config().ConnConfig.ConnString(), MaxConns: 4, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeDescribeExec
		c.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := p.fault.dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &referencePhoneResetRequestOutputCommitConn{completionCommitConn: conn.(*completionCommitConn), beforeCommit: &p.beforeCommit}, nil
		}
		return nil
	}})
	if err != nil {
		t.Fatal("owned phone request output fault connection unavailable")
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := traced.Close(bounded); err != nil {
			t.Error("owned phone request output fault connection cleanup failed")
		}
	})
	return traced
}

type referencePhoneResetRequestOutputCommitConn struct {
	*completionCommitConn
	beforeCommit    *atomic.Bool
	requestMutation atomic.Bool
}

func (c *referencePhoneResetRequestOutputCommitConn) Write(p []byte) (int, error) {
	if len(p) >= 5 && p[0] == 'Q' && bytes.EqualFold(p[5:], []byte("rollback\x00")) {
		c.requestMutation.Store(false)
	}
	if c.fault.armed.Load() && bytes.Contains(p, []byte("UPDATE identity.user_anonymize_consumers\n SET phone_reset_request_output_after=")) {
		c.requestMutation.Store(true)
		c.mutation.Store(true)
	}
	// pgx asyncClose may outlive the failed call. Keep the mutable request-only
	// choice atomic; the generic transport's beforeCommit profile stays false.
	if c.beforeCommit.Load() && c.fault.armed.Load() && c.requestMutation.Load() && len(p) >= 5 && p[0] == 'Q' && bytes.EqualFold(p[5:], []byte("commit\x00")) && c.fault.hit.CompareAndSwap(false, true) {
		_ = c.Conn.Close()
		return 0, io.ErrUnexpectedEOF
	}
	return c.completionCommitConn.Write(p)
}

type referencePhoneResetRequestDurableOriginal struct {
	command        identity.CommandID
	key            []byte
	assertRecovery func()
}

type referencePhoneResetRequestDurableSnapshot struct {
	retained, output string
	generated        bool
	marked           bool
}

func (p *referencePhoneResetRequestOutputDurableFixture) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, scope kernel.UserAnonymizeCascadeScope, completion identity.RecoveryQuery, caller authorization.DecisionContext) {
	t.Helper()
	if p == nil || completion.TenantID != scope.TenantID || completion.UserID != scope.UserID || completion.OperationID != "identity.phone.password-reset-complete" {
		t.Fatal("durable phone request witness requires the genuine completion and pending scope")
	}
	originals := referencePhoneResetRequestDurableOriginals(t, ctx, f, features, scope, completion, caller)
	commandIDs := []string{string(originals[0].command), string(originals[1].command)}
	worker, err := features.UserAnonymizationPhoneResetRequestOutputs()
	if err != nil {
		t.Fatal(err)
	}
	if input, err := features.UserAnonymizationPhoneResetRequestInputs(); input != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("durable phone request output selection activated independent input disposal", err)
	}
	observe := func(index int) referencePhoneResetRequestDurableSnapshot {
		t.Helper()
		var got referencePhoneResetRequestDurableSnapshot
		if err := f.pool.Raw().QueryRow(ctx, referencePhoneResetRequestOutputCustodySQL,
			string(scope.TenantID), originals[index].key, string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), commandIDs).
			Scan(&got.retained, &got.output, &got.generated, &got.marked); err != nil || len(got.retained) != 64 || len(got.output) != 64 {
			t.Fatal("observe original phone request output and native custody", err)
		}
		return got
	}
	before := [2]referencePhoneResetRequestDurableSnapshot{observe(0), observe(1)}
	for _, original := range before {
		if !original.generated || original.marked {
			t.Fatal("both genuine original phone request outputs must exist before durable dispatch")
		}
	}
	keepers := observeReferencePhoneResetRequestDurableKeepers(t, ctx, f, scope)
	assertCustody := func(disposed int) {
		t.Helper()
		for i, original := range originals {
			after := observe(i)
			wantDisposed := i < disposed
			if after.retained != before[i].retained || after.generated == wantDisposed || after.marked != wantDisposed || (after.output != before[i].output) != wantDisposed {
				t.Fatal("durable phone request dispatch changed retained input, another family or an unvisited output")
			}
			original.assertRecovery()
		}
		if got := observeReferencePhoneResetRequestDurableKeepers(t, ctx, f, scope); got != keepers {
			t.Fatal("phone request output progress changed pending admission, consumer acknowledgement, input custody or account status")
		}
	}
	setReferenceResetCompletionOutputHold(t, ctx, f, scope, true)
	keepers.privacyEpoch++
	if got, err := worker.DurableProgress(ctx, scope); err != nil || got != (kernel.UserAnonymizePhoneResetRequestOutputProgress{Held: true}) {
		t.Fatal("held durable phone request observation exposed scheduling state", err)
	}
	if got, err := worker.SweepDurable(ctx, scope, "", 1); err != nil || got != (passwordpg.UserAnonymizePhoneResetRequestOutputProgressResult{Held: true}) {
		t.Fatal("held durable phone request dispatch did not preserve original output", err)
	}
	stale := scope
	stale.Generation++
	if got, err := worker.DurableProgress(ctx, stale); err == nil || got != (kernel.UserAnonymizePhoneResetRequestOutputProgress{}) {
		t.Fatal("held durable phone request progress admitted a stale generation")
	}
	assertCustody(0)
	setReferenceResetCompletionOutputHold(t, ctx, f, scope, false)
	if got, err := worker.DurableProgress(ctx, scope); err != nil || got != (kernel.UserAnonymizePhoneResetRequestOutputProgress{}) {
		t.Fatal("newly selected durable phone request family lost its empty text predecessor", err)
	}

	p.beforeCommit.Store(true)
	p.fault.armed.Store(true)
	failed, err := worker.SweepDurable(ctx, scope, "", 1)
	p.fault.armed.Store(false)
	if !errors.As(err, new(identity.UnavailableError)) || failed != (passwordpg.UserAnonymizePhoneResetRequestOutputProgressResult{}) || !p.fault.hit.Load() {
		t.Fatal("failed commit exposed provisional phone request output counts or cursor", err)
	}
	fresh, err := features.UserAnonymizationPhoneResetRequestOutputs()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := fresh.DurableProgress(ctx, scope); err != nil || got != (kernel.UserAnonymizePhoneResetRequestOutputProgress{}) {
		t.Fatal("rolled-back phone request output advanced durable progress", err)
	}
	assertCustody(0)

	p.beforeCommit.Store(false)
	p.fault.hit.Store(false)
	p.fault.armed.Store(true)
	unknown, err := fresh.SweepDurable(ctx, scope, "", 1)
	p.fault.armed.Store(false)
	if !errors.As(err, new(identity.UnavailableError)) || unknown != (passwordpg.UserAnonymizePhoneResetRequestOutputProgressResult{}) || !p.fault.hit.Load() {
		t.Fatal("lost successful COMMIT reply exposed a provisional phone request output result", err)
	}
	restarted, err := features.UserAnonymizationPhoneResetRequestOutputs()
	if err != nil {
		t.Fatal(err)
	}
	first, err := restarted.DurableProgress(ctx, scope)
	if err != nil || first.After != originals[0].command || first.Exhausted || first.Held || first.UpdatedAt.IsZero() {
		t.Fatal("fresh phone request worker did not recover the genuine first text-cursor boundary", err)
	}
	assertCustody(1)
	if got, err := restarted.SweepDurable(ctx, scope, "", 1); !errors.As(err, new(identity.ConflictError)) || got != (passwordpg.UserAnonymizePhoneResetRequestOutputProgressResult{}) {
		t.Fatal("stale predecessor consumed the next genuine phone request output")
	}
	setReferenceResetCompletionOutputHold(t, ctx, f, scope, true)
	keepers.privacyEpoch++
	if got, err := restarted.DurableProgress(ctx, scope); err != nil || got != (kernel.UserAnonymizePhoneResetRequestOutputProgress{Held: true}) {
		t.Fatal("current hold exposed committed phone request progress", err)
	}
	if got, err := restarted.SweepDurable(ctx, scope, first.After, 1); err != nil || got != (passwordpg.UserAnonymizePhoneResetRequestOutputProgressResult{Held: true}) {
		t.Fatal("current hold consumed the next genuine phone request output", err)
	}
	assertCustody(1)
	setReferenceResetCompletionOutputHold(t, ctx, f, scope, false)
	if got, err := restarted.DurableProgress(ctx, scope); err != nil || got != first {
		t.Fatal("hold or stale retry changed committed phone request progress", err)
	}
	want := passwordpg.UserAnonymizePhoneResetRequestOutputProgressResult{After: originals[1].command, Exhausted: true, Disposed: 1}
	if got, err := restarted.SweepDurable(ctx, scope, first.After, 1); err != nil || got != want {
		t.Fatal("second genuine phone request output did not commit family-only exhaustion", err)
	}
	last, err := restarted.DurableProgress(ctx, scope)
	if err != nil || last.After != want.After || !last.Exhausted || last.Held || last.UpdatedAt.Before(first.UpdatedAt) {
		t.Fatal("phone request exhaustion lost the exact stored original text cursor", err)
	}
	if got, err := restarted.SweepDurable(ctx, scope, first.After, 1); !errors.As(err, new(identity.ConflictError)) || got != (passwordpg.UserAnonymizePhoneResetRequestOutputProgressResult{}) {
		t.Fatal("exhausted phone request output accepted a stale predecessor")
	}
	if got, err := restarted.SweepDurable(ctx, scope, last.After, 1); err != nil || got != (passwordpg.UserAnonymizePhoneResetRequestOutputProgressResult{After: last.After, Exhausted: true}) {
		t.Fatal("exact exhausted retry repeated a phone request output page", err)
	}
	if got, err := restarted.Sweep(ctx, scope, "", 1); err != nil || got != (reference.UserAnonymizationPhoneResetRequestOutputSweepResult{NextAfter: first.After}) {
		t.Fatal("durable phone request selection changed the compatibility Sweep's inspected window", err)
	}
	if got, err := restarted.Sweep(ctx, scope, first.After, 1); err != nil || got != (reference.UserAnonymizationPhoneResetRequestOutputSweepResult{NextAfter: last.After, Drained: true}) {
		t.Fatal("compatibility phone request continuation repeated output disposal or lost its final window", err)
	}
	if got, err := restarted.Sweep(ctx, scope, last.After, 1); err != nil || got != (reference.UserAnonymizationPhoneResetRequestOutputSweepResult{Drained: true}) {
		t.Fatal("compatibility phone request cursor did not drain without repeating work", err)
	}
	if got, err := restarted.DurableProgress(ctx, scope); err != nil || got != last {
		t.Fatal("compatibility Sweep or exhausted retry changed durable phone request progress", err)
	}
	assertCustody(2)
}

func referencePhoneResetRequestDurableOriginals(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, scope kernel.UserAnonymizeCascadeScope, completion identity.RecoveryQuery, caller authorization.DecisionContext) [2]referencePhoneResetRequestDurableOriginal {
	t.Helper()
	rows, err := f.pool.Raw().Query(ctx, `SELECT g.origin_command_id,
 j.state='committed' AND j.terminal_class='committed' AND j.preparation_profile=2
 AND j.command_plan IS NOT NULL AND j.preparation_ciphertext IS NOT NULL
 AND j.preparation_ciphertext_generation=j.preparation_started_generation
 AND NOT k.retired AND g.origin_fingerprint=k.fingerprint AND g.origin_generation=j.generation
 AND (SELECT count(*) FROM public.capability_identity_one_use other WHERE other.tenant_id=g.tenant_id AND other.subject_id=g.subject_id
  AND other.purpose=g.purpose AND other.origin_command_id=g.origin_command_id)=1
 FROM public.capability_identity_one_use g
 JOIN identity.commands j ON j.tenant_id=g.tenant_id AND j.purpose='identity.phone.password-reset-request'
 AND j.command_id=decode(translate(g.origin_command_id,'-_','+/')||'==','base64')
 JOIN identity.identity_command_id_claims k ON (k.tenant_id,k.purpose,k.command_id)=(j.tenant_id,j.purpose,j.command_id)
 WHERE g.tenant_id=$1 AND g.subject_id=$2 AND g.purpose='identity.phone.password-reset-complete'
 ORDER BY g.origin_command_id COLLATE "C" LIMIT 3`, string(scope.TenantID), string(scope.UserID))
	if err != nil {
		t.Fatal("read genuine original phone requests", err)
	}
	var originals []referencePhoneResetRequestDurableOriginal
	for rows.Next() {
		var id string
		var eligible bool
		if err := rows.Scan(&id, &eligible); err != nil || !eligible {
			rows.Close()
			t.Fatal("original phone request lacks committed output and canonical grant custody", err)
		}
		command, err := identity.ParseCommandID(id)
		if err != nil || len(originals) > 0 && id <= string(originals[len(originals)-1].command) {
			rows.Close()
			t.Fatal("genuine request origins lost canonical C-text ordering", err)
		}
		key, err := base64.RawURLEncoding.Strict().DecodeString(id)
		if err != nil {
			rows.Close()
			t.Fatal(err)
		}
		originals = append(originals, referencePhoneResetRequestDurableOriginal{command: command, key: key})
	}
	err = rows.Err()
	rows.Close()
	if err != nil || len(originals) != 2 {
		t.Fatal("durable phone request witness requires exactly two genuine originals for the same target", len(originals), err)
	}
	caller = caller.Clone()
	caller.Request.Action = "identity.phone.password-reset-request"
	reset, err := features.PhonePasswordReset()
	if err != nil {
		t.Fatal(err)
	}
	for i := range originals {
		query := completion
		query.CommandID, query.RecordID, query.OperationID = originals[i].command, string(originals[i].command), "identity.phone.password-reset-request"
		original, err := reset.RecoverPasswordResetRequest(ctx, query, caller)
		if err != nil || original.CommandID != query.CommandID || original.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("genuine original phone request safe recovery unavailable", err)
		}
		originals[i].assertRecovery = func() {
			t.Helper()
			if got, err := reset.RecoverPasswordResetRequest(ctx, query, caller); err != nil || got != original {
				t.Fatal("durable generated-output sweep changed an original proof-free phone request receipt", err)
			}
		}
	}
	return [2]referencePhoneResetRequestDurableOriginal{originals[0], originals[1]}
}

type referencePhoneResetRequestDurableKeeperSnapshot struct {
	retained     string
	privacyEpoch uint64
}

func observeReferencePhoneResetRequestDurableKeepers(t *testing.T, ctx context.Context, f liveStores, scope kernel.UserAnonymizeCascadeScope) referencePhoneResetRequestDurableKeeperSnapshot {
	t.Helper()
	var pending bool
	var got referencePhoneResetRequestDurableKeeperSnapshot
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 u.status='suspended' AND u.privacy_disposition='anonymization-pending' AND a.state='pending',
 u.privacy_epoch::bigint,
 encode(sha256(convert_to(jsonb_build_object(
 'account',to_jsonb(u)-ARRAY['legal_hold','legal_hold_version','privacy_epoch'],
 'cascade',to_jsonb(a),
 'consumers',(SELECT jsonb_agg(to_jsonb(c)-ARRAY['phone_reset_request_output_after','phone_reset_request_output_exhausted','phone_reset_request_output_updated_at'] ORDER BY c.ordinal)
  FROM identity.user_anonymize_consumers c WHERE (c.tenant_id,c.cascade_id,c.generation)=(a.tenant_id,a.cascade_id,a.generation)),
 'inputs',(SELECT jsonb_agg(to_jsonb(m) ORDER BY m.command_id) FROM identity.request_key_mappings m WHERE m.tenant_id=$1)
 )::text,'UTF8')),'hex')
 FROM identity.users u JOIN identity.user_anonymize_cascades a USING(tenant_id,user_id)
 WHERE u.tenant_id=$1 AND u.user_id=$2 AND a.cascade_id=$3 AND a.generation=$4::text::numeric`,
		string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)).Scan(&pending, &got.privacyEpoch, &got.retained); err != nil || !pending || got.privacyEpoch == 0 || len(got.retained) != 64 {
		t.Fatal("observe unchanged pending phone request account, consumers and original input custody", err)
	}
	return got
}
