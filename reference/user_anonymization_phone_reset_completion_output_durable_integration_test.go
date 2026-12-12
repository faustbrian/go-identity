//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/phone"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

func TestReferencePostgresUserAnonymizationPhoneResetCompletionOutputDurable(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, phoneEnrollment: true, phonePassword: true, phoneTOTP: true,
		phonePasswordReset: true, mfaEnrollment: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizePhoneResetCompletionOutputs: true, anonymizePendingStatus: true,
		anonymizePhoneResetCompletionOutputDurable: &referencePhoneResetCompletionOutputDurableFixture{},
	}, true)
}

type referencePhoneResetCompletionOutputDurableFixture struct{ fault completionCommitFault }

// Select only this family's actual progress UPDATE in the existing final-COMMIT
// transport. Every output, original receipt and pending admission remains real.
func (p *referencePhoneResetCompletionOutputDurableFixture) tracePrimary(t *testing.T, ctx context.Context, pool *database.Pool) *database.Pool {
	t.Helper()
	traced, err := database.Connect(ctx, database.Config{DSN: pool.Raw().Config().ConnConfig.ConnString(), MaxConns: 4, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeDescribeExec
		c.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := p.fault.dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &referencePhoneResetCompletionOutputCommitConn{completionCommitConn: conn.(*completionCommitConn)}, nil
		}
		return nil
	}})
	if err != nil {
		t.Fatal("owned phone reset-output fault connection unavailable")
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := traced.Close(bounded); err != nil {
			t.Error("owned phone reset-output fault connection cleanup failed")
		}
	})
	return traced
}

type referencePhoneResetCompletionOutputCommitConn struct{ *completionCommitConn }

func (c *referencePhoneResetCompletionOutputCommitConn) Write(p []byte) (int, error) {
	if c.fault.armed.Load() && bytes.Contains(p, []byte("UPDATE identity.user_anonymize_consumers\n SET phone_reset_completion_output_after=")) {
		c.mutation.Store(true)
	}
	return c.completionCommitConn.Write(p)
}

func (p *referencePhoneResetCompletionOutputDurableFixture) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, scope kernel.UserAnonymizeCascadeScope, actor identity.UserID, original phone.PasswordResetCompleteResult, query identity.RecoveryQuery, caller authorization.DecisionContext, replayAfterErasure func(*testing.T)) {
	t.Helper()
	if p == nil || original.Validate() != nil || original.Outcome != identity.CommitOutcomeCommitted || original.CommandID != query.CommandID ||
		query.OperationID != "identity.phone.password-reset-complete" || query.TenantID != scope.TenantID || query.UserID != scope.UserID || replayAfterErasure == nil {
		t.Fatal("durable phone witness requires the genuine original completion and pending scope")
	}
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(original.CommandID))
	if err != nil || len(command) != 16 {
		t.Fatal("genuine phone completion lost its native command identity")
	}
	worker, err := features.UserAnonymizationPhoneResetCompletionOutputs()
	if err != nil {
		t.Fatal(err)
	}
	reset, err := features.PhonePasswordReset()
	if err != nil {
		t.Fatal(err)
	}
	observe := func() referenceResetCompletionOutputSnapshot {
		t.Helper()
		var got referenceResetCompletionOutputSnapshot
		if err := f.pool.Raw().QueryRow(ctx, referencePhoneResetCompletionOutputCustodySQL,
			string(scope.TenantID), command, string(scope.UserID), string(actor), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)).
			Scan(&got.retained, &got.output, &got.generated, &got.marked); err != nil || len(got.retained) != 64 || len(got.output) != 64 {
			t.Fatal("observe original phone output and retained native custody", err)
		}
		return got
	}
	before := observe()
	if !before.generated || before.marked {
		t.Fatal("genuine phone completion lost its generated output before durable dispatch")
	}
	keepers := observeReferencePhoneResetCompletionDurableKeepers(t, ctx, f, scope, command)
	assertCustody := func(disposed bool) {
		t.Helper()
		after := observe()
		if after.retained != before.retained || after.generated == disposed || after.marked != disposed || (after.output != before.output) != disposed {
			t.Fatal("durable phone dispatch changed retained custody or the wrong output")
		}
		if got := observeReferencePhoneResetCompletionDurableKeepers(t, ctx, f, scope, command); got != keepers {
			t.Fatal("phone output progress changed inputs, another family, pending admission, consumer acknowledgement or account status")
		}
		if recovered, err := reset.RecoverPasswordResetComplete(ctx, query, caller); err != nil || recovered != original {
			t.Fatal("durable phone output disposal changed original proof-free recovery", err)
		}
	}
	if got, err := worker.DurableProgress(ctx, scope); err != nil || got != (kernel.UserAnonymizePhoneResetCompletionOutputProgress{Held: true}) {
		t.Fatal("held durable phone observation exposed scheduling state", err)
	}
	if got, err := worker.SweepDurable(ctx, scope, "", 1); err != nil || got != (passwordpg.UserAnonymizePhoneResetCompletionOutputProgressResult{Held: true}) {
		t.Fatal("held durable phone dispatch did not preserve original output", err)
	}
	stale := scope
	stale.Generation++
	if got, err := worker.DurableProgress(ctx, stale); err == nil || got != (kernel.UserAnonymizePhoneResetCompletionOutputProgress{}) {
		t.Fatal("held durable phone progress admitted a stale generation")
	}
	assertCustody(false)
	setReferenceResetCompletionOutputHold(t, ctx, f, scope, false)
	assertCustody(false)
	if got, err := worker.DurableProgress(ctx, scope); err != nil || got != (kernel.UserAnonymizePhoneResetCompletionOutputProgress{}) {
		t.Fatal("newly selected durable phone family lost its empty predecessor", err)
	}

	p.fault.beforeCommit = true
	p.fault.armed.Store(true)
	failed, err := worker.SweepDurable(ctx, scope, "", 1)
	p.fault.armed.Store(false)
	if !errors.As(err, new(identity.UnavailableError)) || failed != (passwordpg.UserAnonymizePhoneResetCompletionOutputProgressResult{}) || !p.fault.hit.Load() {
		t.Fatal("failed commit exposed provisional phone output counts or cursor", err)
	}
	fresh, err := features.UserAnonymizationPhoneResetCompletionOutputs()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := fresh.DurableProgress(ctx, scope); err != nil || got != (kernel.UserAnonymizePhoneResetCompletionOutputProgress{}) {
		t.Fatal("rolled-back phone output advanced durable progress", err)
	}
	assertCustody(false)

	p.fault.beforeCommit = false
	p.fault.hit.Store(false)
	p.fault.armed.Store(true)
	unknown, err := fresh.SweepDurable(ctx, scope, "", 1)
	p.fault.armed.Store(false)
	if !errors.As(err, new(identity.UnavailableError)) || unknown != (passwordpg.UserAnonymizePhoneResetCompletionOutputProgressResult{}) || !p.fault.hit.Load() {
		t.Fatal("lost successful COMMIT reply exposed a provisional phone output result", err)
	}
	restarted, err := features.UserAnonymizationPhoneResetCompletionOutputs()
	if err != nil {
		t.Fatal(err)
	}
	last, err := restarted.DurableProgress(ctx, scope)
	if err != nil || last.After != original.CommandID || !last.Exhausted || last.Held || last.UpdatedAt.IsZero() {
		t.Fatal("fresh phone worker did not recover the genuinely committed output boundary", err)
	}
	assertCustody(true)
	if got, err := restarted.SweepDurable(ctx, scope, "", 1); !errors.As(err, new(identity.ConflictError)) || got != (passwordpg.UserAnonymizePhoneResetCompletionOutputProgressResult{}) {
		t.Fatal("exhausted phone output accepted the stale predecessor")
	}
	if got, err := restarted.DurableProgress(ctx, scope); err != nil || got != last {
		t.Fatal("stale retry advanced stored phone output progress", err)
	}
	setReferenceResetCompletionOutputHold(t, ctx, f, scope, true)
	keepers.privacyEpoch++
	assertCustody(true)
	if got, err := restarted.DurableProgress(ctx, scope); err != nil || got != (kernel.UserAnonymizePhoneResetCompletionOutputProgress{Held: true}) {
		t.Fatal("current hold exposed previously committed phone progress", err)
	}
	if got, err := restarted.SweepDurable(ctx, scope, last.After, 1); err != nil || got != (passwordpg.UserAnonymizePhoneResetCompletionOutputProgressResult{Held: true}) {
		t.Fatal("current hold exposed exhausted phone progress", err)
	}
	assertCustody(true)
	setReferenceResetCompletionOutputHold(t, ctx, f, scope, false)
	if got, err := restarted.SweepDurable(ctx, scope, last.After, 1); err != nil || got != (passwordpg.UserAnonymizePhoneResetCompletionOutputProgressResult{After: last.After, Exhausted: true}) {
		t.Fatal("exact exhausted retry repeated a phone output page", err)
	}
	if got, err := restarted.Sweep(ctx, scope, "", 1); err != nil || got != (reference.UserAnonymizationPasswordResetCompletionOutputSweepResult{NextAfter: original.CommandID, Disposed: 1}) {
		t.Fatal("durable phone selection changed compatibility Sweep", err)
	}
	if got, err := restarted.Sweep(ctx, scope, original.CommandID, 1); err != nil || got != (reference.UserAnonymizationPasswordResetCompletionOutputSweepResult{}) {
		t.Fatal("compatibility phone cursor did not drain without repeating work", err)
	}
	if got, err := restarted.DurableProgress(ctx, scope); err != nil || got != last {
		t.Fatal("compatibility Sweep or exhausted retry changed durable phone progress", err)
	}
	replayAfterErasure(t)
	assertCustody(true)
}

type referencePhoneResetCompletionDurableKeeperSnapshot struct {
	retained     string
	privacyEpoch uint64
}

func observeReferencePhoneResetCompletionDurableKeepers(t *testing.T, ctx context.Context, f liveStores, scope kernel.UserAnonymizeCascadeScope, command []byte) referencePhoneResetCompletionDurableKeeperSnapshot {
	t.Helper()
	var pending bool
	var got referencePhoneResetCompletionDurableKeeperSnapshot
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 u.status='suspended' AND u.privacy_disposition='anonymization-pending' AND a.state='pending',
 u.privacy_epoch::bigint,
 encode(sha256(convert_to(jsonb_build_object(
 'account',to_jsonb(u)-ARRAY['legal_hold','legal_hold_version','privacy_epoch'],
 'cascade',to_jsonb(a),
 'consumers',(SELECT jsonb_agg(to_jsonb(c)-ARRAY['phone_reset_completion_output_after','phone_reset_completion_output_exhausted','phone_reset_completion_output_updated_at'] ORDER BY c.ordinal)
  FROM identity.user_anonymize_consumers c WHERE (c.tenant_id,c.cascade_id,c.generation)=(a.tenant_id,a.cascade_id,a.generation)),
 'other_outputs',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.command_id) FROM identity.commands c WHERE c.tenant_id=$1 AND c.command_id<>$5),
 'inputs',(SELECT jsonb_agg(to_jsonb(m) ORDER BY m.command_id) FROM identity.request_key_mappings m WHERE m.tenant_id=$1),
 'replacements',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.command_id) FROM identity_password.replacements r WHERE r.tenant_id=$1)
 )::text,'UTF8')),'hex')
 FROM identity.users u JOIN identity.user_anonymize_cascades a USING(tenant_id,user_id)
 WHERE u.tenant_id=$1 AND u.user_id=$2 AND a.cascade_id=$3 AND a.generation=$4::text::numeric`,
		string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), command).Scan(&pending, &got.privacyEpoch, &got.retained); err != nil || !pending || got.privacyEpoch == 0 || len(got.retained) != 64 {
		t.Fatal("observe unchanged pending phone account, consumers, input and keeper custody", err)
	}
	return got
}
