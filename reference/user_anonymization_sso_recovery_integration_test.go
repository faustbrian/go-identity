//go:build integration

package reference_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresUserAnonymizationSSORecovery(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeSSORecoverySessions: true,
	}, true)
}

type referenceAnonymizationSSORecovery struct {
	producer  *referenceEnforcementAdminFixture
	config    sessionpg.Config
	target    identity.UserID
	sessionID identity.CommandID
	browsers  [2]identity.PreAuthTransactionID
	receipt   identity.CommandResult
	recover   func(context.Context) (identity.CommandResult, error)
}

func prepareReferenceAnonymizationSSORecovery(c reference.StoreConfiguration, deps reference.ReferenceDependencies) *referenceAnonymizationSSORecovery {
	s := &referenceAnonymizationSSORecovery{producer: &referenceEnforcementAdminFixture{configuration: c}, config: c.Session.Native.Execution.Repository}
	s.producer.breakGlass = &referenceBreakGlassFixture{dependencies: deps, onConsumed: func(id identity.CommandID, receipt identity.CommandResult, recover func(context.Context) (identity.CommandResult, error)) {
		s.sessionID, s.receipt, s.recover = id, receipt, recover
	}, onBrowserFlows: func(redeemed, unredeemed identity.PreAuthTransactionID) {
		s.browsers = [2]identity.PreAuthTransactionID{redeemed, unredeemed}
	}}
	return s
}

func (s *referenceAnonymizationSSORecovery) commit(t *testing.T, ctx context.Context, f liveStores, target identity.UserID, rawCookie string, csrf session.CSRFToken) {
	t.Helper()
	owner, err := session.ParseToken(rawCookie)
	if err != nil {
		t.Fatal("original authorized administrator cookie is unavailable")
	}
	s.target = target
	s.producer.breakGlass.recipient = target
	s.producer.proveBreakGlassIssue(t, ctx, f, owner, csrf)
	if s.sessionID == "" || s.recover == nil || s.receipt.Binding.UserID != target || s.receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("a real break-glass use must commit the selected recipient's original recovery-only session")
	}
	if s.browsers[0] == "" || s.browsers[1] == "" || s.browsers[0] == s.browsers[1] {
		t.Fatal("fixture must keep separate committed redeemed and unredeemed browser flows")
	}
}

func installReferenceSSORecoveryRecipientIndex(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet, features reference.FeatureSet, schema string) {
	t.Helper()
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("worker initialized ahead of its concurrent index")
	}
	recovery, err := stores.UserAnonymizationSSORecoverySessionMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	browser, err := stores.UserAnonymizationSSOPreAuthMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range []struct {
		name   string
		source migrations.Source
	}{
		{reference.UserAnonymizationSSORecoverySessionMigrationNamespace, recovery},
		{reference.UserAnonymizationSSOPreAuthMigrationNamespace, browser},
	} {
		namespace, err := backend.ForNamespace(entry.name)
		if err != nil {
			t.Fatal(err)
		}
		runner, err := migrations.NewRunner(entry.source, namespace)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runner.Up(ctx); err != nil {
			t.Fatal("install the concurrent recovery recipient index", err)
		}
	}
	for _, name := range []string{"sso_recovery_sessions_recipient_order", "preauth_transactions_sso_recipient_order"} {
		func() {
			index := pgx.Identifier{schema, name}.Sanitize()
			displaced := pgx.Identifier{schema, "displaced_sso_recovery_recipient_index"}.Sanitize()
			if _, err := f.pool.Raw().Exec(ctx, "ALTER INDEX "+index+" RENAME TO displaced_sso_recovery_recipient_index"); err != nil {
				t.Fatal("displace the selected disposable index", err)
			}
			defer func() {
				if _, err := f.pool.Raw().Exec(ctx, "ALTER INDEX "+displaced+" RENAME TO "+pgx.Identifier{name}.Sanitize()); err != nil {
					t.Error("restore the selected disposable index", err)
				}
			}()
			if err := features.Initialize(ctx); err == nil {
				t.Fatal("applied migration ledger masked missing physical index")
			}
		}()
	}
}

func (s *referenceAnonymizationSSORecovery) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, admitted identity.CommandResult) {
	t.Helper()
	r := admitted.UserAnonymize
	if r == nil || !r.LegalHold || admitted.Binding.UserID != s.target || r.Status != identity.RevocationPending {
		t.Fatal("cleanup fixture requires the real held anonymization admission")
	}
	cleaner, err := features.UserAnonymizationSSORecoverySessions()
	if err != nil {
		t.Fatal(err)
	}
	table := pgx.Identifier{s.config.Schema, "sso_recovery_sessions"}.Sanitize()
	var payload []byte
	if err := f.pool.Raw().QueryRow(ctx, `SELECT record FROM `+table+` WHERE tenant_id=$1 AND session_id=$2`, otpTenant, string(s.sessionID)).Scan(&payload); err != nil || len(payload) == 0 {
		t.Fatal("observe the real original private payload before disposal", err)
	}
	expectedDigest := sha256.Sum256(payload)
	clear(payload)
	safeState := func() string {
		t.Helper()
		var state string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT (to_jsonb(r)-'record'-'origin'-'disposal_cascade_id'-'disposal_generation'-'disposal_record_sha256')::text
 FROM `+table+` r WHERE tenant_id=$1 AND session_id=$2`, otpTenant, string(s.sessionID)).Scan(&state); err != nil {
			t.Fatal("observe preserved recovery claims and original deadlines", err)
		}
		return state
	}
	before := safeState()
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: s.target, CascadeID: r.CascadeID, Generation: r.Generation}
	browserCleaner, err := features.UserAnonymizationSSOPreAuth()
	if err != nil {
		t.Fatal(err)
	}
	browserTable := pgx.Identifier{s.config.Schema, "preauth_transactions"}.Sanitize()
	browserWitness := func(flow identity.PreAuthTransactionID) [32]byte {
		t.Helper()
		var safe []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT (to_jsonb(p)-'record'-'disposal_cascade_id'-'disposal_generation'-'disposal_record_sha256'-'disposal_profile_sha256')::text
 FROM `+browserTable+` p WHERE tenant_id=$1 AND flow_id=$2`, string(scope.TenantID), string(flow)).Scan(&safe); err != nil {
			t.Fatal("observe the browser record's non-payload use and deadline history", err)
		}
		defer clear(safe)
		return sha256.Sum256(safe)
	}
	browserBefore := [2][32]byte{browserWitness(s.browsers[0]), browserWitness(s.browsers[1])}
	if got, err := browserCleaner.Sweep(ctx, scope, 1); err != nil || got != (sessionpg.SSOPreAuthSweepResult{State: sessionpg.SSOPreAuthRetainedUnderHold}) {
		t.Fatal("held browser data must not be touched", got, err)
	}
	for _, flow := range s.browsers {
		if _, err := sessionpg.ReadSSORecoveryPreAuth(ctx, f.pool.Raw(), s.config, scope.TenantID, flow); err != nil {
			t.Fatal("the hold must preserve both real browser flows", err)
		}
	}
	if got, err := cleaner.Sweep(ctx, scope, 1); err != nil || got != (sessionpg.SSORecoverySessionSweepResult{State: sessionpg.SSORecoverySessionsRetainedUnderHold}) {
		t.Fatal("current hold did not inhibit the real recovery payload cleanup", got, err)
	}
	if _, err := sessionpg.ReadSSORecoverySession(ctx, f.pool.Raw(), s.config, scope.TenantID, s.sessionID); err != nil {
		t.Fatal("held original recovery history was not preserved", err)
	}
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, otpTenant, string(s.target))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the disposable fixture's current hold", err)
	}
	for _, want := range []sessionpg.SSORecoverySessionSweepResult{{Removed: 1, State: sessionpg.SSORecoverySessionsDrained}, {State: sessionpg.SSORecoverySessionsDrained}} {
		if got, err := cleaner.Sweep(ctx, scope, 1); err != nil || got != want {
			t.Fatal("single real committed payload was not disposed exactly once", got, err)
		}
	}
	var disposed bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT record IS NULL AND origin IS NULL AND disposal_cascade_id=$3 AND disposal_generation=$4 AND disposal_record_sha256=$5
 FROM `+table+` WHERE tenant_id=$1 AND session_id=$2`, otpTenant, string(s.sessionID), string(scope.CascadeID), scope.Generation, expectedDigest[:]).Scan(&disposed); err != nil || !disposed || safeState() != before {
		t.Fatal("native disposal changed retained evidence or did not remove the exact original payload and origin", err)
	}
	got, err := sessionpg.ReadSSORecoverySession(ctx, f.pool.Raw(), s.config, scope.TenantID, s.sessionID)
	var unavailable identity.UnavailableError
	if got != (session.SSORecoverySession{}) || !errors.As(err, &unavailable) {
		t.Fatal("disposed recovery could still return payload or look like an absent effect", err)
	}
	if got, err := s.recover(ctx); err != nil || !reflect.DeepEqual(got, s.receipt) {
		t.Fatal("the original outcome-only SSO receipt changed after disposal", err)
	}
	for _, want := range []sessionpg.SSOPreAuthSweepResult{{Removed: 1, State: sessionpg.SSOPreAuthRemaining}, {Removed: 1, State: sessionpg.SSOPreAuthDrained}, {State: sessionpg.SSOPreAuthDrained}} {
		if got, err := browserCleaner.Sweep(ctx, scope, 1); err != nil || got != want {
			t.Fatal("redeemed and unredeemed flows must drain in exact one-row batches", got, err)
		}
	}
	for i, flow := range s.browsers {
		wantState := []string{"consumed", "issued"}[i]
		var retained bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT record IS NULL AND state=$3 AND disposal_cascade_id=$4 AND disposal_generation=$5
 AND octet_length(disposal_record_sha256)=32 AND octet_length(disposal_profile_sha256)=32 FROM `+browserTable+` WHERE tenant_id=$1 AND flow_id=$2`,
			string(scope.TenantID), string(flow), wantState, string(scope.CascadeID), scope.Generation).Scan(&retained); err != nil || !retained || browserWitness(flow) != browserBefore[i] {
			t.Fatal("browser disposal must preserve original use state in the exact admitted generation", err)
		}
	}
	if got, err := s.recover(ctx); err != nil || !reflect.DeepEqual(got, s.receipt) {
		t.Fatal("disposing browser data changed the original redemption receipt", err)
	}
}
