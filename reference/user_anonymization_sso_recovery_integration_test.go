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
	receipt   identity.CommandResult
	recover   func(context.Context) (identity.CommandResult, error)
}

func prepareReferenceAnonymizationSSORecovery(c reference.StoreConfiguration, deps reference.ReferenceDependencies) *referenceAnonymizationSSORecovery {
	s := &referenceAnonymizationSSORecovery{producer: &referenceEnforcementAdminFixture{configuration: c}, config: c.Session.Native.Execution.Repository}
	s.producer.breakGlass = &referenceBreakGlassFixture{dependencies: deps, onConsumed: func(id identity.CommandID, receipt identity.CommandResult, recover func(context.Context) (identity.CommandResult, error)) {
		s.sessionID, s.receipt, s.recover = id, receipt, recover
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
}

func installReferenceSSORecoveryRecipientIndex(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet, features reference.FeatureSet, schema string) {
	t.Helper()
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("worker initialized ahead of its concurrent index")
	}
	source, err := stores.UserAnonymizationSSORecoverySessionMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace(reference.UserAnonymizationSSORecoverySessionMigrationNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("install the concurrent recovery recipient index", err)
	}
	index := pgx.Identifier{schema, "sso_recovery_sessions_recipient_order"}.Sanitize()
	displaced := pgx.Identifier{schema, "displaced_sso_recovery_recipient_index"}.Sanitize()
	if _, err := f.pool.Raw().Exec(ctx, "ALTER INDEX "+index+" RENAME TO displaced_sso_recovery_recipient_index"); err != nil {
		t.Fatal("displace the selected disposable index", err)
	}
	defer func() {
		if _, err := f.pool.Raw().Exec(ctx, "ALTER INDEX "+displaced+" RENAME TO sso_recovery_sessions_recipient_order"); err != nil {
			t.Error("restore the selected disposable index", err)
		}
	}()
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("applied migration ledger masked missing physical index")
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
}
