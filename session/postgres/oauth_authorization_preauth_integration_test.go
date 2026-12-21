//go:build integration

package postgres

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"time"

	auditpostgres "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	outboxpostgres "github.com/faustbrian/go-transactional-outbox/v2/postgres"
)

func TestOAuthAuthorizationPreAuthPostgres(t *testing.T) {
	// Reuse the existing private-directory/socket/TCP fixture identity check.
	// Service acquisition remains the coordinator's separately granted lease.
	requireEmailOTPResetFixtureOwnership(t)
	ctx, pool, _ := anonymousSessionDatabase(t)
	config := Config{Schema: "session_store", MaximumDuration: time.Second}
	for _, source := range []migrations.Source{
		PreAuthMigrationSource{Schema: config.Schema, Version: 25},
		PreAuthIssueMigrationSource{Schema: config.Schema, Version: 26},
	} {
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range steps {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install unchanged pre-auth history", err)
			}
		}
	}
	install, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer stop()
		_ = install.Rollback(cleanup)
	}()
	if _, err := install.Exec(ctx, `SET LOCAL search_path=public,pg_catalog`); err != nil {
		t.Fatal(err)
	}
	if _, err := install.Exec(ctx, auditpostgres.FreshInstallPreflightSQL()); err != nil {
		t.Fatal(err)
	}
	for _, files := range []fs.FS{auditpostgres.Migrations(), outboxpostgres.Migrations(), identityoutbox.Migrations()} {
		entries, err := fs.ReadDir(files, ".")
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			data, err := fs.ReadFile(files, entry.Name())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := install.Exec(ctx, strings.Split(string(data), "-- +migrations Down")[0]); err != nil {
				t.Fatal("install original audit/outbox participants", err)
			}
		}
	}
	if err := install.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	legacy := testPreAuth(t, time.Now().UTC())
	legacySpec, _ := legacy.Bindings()
	legacyWire, err := encodePreAuth(legacy)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := InsertPreAuth(ctx, preAuthTestTx{tx}, config, legacy); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	fixture := testOAuthAuthorizationPreAuth(t)
	selected, _ := fixture.OAuthAuthorizationBindings()
	selected.Transaction.Binding.Intent.PolicyVersion = 1
	scope := selected.Scope
	executorConfig := PreAuthIssueExecutorConfig{Repository: config, Coordinator: kernel.CoordinatorConfig{
		MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1,
		RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}},
		Authorization: issueDecision(func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
			return authorization.Decision{Outcome: authorization.Allow, Revision: 1}, nil
		}), Clock: clock.System{}, ActorID: "oauth-authorize-service", Action: session.OAuthAuthorizationPreAuthAction,
		Origin: scope.Issuer, CallbackURL: scope.RedirectURI, PolicyID: selected.Transaction.Binding.Intent.PolicyID,
		PolicyVersion: 1, AuditRetentionVersion: 1, Purpose: session.PreAuthOAuthAuthorization}
	executor, err := NewOAuthAuthorizationPreAuthIssueExecutor(pool, executorConfig, scope)
	if err != nil {
		t.Fatal("compose selected original native owner", err)
	}
	prepare := func(t *testing.T, issued time.Time) session.PreAuthIssueCommand {
		t.Helper()
		spec := selected
		id, err := identity.NewPreAuthTransactionID()
		if err != nil {
			t.Fatal(err)
		}
		command, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		spec.Transaction.Binding.ID = id
		spec.Transaction.Binding.IssuedAt, spec.Transaction.Binding.ExpiresAt = issued, issued.Add(5*time.Minute)
		copy(spec.Transaction.Cookie.Sum[:], []byte(id))
		record, err := session.NewOAuthAuthorizationPreAuthTransaction(spec)
		if err != nil {
			t.Fatal(err)
		}
		return session.PreAuthIssueCommand{CommandID: command, CorrelationID: "oauth-authorization", Record: record}
	}
	counts := func(t *testing.T, command session.PreAuthIssueCommand, want, wantAudits int) {
		t.Helper()
		spec, _ := command.Record.OAuthAuthorizationBindings()
		var flows, evidence, audits, events int
		err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM session_store.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2),
 (SELECT count(*) FROM session_store.preauth_issuances WHERE command_id=$3),
 (SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$3),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$3)`,
			string(spec.Transaction.Binding.Intent.TenantID), string(spec.Transaction.Binding.ID), mustCommandBytes(t, command.CommandID)).Scan(&flows, &evidence, &audits, &events)
		if err != nil || flows != want || evidence != want || audits != wantAudits || events != want {
			t.Fatal("original flow/evidence/audit/lifecycle conservation", flows, evidence, audits, events, err)
		}
	}
	command := prepare(t, time.Now().UTC())
	out, err := executor.ExecutePreAuthIssuance(ctx, command)
	if err != nil || out.Replayed || out.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("selected native OAuth issuance did not commit", err)
	}
	counts(t, command, 1, 1)
	original, _ := command.Record.OAuthAuthorizationBindings()
	loaded, err := ReadOAuthAuthorizationPreAuth(ctx, pool.Raw(), config, original.Transaction.Binding.Intent.TenantID, original.Transaction.Binding.ID, scope)
	if err != nil {
		t.Fatal("read selected native original", err)
	}
	got, err := loaded.OAuthAuthorizationBindings()
	if err != nil || got != original {
		t.Fatal("native storage lost complete original scope", err)
	}
	if _, err := ReadPreAuth(ctx, pool.Raw(), config, original.Transaction.Binding.Intent.TenantID, original.Transaction.Binding.ID); err == nil {
		t.Fatal("ordinary reader admitted selected OAuth transaction")
	}
	wrong := scope
	wrong.RequestDigest[0]++
	if _, err := ReadOAuthAuthorizationPreAuth(ctx, pool.Raw(), config, original.Transaction.Binding.Intent.TenantID, original.Transaction.Binding.ID, wrong); err == nil {
		t.Fatal("selected reader retargeted original OAuth request")
	}
	tx, err = pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := RequireOAuthAuthorizationPreAuth(ctx, preAuthTestTx{tx}, config, command.Record, scope); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal("locked original scope and database time denied", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewOAuthAuthorizationPreAuthIssueExecutor(pool, executorConfig, scope)
	if err != nil {
		t.Fatal(err)
	}
	replayed, err := restarted.ExecutePreAuthIssuance(ctx, command)
	if err != nil || !replayed.Replayed || replayed.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("restart replay did not retain original metadata-only outcome", err)
	}
	counts(t, command, 1, 1)
	for _, mode := range []string{"expired", "audit rollback", "current denial"} {
		t.Run(mode, func(t *testing.T) {
			issued := time.Now().UTC()
			if mode == "expired" {
				issued = issued.Add(-10 * time.Minute)
			}
			input := prepare(t, issued)
			selectedExecutor := executor
			if mode == "audit rollback" {
				if _, err := pool.Raw().Exec(ctx, `CREATE FUNCTION public.reject_oauth_preauth_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture rejection'; END $$;
CREATE TRIGGER reject_oauth_preauth_audit BEFORE INSERT ON audit.identity_command_bindings FOR EACH ROW EXECUTE FUNCTION public.reject_oauth_preauth_audit()`); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if _, err := pool.Raw().Exec(ctx, `DROP TRIGGER reject_oauth_preauth_audit ON audit.identity_command_bindings; DROP FUNCTION public.reject_oauth_preauth_audit()`); err != nil {
						t.Error("restore isolated audit fixture", err)
					}
				}()
			}
			if mode == "current denial" {
				denied := executorConfig
				denied.Authorization = issueDecision(func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
					return authorization.Decision{Outcome: authorization.Deny, Revision: 1}, nil
				})
				selectedExecutor, err = NewOAuthAuthorizationPreAuthIssueExecutor(pool, denied, scope)
				if err != nil {
					t.Fatal(err)
				}
			}
			result, err := selectedExecutor.ExecutePreAuthIssuance(ctx, input)
			if err == nil || result.Receipt.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("expired or denied original gained committed flow", err)
			}
			wantAudits := 0
			if mode == "expired" {
				// The original coordinator retains its failed-attempt audit after
				// rolling back the expired flow and all successful effects.
				wantAudits = 1
			}
			counts(t, input, 0, wantAudits)
		})
	}
	var retained []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT record FROM session_store.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2`, string(legacySpec.Binding.Intent.TenantID), string(legacySpec.Binding.ID)).Scan(&retained); err != nil || !bytes.Equal(retained, legacyWire) {
		t.Fatal("selected OAuth activation rewrote a retained legacy flow", err)
	}
	if _, err := NewPreAuthIssueExecutor(pool, executorConfig); !errors.Is(err, session.ErrInvalidInput) {
		t.Fatal("generic executor activated selected OAuth profile", err)
	}
}
