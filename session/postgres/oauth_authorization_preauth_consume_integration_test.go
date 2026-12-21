//go:build integration

package postgres

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func TestOAuthAuthorizationPreAuthConsumptionPostgres(t *testing.T) {
	requireEmailOTPResetFixtureOwnership(t)
	ctx, pool, _ := anonymousSessionDatabase(t)
	config := Config{Schema: "session_store", MaximumDuration: time.Second}
	steps, err := (PreAuthMigrationSource{Schema: config.Schema, Version: 25}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range steps {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE session_store.oauth_authorization_effects(flow_id text PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	begin := func() preAuthTestTx {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
			defer stop()
			_ = tx.Rollback(cleanup)
		})
		return preAuthTestTx{tx}
	}
	fixture := func(issued time.Time) (session.PreAuthTransaction, session.OAuthAuthorizationPreAuthScope, PreAuthUse) {
		t.Helper()
		record, scope, use := oauthAuthorizationConsumeFixture(t, issued)
		spec, _ := record.OAuthAuthorizationBindings()
		id, err := identity.NewPreAuthTransactionID()
		if err != nil {
			t.Fatal(err)
		}
		spec.Transaction.Binding.ID = id
		copy(spec.Transaction.Cookie.Sum[:], []byte(id))
		record, err = session.NewOAuthAuthorizationPreAuthTransaction(spec)
		if err != nil {
			t.Fatal(err)
		}
		q := begin()
		if err := insertPreAuthOwner(ctx, q, config, record, preAuthIssueProfile{oauthAuthorization: scope}); err != nil {
			t.Fatal("persist original selected flow", err)
		}
		if err := q.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		return record, scope, use
	}
	record, scope, use := fixture(time.Now().UTC())
	spec, _ := record.OAuthAuthorizationBindings()
	id := string(spec.Transaction.Binding.ID)
	assertState := func(want string, version string, effects int) {
		t.Helper()
		var state, gotVersion string
		var gotEffects int
		if err := pool.Raw().QueryRow(ctx, `SELECT state,version::text,(SELECT count(*) FROM session_store.oauth_authorization_effects WHERE flow_id=$2) FROM session_store.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2`, string(use.Command.TenantID), id).Scan(&state, &gotVersion, &gotEffects); err != nil || state != want || gotVersion != version || gotEffects != effects {
			t.Fatal("original browser and protected effect diverged", state, gotVersion, gotEffects, err)
		}
	}
	consume := func(q preAuthTestTx) {
		t.Helper()
		if err := RequireOAuthAuthorizationPreAuth(ctx, q, config, record, scope); err != nil {
			t.Fatal("original request not admitted", err)
		}
		if err := ReserveOAuthAuthorizationPreAuth(ctx, q, config, record, scope, use); err != nil {
			t.Fatal("original authorize command did not reserve flow", err)
		}
		for _, change := range []func(*PreAuthUse){
			func(u *PreAuthUse) { u.Generation++ },
			func(u *PreAuthUse) { u.Fingerprint[0]++ },
			func(u *PreAuthUse) {
				u.Command.CommandID = "AwMDAwMDAwMDAwMDAwMDAw"
				u.Command.RecordID = string(u.Command.CommandID)
			},
		} {
			foreign := use
			change(&foreign)
			if err := FinalizeOAuthAuthorizationPreAuth(ctx, q, config, record, scope, foreign); err == nil {
				t.Fatal("foreign command custody consumed reservation")
			}
		}
		if _, err := q.Exec(ctx, `INSERT INTO session_store.oauth_authorization_effects(flow_id) VALUES($1)`, id); err != nil {
			t.Fatal(err)
		}
		if err := FinalizeOAuthAuthorizationPreAuth(ctx, q, config, record, scope, use); err != nil {
			t.Fatal("original authorize command did not consume reservation", err)
		}
	}
	q := begin()
	wrong := spec
	wrong.Scope.ClientVersion++
	substituted, err := session.NewOAuthAuthorizationPreAuthTransaction(wrong)
	if err != nil {
		t.Fatal(err)
	}
	if err := ReserveOAuthAuthorizationPreAuth(ctx, q, config, substituted, wrong.Scope, use); err == nil {
		t.Fatal("retargeted current client reserved original flow")
	}
	if err := ReservePreAuth(ctx, q, config, record, use); err == nil {
		t.Fatal("ordinary reservation admitted selected OAuth flow")
	}
	if err := FinalizeOAuthAuthorizationPreAuth(ctx, q, config, record, scope, use); err == nil {
		t.Fatal("issued original consumed without reservation")
	}
	consume(q)
	if err := q.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	assertState("issued", "1", 0)
	q = begin()
	consume(q)
	if err := q.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	assertState("consumed", "3", 1)
	q = begin()
	if err := ReserveOAuthAuthorizationPreAuth(ctx, q, config, record, scope, use); err == nil {
		t.Fatal("same authorize command reopened terminal original")
	}
	if err := FinalizeOAuthAuthorizationPreAuth(ctx, q, config, record, scope, use); err == nil {
		t.Fatal("same authorize command consumed terminal original twice")
	}
	if err := q.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	assertState("consumed", "3", 1)
	expired, expiredScope, expiredUse := fixture(time.Now().UTC().Add(-10 * time.Minute))
	q = begin()
	if err := ReserveOAuthAuthorizationPreAuth(ctx, q, config, expired, expiredScope, expiredUse); err == nil {
		t.Fatal("locked primary time renewed expired original")
	}
}
