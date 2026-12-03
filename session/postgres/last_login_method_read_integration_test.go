//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

func lastLoginMethodReadDatabase(t *testing.T) (context.Context, *database.Pool, *Repository) {
	t.Helper()
	ctx, pool, _ := anonymousSessionDatabase(t)
	history, err := (LastLoginMethodMigrationSource{Schema: "session_store", Version: 160, ValidationVersion: 161}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("apply native last-method history", err)
		}
	}
	repository, err := NewRepository(pool, Config{Schema: "session_store", MaximumDuration: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return ctx, pool, repository
}

func TestLastLoginMethodReadExactConsentAndObservation(t *testing.T) {
	ctx, pool, repository := lastLoginMethodReadDatabase(t)
	const consented = "2026-01-01T10:00:00.000000123Z"
	const observed = "2026-01-02T10:00:00.987654321Z"
	const expires = "2026-01-03T10:00:00.987654321Z"
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('method-tenant','method-user','active',1),('other-tenant','method-user','active',1),
 ('method-tenant','other-user','active',1);
 INSERT INTO session_store.last_login_methods(tenant_id,user_id,namespace,notice_version,consented_at)
 VALUES('method-tenant','method-user','display','notice-v1','2026-01-01T10:00:00.000000123Z')`); err != nil {
		t.Fatal(err)
	}
	read := func(tenant, user, namespace, notice string) (session.LastLoginMethodObservation, bool, error) {
		return repository.ReadLastLoginMethod(ctx, identity.TenantID(tenant), identity.UserID(user), namespace, notice)
	}
	if got, consent, err := read("method-tenant", "method-user", "display", "notice-v1"); err != nil || !consent || got != (session.LastLoginMethodObservation{}) {
		t.Fatal("consent without success must stay distinct from absent consent", got, consent, err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE session_store.last_login_methods SET method='oidc:custom-provider.v1',observed_at=$1,expires_at=$2
 WHERE tenant_id='method-tenant' AND user_id='method-user' AND namespace='display'`, observed, expires); err != nil {
		t.Fatal(err)
	}
	authenticatedAt, _ := time.Parse(storedTimeLayout, observed)
	expiresAt, _ := time.Parse(storedTimeLayout, expires)
	want := session.LastLoginMethodObservation{Namespace: "display", NoticeVersion: "notice-v1", Method: "oidc:custom-provider.v1", AuthenticatedAt: authenticatedAt, ExpiresAt: expiresAt}
	if got, consent, err := read("method-tenant", "method-user", "display", "notice-v1"); err != nil || !consent || got != want {
		t.Fatal("read must preserve native nanoseconds and original expiry without renewing", got, consent, err)
	}
	for _, scope := range [][4]string{
		{"other-tenant", "method-user", "display", "notice-v1"},
		{"method-tenant", "other-user", "display", "notice-v1"},
		{"method-tenant", "method-user", "other-display", "notice-v1"},
		{"method-tenant", "method-user", "display", "notice-v2"},
		{"absent-tenant", "absent-user", "display", "notice-v1"},
	} {
		if got, consent, err := read(scope[0], scope[1], scope[2], scope[3]); err != nil || consent || got != (session.LastLoginMethodObservation{}) {
			t.Fatal("missing or mismatched scope disclosed consent or observation", scope, got, consent, err)
		}
	}
	var storedConsent, storedObserved, storedExpiry string
	if err := pool.Raw().QueryRow(ctx, `SELECT consented_at,observed_at,expires_at FROM session_store.last_login_methods`).Scan(&storedConsent, &storedObserved, &storedExpiry); err != nil || storedConsent != consented || storedObserved != observed || storedExpiry != expires {
		t.Fatal("structural reads mutated the original observation", err)
	}
	if _, err := pool.Raw().Exec(ctx, `DELETE FROM session_store.last_login_methods`); err != nil {
		t.Fatal(err)
	}
	if got, consent, err := read("method-tenant", "method-user", "display", "notice-v1"); err != nil || consent || got != (session.LastLoginMethodObservation{}) {
		t.Fatal("withdrawn consent remained visible", got, consent, err)
	}
}

func TestLastLoginMethodReadFailsClosed(t *testing.T) {
	ctx, pool, repository := lastLoginMethodReadDatabase(t)
	for _, scope := range [][4]string{
		{"", "user", "display", "notice-v1"}, {"tenant", "bad user", "display", "notice-v1"},
		{"tenant", "user", strings.Repeat("a", 129), "notice-v1"}, {"tenant", "user", "display", "\n"},
	} {
		var invalid identity.InvalidInputError
		got, consent, err := repository.ReadLastLoginMethod(ctx, identity.TenantID(scope[0]), identity.UserID(scope[1]), scope[2], scope[3])
		if !errors.As(err, &invalid) || consent || got != (session.LastLoginMethodObservation{}) {
			t.Fatal("invalid scope was accepted", got, consent, err)
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	var cancelledError identity.CancelledError
	if got, consent, err := repository.ReadLastLoginMethod(cancelled, "tenant", "user", "display", "notice-v1"); !errors.As(err, &cancelledError) || consent || got != (session.LastLoginMethodObservation{}) {
		t.Fatal("cancelled read returned data or an untyped error", got, consent, err)
	}
	var invalid identity.InvalidInputError
	if got, consent, err := (*Repository)(nil).ReadLastLoginMethod(ctx, "tenant", "user", "display", "notice-v1"); !errors.As(err, &invalid) || consent || got != (session.LastLoginMethodObservation{}) {
		t.Fatal("missing repository was accepted", got, consent, err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant','user','active',1);
 INSERT INTO session_store.last_login_methods(tenant_id,user_id,namespace,notice_version,consented_at)
 VALUES('tenant','user','display','notice-v1','2026-01-01T10:00:00.000000000Z');
 ALTER TABLE session_store.last_login_methods DROP CONSTRAINT last_login_methods_observation_v1;
 ALTER TABLE session_store.last_login_methods DROP CONSTRAINT last_login_methods_method_v1`); err != nil {
		t.Fatal(err)
	}
	for _, values := range [][]any{
		{"password", nil, nil},
		{nil, "2026-01-02T10:00:00.000000001Z", nil},
		{nil, nil, "2026-01-03T10:00:00.000000001Z"},
		{"password", "2026-01-02T10:00:00.000000001Z", nil},
		{"password", nil, "2026-01-03T10:00:00.000000001Z"},
		{nil, "2026-01-02T10:00:00.000000001Z", "2026-01-03T10:00:00.000000001Z"},
		{"INVALID-sensitive-marker", "2026-01-02T10:00:00.000000001Z", "2026-01-03T10:00:00.000000001Z"},
	} {
		if _, err := pool.Raw().Exec(ctx, `UPDATE session_store.last_login_methods SET method=$1,observed_at=$2,expires_at=$3`, values...); err != nil {
			t.Fatal(err)
		}
		var unavailable identity.UnavailableError
		got, consent, err := repository.ReadLastLoginMethod(ctx, "tenant", "user", "display", "notice-v1")
		if !errors.As(err, &unavailable) || consent || got != (session.LastLoginMethodObservation{}) || strings.Contains(err.Error(), "sensitive-marker") {
			t.Fatal("corruption returned consent/data or exposed storage contents", got, consent, err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, `DROP TABLE session_store.last_login_methods`); err != nil {
		t.Fatal(err)
	}
	var unavailable identity.UnavailableError
	if got, consent, err := repository.ReadLastLoginMethod(ctx, "tenant", "user", "display", "notice-v1"); !errors.As(err, &unavailable) || consent || got != (session.LastLoginMethodObservation{}) {
		t.Fatal("missing optional table silently fell back to absence", got, consent, err)
	}
}

func TestLastLoginMethodReadPointQueryAtScale(t *testing.T) {
	ctx, pool, repository := lastLoginMethodReadDatabase(t)
	if _, err := pool.Raw().Exec(ctx, `WITH subjects AS (
 SELECT CASE WHEN g<=11800 THEN 'plan-dense' ELSE 'plan-sparse' END tenant,'plan-user-'||g::text subject
 FROM generate_series(1,12000) g
), parents AS (
 INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT tenant,subject,'active',1 FROM subjects RETURNING tenant_id,user_id
)
 INSERT INTO session_store.last_login_methods(tenant_id,user_id,namespace,notice_version,consented_at)
 SELECT tenant_id,user_id,'display','notice-v1','2026-01-01T10:00:00.000000000Z'
 FROM parents WHERE right(user_id,1) NOT IN ('0','5');
 ANALYZE session_store.last_login_methods`); err != nil {
		t.Fatal(err)
	}
	var version string
	if err := pool.Raw().QueryRow(ctx, `SHOW server_version`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	query := lastLoginMethodReadSQL(repository.schema)
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	description, err := conn.Conn().Prepare(ctx, "", query)
	conn.Release()
	if err != nil {
		t.Fatal("describe exact native parameter OIDs", err)
	}
	t.Logf("native PostgreSQL parameter OIDs=%v", description.ParamOIDs)
	t.Logf("PostgreSQL=%s; isolated synthetic rows=9600/12000 users, dense tenant=11800 users; scope_id=text COLLATE C, instant=fixed-width UTC text; primary key=(tenant_id,user_id,namespace); no baseline for new read", version)
	for _, tc := range []struct {
		name, tenant, user, notice string
		present                    bool
	}{
		{"dense", "plan-dense", "plan-user-1", "notice-v1", true},
		{"sparse", "plan-sparse", "plan-user-11901", "notice-v1", true},
		{"opted-out", "plan-dense", "plan-user-5", "notice-v1", false},
		{"wrong-notice", "plan-dense", "plan-user-1", "notice-v2", false},
		{"absent-tenant", "plan-absent", "plan-user-1", "notice-v1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []any{tc.tenant, tc.user, "display", tc.notice}
			t.Logf("SQL=%s; native Go binding types=[%T %T %T %T]; synthetic bindings=%v", query, args[0], args[1], args[2], args[3], args)
			var slowestRead, slowestExplain time.Duration
			var blocks, maximumServer float64
			for range 5 {
				started := time.Now()
				got, present, err := repository.ReadLastLoginMethod(ctx, identity.TenantID(tc.tenant), identity.UserID(tc.user), "display", tc.notice)
				slowestRead = max(slowestRead, time.Since(started))
				if err != nil || present != tc.present || got != (session.LastLoginMethodObservation{}) {
					t.Fatal("bounded owning read returned incorrect result", got, present, err)
				}
				bounded, stop := context.WithTimeout(ctx, 2*time.Second)
				var raw []byte
				started = time.Now()
				err = pool.Raw().QueryRow(bounded, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, args...).Scan(&raw)
				slowestExplain = max(slowestExplain, time.Since(started))
				stop()
				if err != nil {
					t.Fatal("measure exact read SQL and native string bindings", err)
				}
				var plans []struct {
					Plan          adminRevokePairQueryPlan
					ExecutionTime float64 `json:"Execution Time"`
				}
				if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
					t.Fatal("invalid point-read plan", err)
				}
				plan := plans[0].Plan
				inspectAdminRevokeAllQueryPlan(t, plan, "last_login_methods", 1)
				if plan.Index != "last_login_methods_pkey" || !strings.Contains(plan.IndexCondition, "user_id") || !strings.Contains(plan.IndexCondition, "namespace") || (plan.ActualRows == 1) != tc.present {
					t.Fatal("read lost exact primary-key work bound", plan)
				}
				blocks = max(blocks, plan.SharedHitBlocks+plan.SharedReadBlocks)
				maximumServer = max(maximumServer, plans[0].ExecutionTime)
			}
			t.Logf("samples=5, sequential isolated warm-cache reads; max owning read=%s max explain round trip=%s max server=%.3fms max shared blocks=%g; production scale/concurrency unverified", slowestRead, slowestExplain, maximumServer, blocks)
		})
	}
}
