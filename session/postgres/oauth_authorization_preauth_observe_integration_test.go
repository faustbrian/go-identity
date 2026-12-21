//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

type oauthIssuedObservationStatement struct {
	sql  string
	args []any
}

type oauthIssuedObservationTrace struct {
	source     SessionQueryer[pgx.Rows]
	statements []oauthIssuedObservationStatement
}

func (q *oauthIssuedObservationTrace) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	q.statements = append(q.statements, oauthIssuedObservationStatement{sql, append([]any(nil), args...)})
	return q.source.Query(ctx, sql, args...)
}

func TestObserveIssuedOAuthAuthorizationPreAuthPostgres(t *testing.T) {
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
	insert := func(tenant identity.TenantID, issued time.Time) (session.PreAuthTransaction, session.OAuthAuthorizationPreAuthScope, PreAuthUse) {
		t.Helper()
		record, scope, use := oauthAuthorizationConsumeFixture(t, issued)
		bound, _ := record.OAuthAuthorizationBindings()
		bound.Transaction.Binding.Intent.TenantID = tenant
		bound.Transaction.Binding.ID, err = identity.NewPreAuthTransactionID()
		if err != nil {
			t.Fatal(err)
		}
		copy(bound.Transaction.Cookie.Sum[:], []byte(bound.Transaction.Binding.ID))
		record, err = session.NewOAuthAuthorizationPreAuthTransaction(bound)
		if err != nil {
			t.Fatal(err)
		}
		use.Command.TenantID = tenant
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if err := insertPreAuthOwner(ctx, preAuthTestTx{tx}, config, record, preAuthIssueProfile{oauthAuthorization: scope}); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		return record, scope, use
	}
	record, scope, use := insert("tenant-a", time.Now().UTC())
	spec, _ := record.OAuthAuthorizationBindings()
	observe := func(want bool) {
		t.Helper()
		got, err := ObserveIssuedOAuthAuthorizationPreAuth(ctx, pool.Raw(), config, use.Command.TenantID, spec.Transaction.Binding.ID, scope)
		if want {
			bound, bindErr := got.OAuthAuthorizationBindings()
			if err != nil || bindErr != nil || bound != spec {
				t.Fatal("original issued display unavailable or changed", err, bindErr)
			}
			return
		}
		var forbidden identity.ForbiddenError
		if !errors.As(err, &forbidden) || got != (session.PreAuthTransaction{}) {
			t.Fatal("terminal or reserved flow became display-available", err)
		}
		original, err := ReadOAuthAuthorizationPreAuth(ctx, pool.Raw(), config, use.Command.TenantID, spec.Transaction.Binding.ID, scope)
		bound, bindErr := original.OAuthAuthorizationBindings()
		if err != nil || bindErr != nil || bound != spec {
			t.Fatal("observation changed structural historical reader", err, bindErr)
		}
	}
	observe(true)
	locked, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer locked.Rollback(ctx)
	if _, err := locked.Exec(ctx, `SELECT flow_id FROM session_store.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2 FOR UPDATE`, string(use.Command.TenantID), string(spec.Transaction.Binding.ID)); err != nil {
		t.Fatal(err)
	}
	observe(true)
	if err := locked.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	for _, final := range []bool{false, true} {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if final {
			err = FinalizeOAuthAuthorizationPreAuth(ctx, preAuthTestTx{tx}, config, record, scope, use)
		} else {
			err = ReserveOAuthAuthorizationPreAuth(ctx, preAuthTestTx{tx}, config, record, scope, use)
		}
		if err != nil {
			t.Fatal("prepare original native state", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		observe(false)
	}
	expired, expiredScope, _ := insert("tenant-a", time.Now().UTC().Add(-10*time.Minute))
	expiredSpec, _ := expired.OAuthAuthorizationBindings()
	if _, err := ObserveIssuedOAuthAuthorizationPreAuth(ctx, pool.Raw(), config, "tenant-a", expiredSpec.Transaction.Binding.ID, expiredScope); err == nil {
		t.Fatal("display observation renewed expired original")
	}
	dense, _, _ := insert("tenant-a", time.Now().UTC())
	sparse, _, _ := insert("tenant-b", time.Now().UTC())
	denseSpec, _ := dense.OAuthAuthorizationBindings()
	sparseSpec, _ := sparse.OAuthAuthorizationBindings()
	wrong := scope
	wrong.RequestDigest[0]++
	if _, err := ObserveIssuedOAuthAuthorizationPreAuth(ctx, pool.Raw(), config, "tenant-a", denseSpec.Transaction.Binding.ID, wrong); err == nil {
		t.Fatal("display observation retargeted original request")
	}

	// Fill the original physical shape and native domains/indexes. These rows
	// provide volume/skew only; real observed rows above retain valid canonical
	// owner records. No synthetic row is treated as an authentication fixture.
	wire, _ := encodePreAuth(dense)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.preauth_transactions(tenant_id,flow_id,record,issued_at,expires_at,digest_version,digest,issued_version,version,state)
SELECT CASE WHEN n<=9000 THEN 'tenant-a' ELSE 'tenant-b' END,lpad(n::text,22,'A'),$1,$2,$3,1,decode(md5(n::text)||md5(n::text),'hex'),1,1,'issued' FROM generate_series(1,10000) AS n`, wire, denseSpec.Transaction.Binding.IssuedAt.Format(storedTimeLayout), denseSpec.Transaction.Binding.ExpiresAt.Format(storedTimeLayout)); err != nil {
		t.Fatal("original-shaped point-query corpus", err)
	}
	if _, err := pool.Raw().Exec(ctx, `ANALYZE session_store.preauth_transactions`); err != nil {
		t.Fatal(err)
	}
	var server string
	var count int64
	if err := pool.Raw().QueryRow(ctx, `SELECT current_setting('server_version'),count(*) FROM session_store.preauth_transactions`).Scan(&server, &count); err != nil || count != 10004 {
		t.Fatal("point-query corpus inventory", count, err)
	}
	t.Logf("PostgreSQL %s; %d native-shaped rows; 9000 dense/1000 sparse filler rows plus four canonical originals; native tenant+flow primary key and tenant+digest unique index; isolated local warm sequential workload, not production timing", server, count)
	var columnTypes, indexes string
	if err := pool.Raw().QueryRow(ctx, `SELECT string_agg(attname||':'||format_type(atttypid,atttypmod),', ' ORDER BY attnum) FROM pg_attribute WHERE attrelid='session_store.preauth_transactions'::regclass AND attnum>0 AND NOT attisdropped`).Scan(&columnTypes); err != nil {
		t.Fatal(err)
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='session_store' AND tablename='preauth_transactions'`).Scan(&indexes); err != nil {
		t.Fatal(err)
	}
	t.Logf("actual column types: %s; actual indexes: %s", columnTypes, indexes)
	for _, test := range []struct {
		name   string
		tenant identity.TenantID
		id     identity.PreAuthTransactionID
		want   bool
	}{
		{"dense", "tenant-a", denseSpec.Transaction.Binding.ID, true},
		{"sparse", "tenant-b", sparseSpec.Transaction.Binding.ID, true},
		{"no match", "tenant-a", "BAQEBAQEBAQEBAQEBAQEBA", false},
		{"foreign tenant", "tenant-c", denseSpec.Transaction.Binding.ID, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			var statement oauthIssuedObservationStatement
			var elapsed []time.Duration
			for range 5 {
				trace := &oauthIssuedObservationTrace{source: pool.Raw()}
				started := time.Now()
				_, err := ObserveIssuedOAuthAuthorizationPreAuth(ctx, trace, config, test.tenant, test.id, scope)
				elapsed = append(elapsed, time.Since(started))
				if (err == nil) != test.want || len(trace.statements) != 1 {
					t.Fatal("point observation outcome or query amplification", err, len(trace.statements))
				}
				statement = trace.statements[0]
			}
			t.Logf("actual helper SQL: %s; bindings %T,%T; owning operation queries=1, complete helper samples=%v", statement.sql, statement.args[0], statement.args[1], elapsed)
			connection, err := pool.Raw().Acquire(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer connection.Release()
			prepared, err := connection.Conn().Prepare(ctx, "", statement.sql)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("native prepared parameter OIDs=%v; tenant domain/text and flow text retain original column-side PK equality", prepared.ParamOIDs)
			var times []float64
			for range 5 {
				var plan []byte
				if err := connection.QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+statement.sql, statement.args...).Scan(&plan); err != nil {
					t.Fatal(err)
				}
				var measured []struct {
					Plan          canonicalCacheQueryPlanNode `json:"Plan"`
					ExecutionTime float64                     `json:"Execution Time"`
				}
				if err := json.Unmarshal(plan, &measured); err != nil || len(measured) != 1 {
					t.Fatal("point query plan", err)
				}
				canonicalCachePointPlan(t, measured[0].Plan)
				times = append(times, measured[0].ExecutionTime)
				if len(times) == 1 {
					t.Logf("actual native plan: %s", plan)
				}
			}
			t.Logf("instrumented server execution milliseconds=%v; new read adds one bounded point lookup, no predecessor or timing improvement claim", times)
		})
	}
}
