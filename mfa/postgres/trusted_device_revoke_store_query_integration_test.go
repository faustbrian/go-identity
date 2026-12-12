//go:build integration

package mfapostgres

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/mfa"
	"github.com/jackc/pgx/v5"
)

// Measure the native storage transaction, not authentication or commit latency.
// All bulk fixtures and measured writes stay inside one disposable transaction.
func TestTrustedDeviceRevokeRowsBoundedQueriesPostgres(t *testing.T) {
	f := newTrustedDeviceRevokeStoreFixture(t)
	foreign := seedTrustedDeviceRevokeStoreOwner(t, f, "tenant-a", "query-other-owner")
	otherTenant := seedTrustedDeviceRevokeStoreOwner(t, f, "tenant-b", "query-other-owner")
	template := insertTrustedDeviceRevokeStoreRow(t, f, "tenant-a", "storage-owner", f.factor, "deployment-a", "revoked", 1)
	insertTrustedDeviceRevokeStoreRow(t, f, "tenant-a", "query-other-owner", foreign, "deployment-a", "revoked", 1)
	insertTrustedDeviceRevokeStoreRow(t, f, "tenant-b", "query-other-owner", otherTenant, "deployment-a", "revoked", 1)
	binding := trustedDeviceRevokeStoreBinding(t, f)
	historicalCommand := trustedDeviceRevokeStoreCommand(t, f, "tenant-a", "identity.mfa.trusted-device-revoke")
	command := mustContinuationCommandBytes(string(binding.CommandID))
	now := time.Now().UTC().Truncate(time.Microsecond)
	tx := beginTrustedDeviceRevokeStoreTx(t, f)
	if _, err := tx.Exec(f.ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'`); err != nil {
		t.Fatal(err)
	}
	seedTrustedDeviceRevokeQueryLoad(t, f.ctx, tx, historicalCommand, now)
	var engine, columns, indexes string
	var unrelated, historical, active int
	if err := tx.QueryRow(f.ctx, `SELECT version(),
(SELECT string_agg(column_name||':'||COALESCE(domain_name,udt_name),',' ORDER BY ordinal_position) FROM information_schema.columns WHERE table_schema='identity_mfa' AND table_name='trusted_devices'),
(SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity_mfa' AND tablename IN('trusted_devices','trusted_device_revocation_authorities')),
(SELECT count(*) FROM identity_mfa.trusted_devices WHERE user_id='query-other-owner'),
(SELECT count(*) FROM identity_mfa.trusted_devices WHERE user_id='storage-owner' AND revoked_command_id=$1),
(SELECT count(*) FROM identity_mfa.trusted_devices WHERE user_id='storage-owner' AND state='active')`, historicalCommand).Scan(&engine, &columns, &indexes, &unrelated, &historical, &active); err != nil || unrelated != 6002 || historical != 1200 || active != 101 {
		t.Fatal("unexpected populated native revoke distribution", err, unrelated, historical, active)
	}
	t.Logf("engine=%s; unrelated mixed active/terminal=%d (4501 same-tenant, 1501 foreign-tenant); same-owner other-command tombstones=%d; active lookahead=%d; columns=%s; indexes:\n%s", engine, unrelated, historical, active, columns, indexes)
	t.Log("isolated first-observed and warm client samples; setup, savepoints, rollback, authentication, commit durability, cold-cache and concurrent-load effects are excluded; plans report examined rows separately from returned rows")

	for _, count := range []int{0, 1, 100, 101} {
		t.Run(fmt.Sprintf("active-%d", count), func(t *testing.T) {
			caseTx, err := tx.Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer caseTx.Rollback(context.Background())
			if _, err := caseTx.Exec(f.ctx, `DELETE FROM identity_mfa.trusted_devices WHERE tenant_id='tenant-a' AND user_id='storage-owner' AND state='active' AND device_id IN (SELECT device_id FROM identity_mfa.trusted_devices WHERE tenant_id='tenant-a' AND user_id='storage-owner' AND state='active' ORDER BY device_id OFFSET $1)`, count); err != nil {
				t.Fatal(err)
			}
			var ids []string
			rows, err := caseTx.Query(f.ctx, `SELECT device_id FROM identity_mfa.trusted_devices WHERE tenant_id='tenant-a' AND user_id='storage-owner' AND state='active' ORDER BY device_id`)
			if err != nil {
				t.Fatal(err)
			}
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					rows.Close()
					t.Fatal(err)
				}
				ids = append(ids, id)
			}
			rows.Close()
			if err := rows.Err(); err != nil || len(ids) != count {
				t.Fatal("incorrect active boundary fixture", err, len(ids))
			}
			one := string(template.DeviceID)
			oneRows := 0
			if count != 0 {
				one, oneRows = ids[0], 1
			}
			for _, query := range []struct {
				name, sql string
				args      []any
				rows      int
			}{
				{"history-absent", trustedDeviceRevokeHistorySQL, []any{"tenant-a", "storage-owner", command}, 0},
				{"authority-exact", trustedDeviceRevokeAuthoritySQL, []any{"tenant-a", "storage-owner"}, 1},
				{"all-active", trustedDeviceRevokeAllActiveSQL, []any{"tenant-a", "storage-owner"}, count},
				{"one-active", trustedDeviceRevokeOneActiveSQL, []any{"tenant-a", "storage-owner", one}, oneRows},
			} {
				t.Run(query.name, func(t *testing.T) {
					measureTrustedDeviceRevokeSQL(t, f.ctx, caseTx, query.sql, query.args, query.rows, false)
				})
			}
			t.Run("initial-authority", func(t *testing.T) {
				fresh, err := caseTx.Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer fresh.Rollback(context.Background())
				if _, err := fresh.Exec(f.ctx, `DELETE FROM identity_mfa.trusted_device_revocation_authorities WHERE tenant_id='tenant-a' AND user_id='storage-owner'`); err != nil {
					t.Fatal(err)
				}
				measureTrustedDeviceRevokeSQL(t, f.ctx, fresh, trustedDeviceRevokeInitialAuthoritySQL, []any{"tenant-a", "storage-owner", "1"}, 1, true)
			})
			t.Run("advance-authority", func(t *testing.T) {
				measureTrustedDeviceRevokeSQL(t, f.ctx, caseTx, trustedDeviceRevokeAdvanceAuthoritySQL, []any{"tenant-a", "storage-owner", "8", "7"}, 1, true)
			})
			if count <= trustedDeviceRevokeMaximumRows {
				t.Run("batch-update", func(t *testing.T) {
					measureTrustedDeviceRevokeSQL(t, f.ctx, caseTx, trustedDeviceRevokeRowsUpdateSQL, []any{"tenant-a", "storage-owner", command, now, "8", strings.Join(ids, ",")}, count, true)
				})
			}

			var target mfa.TrustedDeviceID
			beforeRevision := uint64(7)
			if count == 1 {
				target = mfa.TrustedDeviceID(ids[0])
				beforeRevision = 0
				if _, err := caseTx.Exec(f.ctx, `DELETE FROM identity_mfa.trusted_device_revocation_authorities WHERE tenant_id='tenant-a' AND user_id='storage-owner'`); err != nil {
					t.Fatal(err)
				}
			}
			before := trustedDeviceRevokeQuerySnapshot(t, f.ctx, caseTx)
			var stageSamples, recoverySamples, replaySamples [4]time.Duration
			for sample := range stageSamples {
				attempt, err := caseTx.Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer attempt.Rollback(context.Background())
				counted := &trustedDeviceRevokeQueryCounter{store: trustedDeviceRevokeStoreForTest(attempt)}
				store := trustedDeviceRevokeStore{query: counted.query, exec: counted.exec}
				started := time.Now()
				effect, stageErr := stageTrustedDeviceRevokeRows(f.ctx, store, binding, target, now)
				stageSamples[sample] = time.Since(started)
				wantQueries := 5
				if count == 0 || count == 101 {
					wantQueries = 3
				}
				if counted.queries != wantQueries {
					t.Fatal("native transaction amplified query count", counted.queries, wantQueries)
				}
				if count == 101 {
					if stageErr == nil || !reflect.DeepEqual(effect, trustedDeviceRevokeEffect{}) || trustedDeviceRevokeQuerySnapshot(t, f.ctx, attempt) != before {
						t.Fatal("oversize transaction staged partial changes", stageErr)
					}
				} else {
					if stageErr != nil || len(effect.Rows) != count || effect.DeviceID != target || effect.AuthorityBefore != beforeRevision || effect.AuthorityAfter != beforeRevision+uint64(min(count, 1)) {
						t.Fatal("native transaction changed selected count or revision", stageErr)
					}
					after := trustedDeviceRevokeQuerySnapshot(t, f.ctx, attempt)
					if after.immutable != before.immutable || after.foreign != before.foreign || count == 0 && after != before {
						t.Fatal("revoke changed original expiry/session fields, foreign records or no-op state")
					}
					counted.queries = 0
					started = time.Now()
					recovered, err := recoverTrustedDeviceRevokeRows(f.ctx, counted.query, binding, target)
					recoverySamples[sample] = time.Since(started)
					if err != nil || counted.queries != 1 || count > 0 && !reflect.DeepEqual(recovered, effect) || count == 0 && len(recovered.Rows) != 0 {
						t.Fatal("native recovery changed original effect or amplified queries", err, counted.queries)
					}
					counted.queries = 0
					started = time.Now()
					replayed, err := stageTrustedDeviceRevokeRows(f.ctx, store, binding, target, now.Add(time.Second))
					replaySamples[sample] = time.Since(started)
					wantReplay := 1
					if count == 0 {
						wantReplay = 3
					}
					if err != nil || !reflect.DeepEqual(replayed, effect) || counted.queries != wantReplay || trustedDeviceRevokeQuerySnapshot(t, f.ctx, attempt) != after {
						t.Fatal("same-command retry changed tombstones or current revision", err, counted.queries)
					}
					if sample == 0 {
						measureTrustedDeviceRevokeSQL(t, f.ctx, attempt, trustedDeviceRevokeHistorySQL, []any{"tenant-a", "storage-owner", command}, count, false)
					}
				}
				if err := attempt.Rollback(f.ctx); err != nil {
					t.Fatal(err)
				}
				if trustedDeviceRevokeQuerySnapshot(t, f.ctx, caseTx) != before {
					t.Fatal("rollback retained provisional device or authority changes")
				}
			}
			t.Logf("actual helper stage first=%s warm=%v; recovery first=%s warm=%v; same-command stage first=%s warm=%v", stageSamples[0], stageSamples[1:], recoverySamples[0], recoverySamples[1:], replaySamples[0], replaySamples[1:])
		})
	}
}

func seedTrustedDeviceRevokeQueryLoad(t *testing.T, ctx context.Context, tx pgx.Tx, historicalCommand []byte, now time.Time) {
	t.Helper()
	// Retain the real schema, FK parents, immutable issuance columns and indexes.
	// Distinct issuing commands are bulk-created, not dropped constraints or mocks.
	const prepare = `CREATE TEMP TABLE revoke_query_seed ON COMMIT DROP AS
SELECT n,
 CASE WHEN n<=4500 OR n>6000 THEN 'tenant-a' ELSE 'tenant-b' END AS tenant,
 CASE WHEN n>6000 THEN 'storage-owner' ELSE 'query-other-owner' END AS owner,
 substring(sha256(convert_to('revoke-query-origin-'||n,'UTF8')) FROM 1 FOR 16) AS origin,
 translate(rtrim(encode(substring(sha256(convert_to('revoke-query-device-'||n,'UTF8')) FROM 1 FOR 16),'base64'),'='),'+/','-_') AS device
FROM generate_series(1,7301) n;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
SELECT origin,tenant,'identity.mfa.totp-verify',sha256(convert_to(device,'UTF8')),1,decode('01','hex') FROM revoke_query_seed;
INSERT INTO identity.commands(command_id,tenant_id,purpose)
SELECT origin,tenant,'identity.mfa.totp-verify' FROM revoke_query_seed;`
	if _, err := tx.Exec(ctx, prepare); err != nil {
		t.Fatal("populate rollback-contained native command parents", err)
	}
	const insert = `INSERT INTO identity_mfa.trusted_devices(
tenant_id,user_id,device_id,deployment,state,version,digest_version,digest,issued_at,expires_at,
factor_id,enrollment_version,factor_authority_version,issuing_command_id,issuing_purpose,
primary_command_id,continuation_id,continuation_scope_digest,continuation_version,
session_schema,session_id,session_version,family_id,family_version,session_digest_version,session_digest,session_authority,
revoked_command_id,revoked_purpose,revoked_at,revocation_authority_version)
SELECT d.tenant_id,d.user_id,s.device,d.deployment,
CASE WHEN s.n>7200 OR s.n<=6000 AND s.n%2=0 THEN 'active' ELSE 'revoked' END,
CASE WHEN s.n BETWEEN 6001 AND 7200 THEN 2 ELSE 1 END,d.digest_version,sha256(convert_to(s.device,'UTF8')),d.issued_at,d.expires_at,
d.factor_id,d.enrollment_version,d.factor_authority_version,s.origin,d.issuing_purpose,
d.primary_command_id,d.continuation_id,d.continuation_scope_digest,d.continuation_version,
d.session_schema,d.session_id,d.session_version,d.family_id,d.family_version,d.session_digest_version,d.session_digest,d.session_authority,
CASE WHEN s.n BETWEEN 6001 AND 7200 THEN $1::bytea END,
CASE WHEN s.n BETWEEN 6001 AND 7200 THEN 'identity.mfa.trusted-device-revoke' END,
CASE WHEN s.n BETWEEN 6001 AND 7200 THEN $2::timestamptz END,
CASE WHEN s.n BETWEEN 6001 AND 7200 THEN 1::numeric END
FROM revoke_query_seed s JOIN identity_mfa.trusted_devices d ON d.tenant_id=s.tenant AND d.user_id=s.owner`
	if _, err := tx.Exec(ctx, insert, historicalCommand, now); err != nil {
		t.Fatal("populate rollback-contained native revoke workload", err)
	}
	const finish = `INSERT INTO identity_mfa.trusted_device_revocation_authorities(tenant_id,user_id,version) VALUES('tenant-a','storage-owner',7);
ANALYZE identity_mfa.trusted_devices;
ANALYZE identity_mfa.trusted_device_revocation_authorities;`
	if _, err := tx.Exec(ctx, finish); err != nil {
		t.Fatal("refresh representative native workload statistics", err)
	}
}

func measureTrustedDeviceRevokeSQL(t *testing.T, ctx context.Context, tx pgx.Tx, sql string, args []any, expected int, write bool) {
	t.Helper()
	values, oids, formats := trustedDeviceIssueBinaryBindings(t, args)
	types := make([]string, len(args))
	for i, arg := range args {
		types[i] = fmt.Sprintf("%T", arg)
	}
	t.Logf("actual SQL=%s; native Work argument types=%v; explicit binary parameter OIDs=%v", sql, types, oids)
	var samples [4]time.Duration
	for i := range samples {
		attempt, err := tx.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer attempt.Rollback(context.Background())
		started := time.Now()
		result := attempt.Conn().PgConn().ExecParams(ctx, sql, values, oids, formats, nil).Read()
		samples[i] = time.Since(started)
		if result.Err != nil {
			t.Fatal("execute exact native scalar bindings", result.Err)
		}
		if write && result.CommandTag.RowsAffected() != int64(expected) || !write && len(result.Rows) != expected {
			t.Fatal("direct native query changed returned/affected count", len(result.Rows), result.CommandTag.RowsAffected(), expected)
		}
		if err := attempt.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("direct first-observed client=%s; three warm client samples=%v", samples[0], samples[1:])
	planTx, err := tx.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer planTx.Rollback(context.Background())
	result := planTx.Conn().PgConn().ExecParams(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+sql, values, oids, formats, nil).Read()
	if result.Err != nil || len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
		t.Fatal("execute native revoke plan in rollback savepoint", result.Err)
	}
	wire := result.Rows[0][0]
	var plan []struct {
		Plan trustedDeviceRevokePlanNode
	}
	if err := json.Unmarshal(wire, &plan); err != nil || len(plan) != 1 {
		t.Fatal("decode native revoke plan", err)
	}
	returned := expected
	if write {
		returned = 0 // PostgreSQL ModifyTable without RETURNING emits no rows.
	}
	if plan[0].Plan.Rows != float64(returned) {
		t.Fatal("plan returned count differs from actual statement", plan[0].Plan.Rows, returned)
	}
	t.Logf("instrumented actual plan (rows/filters per loop, loops, buffers, planning/execution ms): %s", wire)
	inspectTrustedDeviceRevokePlan(t, plan[0].Plan)
	if err := planTx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
}

type trustedDeviceRevokePlanNode struct {
	Type           string  `json:"Node Type"`
	Relation       string  `json:"Relation Name"`
	Rows           float64 `json:"Actual Rows"`
	Loops          float64 `json:"Actual Loops"`
	RemovedFilter  float64 `json:"Rows Removed by Filter"`
	RemovedRecheck float64 `json:"Rows Removed by Index Recheck"`
	Plans          []trustedDeviceRevokePlanNode
}

func inspectTrustedDeviceRevokePlan(t *testing.T, node trustedDeviceRevokePlanNode) {
	t.Helper()
	// A sequential scan over the one-row authority table is legitimate. Reject
	// examined unrelated/history rows, not planner names or a guessed tiny-table
	// preference. Do not double-count inclusive parent/child work or buffers.
	if node.Relation != "" || node.Type == "Bitmap Index Scan" {
		work := (node.Rows + node.RemovedFilter + node.RemovedRecheck) * node.Loops
		if work > 101 {
			t.Errorf("native revoke exceeded 101 examined tuples per relation access: relation=%s access=%s examined=%g", node.Relation, node.Type, work)
		}
	}
	for _, child := range node.Plans {
		inspectTrustedDeviceRevokePlan(t, child)
	}
}

type trustedDeviceRevokeQueryState struct{ immutable, foreign, complete string }

func trustedDeviceRevokeQuerySnapshot(t *testing.T, ctx context.Context, tx pgx.Tx) trustedDeviceRevokeQueryState {
	t.Helper()
	var state trustedDeviceRevokeQueryState
	if err := tx.QueryRow(ctx, `SELECT
md5(string_agg((to_jsonb(d)-ARRAY['state','version','revoked_command_id','revoked_purpose','revoked_at','revocation_authority_version'])::text,'' ORDER BY tenant_id,user_id,device_id)),
COALESCE(md5(string_agg(to_jsonb(d)::text,'' ORDER BY tenant_id,user_id,device_id) FILTER(WHERE user_id<>'storage-owner')),''),
md5(string_agg(to_jsonb(d)::text,'' ORDER BY tenant_id,user_id,device_id))||COALESCE((SELECT version::text FROM identity_mfa.trusted_device_revocation_authorities WHERE tenant_id='tenant-a' AND user_id='storage-owner'),'0')
FROM identity_mfa.trusted_devices d`).Scan(&state.immutable, &state.foreign, &state.complete); err != nil {
		t.Fatal("snapshot original issuance/session identity and provisional transitions", err)
	}
	return state
}

type trustedDeviceRevokeQueryCounter struct {
	store   trustedDeviceRevokeStore
	queries int
}

func (tx *trustedDeviceRevokeQueryCounter) query(ctx context.Context, sql string, args ...any) (trustedDeviceRevokeRows, error) {
	tx.queries++
	return tx.store.query(ctx, sql, args...)
}

func (tx *trustedDeviceRevokeQueryCounter) exec(ctx context.Context, sql string, args ...any) (int64, error) {
	tx.queries++
	return tx.store.exec(ctx, sql, args...)
}
