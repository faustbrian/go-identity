//go:build integration

package postgres

import (
	"context"
	"crypto/md5"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestBearerAliasMigrationAndPointQueriesAtScale(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	db := stdlib.OpenDB(*pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	source := BearerAliasMigrationSource{Schema: "session_store", Version: 160}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal(err)
	}
	var before string
	if err := pool.Raw().QueryRow(ctx, `SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY tenant_id,session_id),'[]'::jsonb)::text FROM session_store.sessions s`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("idempotent migration preflight", err)
	}
	var after string
	if err := pool.Raw().QueryRow(ctx, `SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY tenant_id,session_id),'[]'::jsonb)::text FROM session_store.sessions s`).Scan(&after); err != nil || before != after {
		t.Fatal("alias migration modified existing browser records", err)
	}
	t.Run("zero-row installation fence has no statement trigger and bounds conflicting DDL", func(t *testing.T) {
		var statements int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_trigger WHERE tgrelid='session_store.sessions'::regclass AND NOT tgisinternal AND tgenabled<>'D' AND (tgtype&16)<>0 AND (tgtype&1)=0`).Scan(&statements); err != nil || statements != 0 {
			t.Fatal("statement-level UPDATE action makes zero-row fence unsupported", statements, err)
		}
		owner, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer owner.Rollback(ctx)
		tag, err := owner.Exec(ctx, bearerAliasInstallationFenceSQL(`"session_store"`))
		if err != nil || tag.RowsAffected() != 0 {
			t.Fatal("installation fence changed a native row", err)
		}
		installer, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer installer.Rollback(ctx)
		if _, err := installer.Exec(ctx, `SET LOCAL lock_timeout='100ms'`); err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		_, err = installer.Exec(ctx, `LOCK TABLE session_store.sessions IN SHARE ROW EXCLUSIVE MODE`)
		var conflict *pgconn.PgError
		if !errors.As(err, &conflict) || conflict.Code != "55P03" {
			t.Fatal("install fence did not hold expected conflicting table lock", err)
		}
		t.Logf("statement_update_triggers=0 affected_rows=0 install_lock_timeout=100ms actual_wait=%s", time.Since(started))
	})
	// This native-width clone retains domains, constraints and both indexes.
	// LIKE omits FKs: canonical acceptance covers those writes atomically; this
	// corpus measures read access and incremental new-table index costs only.
	if _, err := pool.Raw().Exec(ctx, `CREATE SCHEMA bearer_alias_plan;
CREATE TABLE bearer_alias_plan.bearer_aliases(LIKE session_store.bearer_aliases INCLUDING ALL);
CREATE TABLE bearer_alias_plan.bearer_alias_payloads(LIKE session_store.bearer_alias_payloads INCLUDING ALL);
INSERT INTO bearer_alias_plan.bearer_aliases(tenant_id,command_id,purpose,lookup_commitment,issued_at,effect_digest)
SELECT CASE WHEN g<=19800 THEN 'plan-dense' ELSE 'plan-sparse' END,
decode(md5(g::text),'hex'),'identity.session.bearer-issue',
decode(md5(g::text)||md5(g::text),'hex'),'2026-01-01T10:00:00Z'::timestamptz,
decode(md5(g::text)||md5(g::text),'hex') FROM generate_series(1,20000) g;
INSERT INTO bearer_alias_plan.bearer_alias_payloads(tenant_id,command_id,user_id,source_session_id,source_version,audience,digest_version,digest,expires_at)
SELECT CASE WHEN g<=19800 THEN 'plan-dense' ELSE 'plan-sparse' END,decode(md5(g::text),'hex'),
CASE WHEN g<=19000 THEN 'dense-user' ELSE 'sparse-user' END,'source-'||g::text,7,'api',1,
decode(md5(g::text)||md5(g::text),'hex'),CASE WHEN g%5=0 THEN '2099-01-01T10:05:00Z' ELSE '2026-01-01T10:05:00Z' END::timestamptz FROM generate_series(1,20000) g;
ANALYZE bearer_alias_plan.bearer_aliases;
ANALYZE bearer_alias_plan.bearer_alias_payloads`); err != nil {
		t.Fatal("prepare representative native alias shape", err)
	}
	var engine, indexes, types string
	var dense, sparse int
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
(SELECT count(*) FROM bearer_alias_plan.bearer_aliases WHERE tenant_id='plan-dense'),
(SELECT count(*) FROM bearer_alias_plan.bearer_aliases WHERE tenant_id='plan-sparse'),
(SELECT string_agg(pg_get_indexdef(indexrelid)||' valid='||indisvalid::text,E'\n') FROM pg_index WHERE indrelid IN('bearer_alias_plan.bearer_aliases'::regclass,'bearer_alias_plan.bearer_alias_payloads'::regclass)),
(SELECT string_agg(attname||' '||format_type(atttypid,atttypmod),', ' ORDER BY attnum) FROM pg_attribute WHERE attrelid='bearer_alias_plan.bearer_alias_payloads'::regclass AND attnum>0 AND NOT attisdropped)`).Scan(&engine, &dense, &sparse, &indexes, &types); err != nil || dense != 19800 || sparse != 200 {
		t.Fatal("native alias schema context", err)
	}
	t.Log(engine, types, indexes)
	lookupDigest := func(s string) []byte {
		sum := md5.Sum([]byte(s))
		return append(append([]byte{}, sum[:]...), sum[:]...)
	}
	for _, tc := range []struct {
		name, tenant, ordinal, audience string
		want                            float64
	}{{"dense", "plan-dense", "1", "api", 1}, {"sparse", "plan-sparse", "19999", "api", 1}, {"absent", "plan-dense", "30000", "api", 0}, {"foreign-tenant", "foreign", "1", "api", 0}, {"foreign-audience", "plan-dense", "1", "foreign", 0}} {
		t.Run(tc.name, func(t *testing.T) {
			args := []any{tc.tenant, int64(1), lookupDigest(tc.ordinal), tc.audience}
			var maxClient time.Duration
			for range 5 {
				started := time.Now()
				rows, err := pool.Raw().Query(ctx, bearerAliasLookupSQL(`"bearer_alias_plan"`), args...)
				if err != nil {
					t.Fatal(err)
				}
				count := 0
				for rows.Next() {
					count++
				}
				err = rows.Err()
				rows.Close()
				maxClient = max(maxClient, time.Since(started))
				if err != nil || float64(count) != tc.want {
					t.Fatal("exact native driver lookup result", count, err)
				}
				var raw []byte
				if err := pool.Raw().QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+bearerAliasLookupSQL(`"bearer_alias_plan"`), args...).Scan(&raw); err != nil {
					t.Fatal(err)
				}
				var plans []struct {
					Plan          adminRevokePairQueryPlan
					ExecutionTime float64 `json:"Execution Time"`
				}
				if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
					t.Fatal("native alias point plan", err)
				}
				indexKey := "digest"
				if tc.name == "foreign-tenant" {
					// An absent tenant can use either existing unique index;
					// require bounded indexed work, not one forced planner choice.
					indexKey = "tenant_id"
				}
				assertAccountSetWorkPointPlan(t, plans[0].Plan, "bearer_alias_payloads", indexKey, 1)
				if plans[0].Plan.ActualRows != tc.want {
					t.Fatal("alias plan result changed")
				}
				t.Logf("native params string,int64,[]byte,string; server=%.3fms client-max=%s", plans[0].ExecutionTime, maxClient)
			}
		})
	}
	t.Run("recovery point access with actual Work binding types", func(t *testing.T) {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		id := md5.Sum([]byte("1"))
		rows, err := accountSetWorkPlanQuery(ctx, tx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+bearerAliasRecoverySQL(`"bearer_alias_plan"`), "plan-dense", id[:], "identity.session.bearer-issue")
		if err != nil {
			t.Fatal(err)
		}
		var raw []byte
		err = readSessionAdmission(rows, &raw)
		rows.Close()
		if err != nil {
			t.Fatal(err)
		}
		var plans []struct{ Plan adminRevokePairQueryPlan }
		if err = json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
			t.Fatal(err)
		}
		assertAccountSetWorkPointPlan(t, plans[0].Plan, "bearer_aliases", "command_id", 1)
		if !strings.Contains(plans[0].Plan.IndexCondition, "tenant_id") {
			t.Fatal("recovery lost tenant isolation")
		}
	})
	t.Run("incremental insert cost with actual Work binding types", func(t *testing.T) {
		for sample := range 5 {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			id := md5.Sum([]byte(fmt.Sprint("insert-", sample)))
			digest := lookupDigest(fmt.Sprint("insert-", sample))
			args := []any{"plan-dense", id[:], "identity.session.bearer-issue", digest, time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC), digest}
			started := time.Now()
			rows, err := bearerAliasWorkPlanQuery(ctx, tx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+bearerAliasInsertSQL(`"bearer_alias_plan"`), args...)
			var raw []byte
			if err == nil {
				err = readSessionAdmission(rows, &raw)
				rows.Close()
			}
			elapsed := time.Since(started)
			if err == nil {
				payloadArgs := []any{"plan-dense", id[:], "dense-user", "source-new", "7", "api", int64(1), digest, time.Date(2026, 1, 1, 10, 5, 0, 0, time.UTC)}
				payloadStarted := time.Now()
				payloadRows, payloadErr := bearerAliasWorkPlanQuery(ctx, tx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+bearerAliasPayloadInsertSQL(`"bearer_alias_plan"`), payloadArgs...)
				var payloadRaw []byte
				if payloadErr == nil {
					payloadErr = readSessionAdmission(payloadRows, &payloadRaw)
					payloadRows.Close()
				}
				if payloadErr != nil {
					err = payloadErr
				} else {
					var plans []struct {
						ExecutionTime float64 `json:"Execution Time"`
					}
					if payloadErr = json.Unmarshal(payloadRaw, &plans); payloadErr != nil || len(plans) != 1 {
						t.Fatal("payload insert plan", payloadErr)
					}
					t.Logf("payload insert sample=%d server=%.3fms explain-roundtrip=%s", sample, plans[0].ExecutionTime, time.Since(payloadStarted))
				}
			}
			rollbackErr := tx.Rollback(ctx)
			if err != nil || rollbackErr != nil {
				t.Fatal("measure incremental alias insert", err, rollbackErr)
			}
			var plans []struct {
				Plan          adminRevokePairQueryPlan
				ExecutionTime float64 `json:"Execution Time"`
			}
			if err = json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
				t.Fatal(err)
			}
			t.Logf("insert sample=%d server=%.3fms explain-roundtrip=%s", sample, plans[0].ExecutionTime, elapsed)
		}
	})
	for _, tc := range []struct {
		name, tenant, user string
		limit              int64
	}{{"dense", "plan-dense", "dense-user", 32}, {"sparse", "plan-sparse", "sparse-user", 1}, {"missing", "absent", "dense-user", 32}} {
		for _, kind := range []string{"expiry", "anonymization", "residual", "expiry-backlog"} {
			t.Run(kind+"-"+tc.name, func(t *testing.T) {
				for sample := range 3 {
					tx, err := pool.Raw().Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					query := bearerAliasExpiryDisposeSQL(`"bearer_alias_plan"`)
					args := []any{tc.tenant, tc.user, time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC), tc.limit}
					if kind == "anonymization" {
						query = bearerAliasAnonymizeDisposeSQL(`"bearer_alias_plan"`)
						args = []any{tc.tenant, tc.user, tc.limit}
					}
					if kind == "residual" {
						query = bearerAliasPayloadRemainingSQL(`"bearer_alias_plan"`)
						args = []any{tc.tenant, tc.user}
					}
					if kind == "expiry-backlog" {
						query = bearerAliasExpiryRemainingSQL(`"bearer_alias_plan"`)
						args = []any{tc.tenant, tc.user, time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)}
					}
					started := time.Now()
					rows, err := bearerAliasWorkPlanQuery(ctx, tx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, args...)
					var raw []byte
					if err == nil {
						err = readSessionAdmission(rows, &raw)
						rows.Close()
					}
					elapsed := time.Since(started)
					rollbackErr := tx.Rollback(ctx)
					if err != nil || rollbackErr != nil {
						t.Fatal("measure bounded native alias disposition", err, rollbackErr)
					}
					var plans []struct {
						Plan          adminRevokePairQueryPlan
						ExecutionTime float64 `json:"Execution Time"`
					}
					if err = json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
						t.Fatal(err)
					}
					assertAccountSetWorkPointPlan(t, plans[0].Plan, "bearer_alias_payloads", "tenant_id", int(tc.limit))
					t.Logf("disposition=%s sample=%d limit=%d server=%.3fms explain-roundtrip=%s", kind, sample, tc.limit, plans[0].ExecutionTime, elapsed)
				}
			})
		}
	}
	// The new query has no predecessor. Its incremental operation cost is one
	// indexed alias SELECT before the existing original-session and authority
	// reads (at most four retained lookup keys). These synthetic warm-cache,
	// serialized measurements do not establish production latency or cold I/O.
}

// Match Work's fixed binary primitive encoder, including authoritative UTC
// timestamptz inputs. No application codec executes in the native transaction.
func bearerAliasWorkPlanQuery(ctx context.Context, tx pgx.Tx, sql string, args ...any) (pgx.Rows, error) {
	codecs := pgtype.NewMap()
	values := make([][]byte, len(args))
	oids := make([]uint32, len(args))
	formats := make([]int16, len(args))
	for i, arg := range args {
		formats[i] = pgtype.BinaryFormatCode
		switch arg.(type) {
		case string:
			oids[i] = pgtype.TextOID
		case int64:
			oids[i] = pgtype.Int8OID
		case []byte:
			oids[i] = pgtype.ByteaOID
		case time.Time:
			oids[i] = pgtype.TimestamptzOID
		default:
			return nil, fmt.Errorf("unsupported alias Work binding %T", arg)
		}
		encoded, err := codecs.Encode(oids[i], formats[i], arg, make([]byte, 0))
		if err != nil {
			return nil, err
		}
		values[i] = encoded
	}
	return pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, sql, values, oids, formats, nil)), nil
}
