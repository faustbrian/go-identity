//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type ssoRecoveryUseStatement struct {
	sql  string
	args []any
}

// Capture real helper SQL and pgx bindings without replacing its storage path.
type ssoRecoveryUseQueryTrace struct {
	preAuthTestTx
	statements []ssoRecoveryUseStatement
}

func (q *ssoRecoveryUseQueryTrace) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	q.statements = append(q.statements, ssoRecoveryUseStatement{sql, append([]any(nil), args...)})
	return ssoRecoveryUseWorkTextQuery(ctx, q.Tx, sql, args...)
}

func (q *ssoRecoveryUseQueryTrace) Exec(ctx context.Context, sql string, args ...any) (int64, error) {
	rows, err := q.Query(ctx, sql, args...)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	for rows.Next() {
	}
	return rows.CommandTag().RowsAffected(), rows.Err()
}

// Work.Query and encodeWorkParameters force each string to text OID 25,
// binary format 1 through ExecParams, rather than letting pgx infer a domain
// parameter from SQL. These helpers use only that string profile (or no args
// for the clock). Mirror that wire boundary for samples AND EXPLAIN, without
// claiming this borrowed test adapter supplies protected Work ownership.
func ssoRecoveryUseWorkTextQuery(ctx context.Context, tx pgx.Tx, sql string, args ...any) (pgx.Rows, error) {
	codecs := pgtype.NewMap()
	values := make([][]byte, len(args))
	oids := make([]uint32, len(args))
	formats := make([]int16, len(args))
	for i, arg := range args {
		value, ok := arg.(string)
		if !ok {
			return nil, errors.New("recovery marker query expected only native Work string parameters")
		}
		oids[i], formats[i] = pgtype.TextOID, pgtype.BinaryFormatCode
		encoded, err := codecs.Encode(oids[i], formats[i], value, make([]byte, 0))
		if err != nil {
			return nil, err
		}
		values[i] = encoded
	}
	return pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, sql, values, oids, formats, nil)), nil
}

func (q *ssoRecoveryUseQueryTrace) DatabaseTime(ctx context.Context) (time.Time, error) {
	rows, err := q.Query(ctx, `SELECT clock_timestamp()`)
	if err != nil {
		return time.Time{}, err
	}
	defer rows.Close()
	var now time.Time
	if err := readSessionAdmission(rows, &now); err != nil {
		return time.Time{}, err
	}
	return now.UTC(), nil
}

func TestSSORecoverySessionUsePointQueriesAtScale(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	installSSORecoveryStorage(t, ctx, pool)
	c := Config{Schema: "session_store", MaximumDuration: time.Second}
	history, err := (SSORecoverySessionUseMigrationSource{Schema: c.Schema, Version: 26}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal(err)
		}
	}
	base := ssoRecoveryStorageFixture(t)
	base.TenantID = "query-dense"
	var now time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	base.IssuedAt = now.UTC().Add(-time.Minute + 123*time.Nanosecond)
	base.ExpiresAt = base.IssuedAt.Add(5 * time.Minute)
	base.PreAuthExpiresAt = base.ExpiresAt.Add(time.Minute)
	base.CapabilityExpiresAt = base.ExpiresAt.Add(2 * time.Minute)
	base = ssoRecoveryStorageCSRF(t, base)
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	insertTrace := &ssoRecoveryStorageTrace{preAuthTestTx: preAuthTestTx{tx}}
	if err := InsertSSORecoverySession(ctx, insertTrace, c, ssoRecoveryStorageRecord(t, base)); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	batch := &pgx.Batch{}
	var dense, sparse session.SSORecoverySessionSpec
	for i := 0; i < 20000; i++ {
		s := base
		if i >= 19800 {
			s.TenantID = "query-sparse"
		}
		if i >= 19900 {
			s.TenantID = "query-other"
		}
		digest := sha256.Sum256([]byte(fmt.Sprintf("recovery-use-query-%d", i)))
		id := base64.RawURLEncoding.EncodeToString(digest[:16])
		s.SessionID, s.ConsumeCommandID, s.PreAuthID = identity.CommandID(id), identity.CommandID(id), identity.PreAuthTransactionID(id)
		s.CapabilityID, s.Lookup.Sum = "query-grant-"+id, digest
		s = ssoRecoveryStorageCSRF(t, s)
		if i == 0 {
			dense = s
		}
		if i == 19800 {
			sparse = s
		}
		payload, err := encodeSSORecoverySession(ssoRecoveryStorageRecord(t, s))
		if err != nil {
			t.Fatal(err)
		}
		batch.Queue(insertTrace.sql, string(s.TenantID), string(s.SessionID), s.OrganizationID, string(s.RecipientID), string(s.ConsumeCommandID), string(s.PreAuthID), s.CapabilityID, s.Origin, s.Audience, fmt.Sprint(s.PolicyVersion), s.IssuedAt.UTC().Format(storedTimeLayout), s.ExpiresAt.UTC().Format(storedTimeLayout), s.PreAuthExpiresAt.UTC().Format(storedTimeLayout), s.CapabilityExpiresAt.UTC().Format(storedTimeLayout), int64(s.Lookup.KeyVersion), s.Lookup.Sum[:], payload)
	}
	results := pool.Raw().SendBatch(ctx, batch)
	for i := 0; i < 20000; i++ {
		if tag, err := results.Exec(); err != nil || tag.RowsAffected() != 1 {
			_ = results.Close()
			t.Fatal("seed retained canonical recovery corpus", err)
		}
	}
	if err := results.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `ANALYZE session_store.sso_recovery_sessions`); err != nil {
		t.Fatal(err)
	}
	var engine, columns, indexes string
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(column_name||' '||COALESCE(domain_name,udt_name),',' ORDER BY ordinal_position) FROM information_schema.columns WHERE table_schema='session_store' AND table_name='sso_recovery_sessions'),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='session_store' AND tablename='sso_recovery_sessions')`).Scan(&engine, &columns, &indexes); err != nil {
		t.Fatal(err)
	}
	t.Logf("engine=%s; canonical rows=20000; tenants=19800 dense/100 sparse/100 other; columns=%s; indexes=%s", engine, columns, indexes)
	t.Log("new marker SQL has no predecessor; original full-record SELECT evidence remains TestSSORecoverySessionPointQueriesAtScale; unchanged clock query is not requalified; actual borrowed helper and EXPLAIN replay fresh-map ExecParams with each original string as fixed text OID25/binary1, not pgx inferred domain types; helper samples include canonical validation and time, exclude acquisition/commit/setup; one discarded warmup and three warm samples; normal planner, no knobs; rollback preserves dead-tuple churn; no cold-cache, concurrent-load, production or complete protected-command latency claim")
	assertUnchanged := func(t *testing.T) {
		t.Helper()
		for _, s := range []session.SSORecoverySessionSpec{dense, sparse} {
			var unused bool
			var payload []byte
			if err := pool.Raw().QueryRow(ctx, `SELECT used_at IS NULL AND use_command_id IS NULL,record FROM session_store.sso_recovery_sessions WHERE tenant_id=$1 AND session_id=$2`, string(s.TenantID), string(s.SessionID)).Scan(&unused, &payload); err != nil {
				t.Fatal(err)
			}
			original, err := encodeSSORecoverySession(ssoRecoveryStorageRecord(t, s))
			if err != nil || !unused || !bytes.Equal(original, payload) {
				t.Fatal("measurement changed original evidence or durable availability", err)
			}
		}
	}
	var updateTemplate ssoRecoveryUseStatement
	for _, mode := range []string{"dense", "sparse", "missing-id", "missing-tenant"} {
		t.Run(mode, func(t *testing.T) {
			s := dense
			if mode == "sparse" {
				s = sparse
			}
			if mode == "missing-id" {
				s.SessionID = base.SessionID
			}
			if mode == "missing-tenant" {
				s.TenantID = "query-absent"
			}
			s = ssoRecoveryStorageCSRF(t, s)
			expected := ssoRecoveryStorageRecord(t, s)
			command := ssoRecoveryUseCommand(t)
			found := mode == "dense" || mode == "sparse"
			for sample := 0; sample < 4; sample++ {
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				trace := &ssoRecoveryUseQueryTrace{preAuthTestTx: preAuthTestTx{tx}}
				started := time.Now()
				useErr := UseSSORecoverySession(ctx, trace, c, expected, command)
				useElapsed := time.Since(started)
				useStatements := append([]ssoRecoveryUseStatement(nil), trace.statements...)
				trace.statements = nil
				started = time.Now()
				usedAt, checkErr := CheckSSORecoverySessionUse(ctx, trace, c, expected, command)
				checkElapsed := time.Since(started)
				var forbidden identity.ForbiddenError
				if found && (useErr != nil || checkErr != nil || usedAt.IsZero() || len(useStatements) != 4 || len(trace.statements) != 2) ||
					!found && (!errors.As(useErr, &forbidden) || !errors.As(checkErr, &forbidden) || len(useStatements) != 1 || len(trace.statements) != 1) {
					_ = tx.Rollback(ctx)
					t.Fatal("actual borrowed helper point outcome/query count changed", useErr, checkErr)
				}
				measured := []ssoRecoveryUseStatement{trace.statements[0], useStatements[0]}
				if found {
					updateTemplate = useStatements[3]
					measured = append(measured, updateTemplate)
				} else {
					// A missing helper never reaches UPDATE. This additional plan
					// partition keeps its captured SQL/time/command and native types,
					// with the actual absent lookup's tenant/session bindings.
					if len(updateTemplate.args) != 4 {
						_ = tx.Rollback(ctx)
						t.Fatal("successful helper UPDATE capture required before absent diagnostic partition")
					}
					args := append([]any(nil), updateTemplate.args...)
					args[0], args[1] = useStatements[0].args[0], useStatements[0].args[1]
					measured = append(measured, ssoRecoveryUseStatement{updateTemplate.sql, args})
				}
				if err := tx.Rollback(ctx); err != nil {
					t.Fatal(err)
				}
				assertUnchanged(t)
				if sample > 0 {
					t.Logf("warm_sample=%d use_helper=%s use_queries=%d check_helper=%s check_queries=%d found=%t", sample, useElapsed, len(useStatements), checkElapsed, len(trace.statements), found)
				}
				for i, statement := range measured {
					tx, err := pool.Raw().Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					var encoded []byte
					started := time.Now()
					rows, queryErr := ssoRecoveryUseWorkTextQuery(ctx, tx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+statement.sql, statement.args...)
					err = queryErr
					if err == nil {
						err = readSessionAdmission(rows, &encoded)
						rows.Close()
					}
					explainElapsed := time.Since(started)
					if err != nil {
						_ = tx.Rollback(ctx)
						t.Fatal("measure exact captured marker SQL", err)
					}
					if i == 2 && found {
						var markerAt, markerCommand string
						if err := tx.QueryRow(ctx, `SELECT used_at,use_command_id FROM session_store.sso_recovery_sessions WHERE tenant_id=$1 AND session_id=$2`, statement.args[0], statement.args[1]).Scan(&markerAt, &markerCommand); err != nil || markerAt != statement.args[2] || markerCommand != statement.args[3] {
							_ = tx.Rollback(ctx)
							t.Fatal("analyzed update did not stage exact original driver bindings", err)
						}
					}
					if err := tx.Rollback(ctx); err != nil {
						t.Fatal(err)
					}
					assertUnchanged(t)
					var plans []struct {
						Plan          adminRevokePairQueryPlan
						PlanningTime  float64 `json:"Planning Time"`
						ExecutionTime float64 `json:"Execution Time"`
					}
					if json.Unmarshal(encoded, &plans) != nil || len(plans) != 1 {
						t.Fatal("invalid marker plan")
					}
					inspectAdminRevokeAllQueryPlan(t, plans[0].Plan, "sso_recovery_sessions", 1)
					assertSSORecoveryUsePointPlan(t, plans[0].Plan, found, mode == "missing-tenant")
					if sample == 0 {
						types := make([]string, len(statement.args))
						for j, arg := range statement.args {
							types[j] = fmt.Sprintf("%T", arg)
						}
						t.Logf("statement=%d actual SQL=%s; native binding types=%v; all_parameters=text_OID25_binary1; diagnostic_absent_update=%t", i, statement.sql, types, i == 2 && !found)
					} else {
						t.Logf("warm_sample=%d statement=%d planning_ms=%g server_ms=%g client_explain=%s exact_plan=%s", sample, i, plans[0].PlanningTime, plans[0].ExecutionTime, explainElapsed, encoded)
					}
				}
			}
		})
	}
	assertUnchanged(t)
	var total, used int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE used_at IS NOT NULL OR use_command_id IS NOT NULL) FROM session_store.sso_recovery_sessions`).Scan(&total, &used); err != nil || total != 20000 || used != 0 {
		t.Fatal("query qualification left durable effects", total, used, err)
	}
}

func assertSSORecoveryUsePointPlan(t *testing.T, root adminRevokePairQueryPlan, found, absentTenant bool) {
	t.Helper()
	if absentTenant && root.SharedHitBlocks+root.SharedReadBlocks > 8 {
		t.Errorf("absent-tenant marker plan touched %g shared blocks, want at most eight", root.SharedHitBlocks+root.SharedReadBlocks)
	}
	var exactIndex bool
	var visit func(adminRevokePairQueryPlan)
	visit = func(node adminRevokePairQueryPlan) {
		if node.Relation == "sso_recovery_sessions" && node.Index != "" && strings.Contains(node.IndexCondition, "tenant_id") {
			// An absent tenant has no candidate rows in any tenant-prefixed
			// index. Permit that cheaper empty branch only with zero examined
			// work and bounded buffers; populated tenants still require both
			// exact index keys, including their missing-session partition.
			if strings.Contains(node.IndexCondition, "session_id") {
				exactIndex = true
			} else if absentTenant && !found && node.ActualRows == 0 && node.RemovedFilter == 0 && node.RemovedRecheck == 0 {
				exactIndex = true
			}
			if absentTenant && (node.ActualRows != 0 || node.RemovedFilter != 0 || node.RemovedRecheck != 0) {
				t.Error("absent-tenant marker plan examined or filtered a stored row")
			}
			want := float64(0)
			if found {
				want = 1
			}
			if node.ActualRows*node.ActualLoops != want {
				t.Errorf("exact point plan returned %g rows, want %g", node.ActualRows*node.ActualLoops, want)
			}
		}
		for _, child := range node.Plans {
			visit(child)
		}
	}
	visit(root)
	if !exactIndex {
		t.Error("marker SQL did not use an exact tenant/session index")
	}
}
