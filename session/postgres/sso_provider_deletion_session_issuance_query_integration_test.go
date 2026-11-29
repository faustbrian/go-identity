//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestSSOProviderDeletionSessionIssuancePointQueriesAtScale(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	for _, source := range []migrations.Source{
		SSOOIDCSigninMigrationSource{Schema: "session_store", Version: 80, ValidationVersion: 81, PreviousConstraint: "session_issuances_purpose_anonymous_v1"},
		SSOOAuth2SigninMigrationSource{Schema: "session_store", Version: 82, ValidationVersion: 83},
		SSOSAMLSigninMigrationSource{Schema: "session_store", Version: 84, ValidationVersion: 85},
		SSOSAMLIDPSigninMigrationSource{Schema: "session_store", Version: 86, ValidationVersion: 87},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load native enterprise issuance history", err)
		}
		for _, step := range history {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("apply native enterprise issuance history", err)
			}
		}
	}
	conn, err := pool.Raw().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	// LIKE retains native domains, collations, checks, uniqueness and indexes.
	// It does not copy foreign keys: this corpus measures issuance lookup work,
	// not command/user authority, admission or FK maintenance.
	if _, err := conn.Exec(ctx, `CREATE SCHEMA provider_deletion_issuance_plan;
CREATE TABLE provider_deletion_issuance_plan.session_issuances
 (LIKE session_store.session_issuances INCLUDING ALL);
WITH corpus AS (
 SELECT g,CASE WHEN g<=49800 THEN 'query-dense' WHEN g<=49900 THEN 'query-sparse' ELSE 'query-other' END AS tenant_id,
 CASE WHEN g<=49800 THEN g WHEN g<=49900 THEN g-49800 ELSE g-49900 END AS ordinal
 FROM generate_series(1,50000) g
)
INSERT INTO provider_deletion_issuance_plan.session_issuances
 (tenant_id,command_id,purpose,user_id,session_id,family_id,binding_digest,record_digest)
SELECT tenant_id,substring(sha256(convert_to('provider-deletion-issuance-'||g,'UTF8')) FROM 1 FOR 16),
 CASE g%4 WHEN 1 THEN 'identity.sso.oidc-callback' WHEN 2 THEN 'identity.sso.oauth-callback'
 WHEN 3 THEN 'identity.sso.saml-acs' ELSE 'identity.sso.saml-idp-init' END,
 'user-'||lpad((ordinal%100)::text,3,'0'),'issuance-'||lpad(ordinal::text,6,'0'),
 'family-'||lpad(ordinal::text,6,'0'),sha256(convert_to('binding-'||g,'UTF8')),sha256(convert_to('record-'||g,'UTF8'))
FROM corpus;
ANALYZE provider_deletion_issuance_plan.session_issuances;`); err != nil {
		t.Fatal("populate bounded native-width issuance corpus", err)
	}
	var engine, columns, indexes string
	if err := conn.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(a.attname||' '||format_type(a.atttypid,a.atttypmod)||
 CASE WHEN a.attcollation=0 THEN '' ELSE ' COLLATE '||a.attcollation::regcollation::text END,E'\n' ORDER BY a.attnum)
 FROM pg_attribute a WHERE a.attrelid='provider_deletion_issuance_plan.session_issuances'::regclass AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT string_agg(pg_get_indexdef(i.indexrelid)||' valid='||i.indisvalid::text,E'\n' ORDER BY i.indexrelid)
 FROM pg_index i WHERE i.indrelid='provider_deletion_issuance_plan.session_issuances'::regclass)`).Scan(&engine, &columns, &indexes); err != nil {
		t.Fatal("inspect actual engine, types and usable indexes", err)
	}
	var dense, sparse, other, purposes int
	var averageRowBytes float64
	if err := conn.QueryRow(ctx, `SELECT count(*) FILTER (WHERE tenant_id='query-dense'),
 count(*) FILTER (WHERE tenant_id='query-sparse'),count(*) FILTER (WHERE tenant_id='query-other'),
 count(DISTINCT purpose),avg(pg_column_size(s)) FROM provider_deletion_issuance_plan.session_issuances s`).Scan(&dense, &sparse, &other, &purposes, &averageRowBytes); err != nil || dense != 49800 || sparse != 100 || other != 100 || purposes != 4 {
		t.Fatal("wrong populated tenant/purpose distribution", dense, sparse, other, purposes, err)
	}
	t.Logf("engine=%s; native_pgxtype_mode=%s; synthetic rows=%d dense/%d sparse/%d other; four evenly distributed enterprise purposes and 100 user identities per tenant; average_row_bytes=%.1f; columns:\n%s\nindexes:\n%s", engine, conn.Conn().Config().DefaultQueryExecMode, dense, sparse, other, averageRowBytes, columns, indexes)
	t.Log("new queries have no predecessor: incremental cost is one observation SELECT plus one protected FOR SHARE point query per target, with no iteration/paging; other session read/revocation/coordinator statements are excluded. Samples use native pgx for observation and the kernel Work text-OID25/bytea-OID17 binary1 ExecParams model for locking, including EXPLAIN. This model does not supply protected Work ownership. One discarded warmup, three warm samples, normal planner; no cold-cache, concurrent-load, churn, production or complete owning-command latency claim. Client query/explain times exclude pool acquisition, transaction setup and rollback.")

	tests := []providerDeletionIssuanceQueryCase{}
	for i := 1; i <= 4; i++ {
		tests = append(tests, providerDeletionIssuanceQueryFixture(fmt.Sprintf("dense/profile-%d", i), i, "query-dense", i))
		tests = append(tests, providerDeletionIssuanceQueryFixture(fmt.Sprintf("sparse/profile-%d", i), 49800+i, "query-sparse", i))
	}
	tests = append(tests, providerDeletionIssuanceQueryFixture("other/exact-hit", 49901, "query-other", 1))
	for _, tenant := range []string{"query-dense", "query-sparse"} {
		test := providerDeletionIssuanceQueryFixture(tenant+"/missing-id", 50001, tenant, 50001)
		test.selectFound, test.lockFound = false, false
		tests = append(tests, test)
	}
	for _, test := range []providerDeletionIssuanceQueryCase{
		providerDeletionIssuanceQueryFixture("sparse/dense-command", 1, "query-sparse", 1),
		providerDeletionIssuanceQueryFixture("dense/sparse-command", 49801, "query-dense", 1),
		providerDeletionIssuanceQueryFixture("missing-tenant", 1, "query-absent", 1),
	} {
		test.selectFound, test.lockFound = false, false
		tests = append(tests, test)
	}
	for _, base := range []providerDeletionIssuanceQueryCase{tests[0], tests[1]} {
		for i, mismatch := range []struct{ name, value string }{
			{"purpose", "identity.sso.oauth-callback"},
			{"user", "user-002"},
			{"session", "issuance-000002"},
			{"family", "family-000002"},
		} {
			test := base
			test.name += "/wrong-" + mismatch.name
			test.lockArgs = append([]any(nil), base.lockArgs...)
			test.lockArgs[2+i] = mismatch.value
			test.lockFound = false
			tests = append(tests, test)
		}
	}
	schema := pgx.Identifier{"provider_deletion_issuance_plan"}.Sanitize()
	for _, test := range tests {
		for _, lock := range []bool{false, true} {
			if !lock && test.selectFound && !test.lockFound {
				// Only lock linkage changed; the observation inputs are unchanged.
				continue
			}
			t.Run(fmt.Sprintf("%s/lock=%t", test.name, lock), func(t *testing.T) {
				query, args, found := providerDeletionIssuanceSelect(schema), []any{test.tenant, test.command}, test.selectFound
				if lock {
					query, args, found = providerDeletionIssuanceLock(schema), test.lockArgs, test.lockFound
				}
				types := make([]string, len(args))
				for i, arg := range args {
					types[i] = fmt.Sprintf("%T", arg)
				}
				t.Logf("SQL=%s; native_go_types=%v; tenant=%s; synthetic_command=%x; fixed_Work_profile=%t", query, types, test.tenant, test.command, lock)
				for sample := 0; sample < 4; sample++ {
					var clientQuery, clientExplain time.Duration
					var encoded []byte
					for _, explain := range []bool{false, true} {
						func() {
							tx, err := conn.Begin(ctx)
							if err != nil {
								t.Fatal(err)
							}
							defer func() {
								cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
								defer cancel()
								if err := tx.Rollback(cleanup); err != nil {
									t.Error("rollback issuance query sample", err)
								}
							}()
							if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
								t.Fatal(err)
							}
							statement := query
							if explain {
								statement = "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) " + query
							}
							started := time.Now()
							rows, err := providerDeletionIssuanceQuery(ctx, tx, lock, statement, args...)
							if err != nil {
								t.Fatal("execute exact issuance SQL/bindings", err)
							}
							if explain {
								defer rows.Close()
								if err := readSessionAdmission(rows, &encoded); err != nil {
									t.Fatal("read analyzed issuance plan", err)
								}
								clientExplain = time.Since(started)
							} else if lock {
								got, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
								clientQuery = time.Since(started)
								if err != nil || len(got) != providerDeletionIssuanceExpectedRows(found) || found && !bytes.Equal(got[0], test.command) {
									t.Fatal("lock returned the wrong exact issuance", got, err)
								}
							} else {
								got, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (providerDeletionIssuanceQueryRecord, error) {
									var record providerDeletionIssuanceQueryRecord
									err := row.Scan(&record.purpose, &record.user, &record.session, &record.family)
									return record, err
								})
								clientQuery = time.Since(started)
								if err != nil || len(got) != providerDeletionIssuanceExpectedRows(found) || found && got[0] != test.expected {
									t.Fatal("observation returned the wrong issuance linkage", got, test.expected, err)
								}
							}
						}()
					}
					var plans []struct {
						Plan          adminRevokePairQueryPlan
						PlanningTime  float64 `json:"Planning Time"`
						ExecutionTime float64 `json:"Execution Time"`
					}
					if err := json.Unmarshal(encoded, &plans); err != nil || len(plans) != 1 {
						t.Fatal("decode issuance query plan", err)
					}
					root := plans[0].Plan
					if root.ActualRows*root.ActualLoops != float64(providerDeletionIssuanceExpectedRows(found)) || lock && root.NodeType != "LockRows" {
						t.Fatalf("wrong exact issuance/lock-node result: %s", encoded)
					}
					assertProviderDeletionIssuancePointPlan(t, root, test.tenant == "query-absent")
					if sample > 0 {
						t.Logf("warm_sample=%d returned=%d planning_ms=%g execution_ms=%g client_query=%s client_explain=%s exact_json_plan=%s", sample, providerDeletionIssuanceExpectedRows(found), plans[0].PlanningTime, plans[0].ExecutionTime, clientQuery, clientExplain, encoded)
					}
				}
			})
		}
	}
	var total int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM provider_deletion_issuance_plan.session_issuances`).Scan(&total); err != nil || total != 50000 {
		t.Fatal("read/lock measurement changed issuance corpus", total, err)
	}
}

type providerDeletionIssuanceQueryRecord struct{ purpose, user, session, family string }

type providerDeletionIssuanceQueryCase struct {
	name, tenant           string
	command                []byte
	expected               providerDeletionIssuanceQueryRecord
	selectFound, lockFound bool
	lockArgs               []any
}

func providerDeletionIssuanceQueryFixture(name string, global int, tenant string, ordinal int) providerDeletionIssuanceQueryCase {
	digest := sha256.Sum256([]byte(fmt.Sprintf("provider-deletion-issuance-%d", global)))
	command := append([]byte(nil), digest[:16]...)
	purposes := []string{"identity.sso.saml-idp-init", "identity.sso.oidc-callback", "identity.sso.oauth-callback", "identity.sso.saml-acs"}
	record := providerDeletionIssuanceQueryRecord{purposes[global%4], fmt.Sprintf("user-%03d", ordinal%100), fmt.Sprintf("issuance-%06d", ordinal), fmt.Sprintf("family-%06d", ordinal)}
	return providerDeletionIssuanceQueryCase{name, tenant, command, record, true, true, []any{tenant, command, record.purpose, record.user, record.session, record.family}}
}

// This is only the exact closed string/byte slice wire profile used by
// kernel.Work.Query/encodeWorkParameters, not a replacement Work authority.
func providerDeletionIssuanceQuery(ctx context.Context, tx pgx.Tx, lock bool, sql string, args ...any) (pgx.Rows, error) {
	if !lock {
		return tx.Query(ctx, sql, args...)
	}
	codecs := pgtype.NewMap()
	values, oids, formats := make([][]byte, len(args)), make([]uint32, len(args)), make([]int16, len(args))
	for i, arg := range args {
		switch arg.(type) {
		case string:
			oids[i] = pgtype.TextOID
		case []byte:
			oids[i] = pgtype.ByteaOID
		default:
			return nil, fmt.Errorf("unexpected Work binding type %T", arg)
		}
		formats[i] = pgtype.BinaryFormatCode
		encoded, err := codecs.Encode(oids[i], formats[i], arg, make([]byte, 0))
		if err != nil {
			return nil, err
		}
		values[i] = encoded
	}
	return pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, sql, values, oids, formats, nil)), nil
}

func providerDeletionIssuanceExpectedRows(found bool) int {
	if found {
		return 1
	}
	return 0
}

func assertProviderDeletionIssuancePointPlan(t *testing.T, root adminRevokePairQueryPlan, absentTenant bool) {
	t.Helper()
	// One unique-key probe plus at most one heap fetch/row lock must remain
	// bounded on this fixed 50,000-row corpus, not grow with tenant population.
	if root.SharedHitBlocks+root.SharedReadBlocks > 32 {
		t.Errorf("issuance point query exceeded 32 shared-buffer accesses: %+v", root)
	}
	var exactAccess bool
	var visit func(adminRevokePairQueryPlan)
	visit = func(node adminRevokePairQueryPlan) {
		if node.Relation == "session_issuances" && strings.Contains(node.NodeType, "Scan") {
			examined := (node.ActualRows + node.RemovedFilter + node.RemovedRecheck) * node.ActualLoops
			if strings.Contains(node.NodeType, "Seq Scan") || examined > 1 {
				t.Errorf("issuance used %s and examined %g rows, want indexed work of at most one", node.NodeType, examined)
			}
			// Either native unique key supplies one candidate. The exact
			// tenant/session key is available only to the lock statement;
			// it keeps command ID as a residual filter, not a weaker match.
			commandKey := node.Index != "" && strings.Contains(node.IndexCondition, "command_id")
			tenantSessionKey := node.Index == "session_issuances_tenant_id_session_id_key" &&
				strings.Contains(node.IndexCondition, "tenant_id") && strings.Contains(node.IndexCondition, "session_id")
			emptyTenant := node.Index != "" && absentTenant && examined == 0 && strings.Contains(node.IndexCondition, "tenant_id")
			exactAccess = exactAccess || commandKey || tenantSessionKey || emptyTenant
		}
		for _, child := range node.Plans {
			visit(child)
		}
	}
	visit(root)
	if !exactAccess {
		t.Error("issuance query did not retain exact unique-key or empty-tenant index access")
	}
}
