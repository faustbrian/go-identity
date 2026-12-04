//go:build integration

package mfapostgres

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/stdlib"
)

// Storage/query evidence only: SQL-seeded factors do not qualify a tracked
// native writer cohort, prove public enrollment or exercise complete admission.
func TestPrivacyTOTPExportQueriesAtScale(t *testing.T) {
	dsn := os.Getenv("IDENTITY_MFA_TEST_DSN")
	config, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || config.Host != "127.0.0.1" || config.Database != "identity_test" {
		t.Fatal("explicit disposable loopback identity_test cluster required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	admin, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal("owned fixture cluster unavailable", err)
	}
	defer admin.Close(context.Background())
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	quoted := pgx.Identifier{"mfa_export_plan_" + string(id)}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal("create owned query-plan database", err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+quoted); err != nil {
			t.Error("owned query-plan database cleanup failed", err)
		}
	}()
	config.Database = "mfa_export_plan_" + string(id)
	db := stdlib.OpenDB(*config)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal("native kernel migration backend", err)
	}
	runner, err := migrations.NewRunner(kernel.MigrationSource{}, backend)
	if err != nil {
		t.Fatal("native kernel migration runner", err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("actual kernel migration install", err)
	}
	conn, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal("owned native query connection", err)
	}
	defer conn.Close(context.Background())
	base := RecoveryMigrationSource{Base: TOTPFactorMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}
	history, err := (FactorReferenceMigrationSource{Base: base, Version: 13}).Load(ctx)
	if err != nil {
		t.Fatal("load actual native factor-reference history", err)
	}
	for _, migration := range history {
		if _, err := conn.Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("install actual native MFA history", migration.Name(), err)
		}
	}
	// An isolated DBA fixture supplies valid storage, not forged public command
	// acceptance. All production tables/indexes/triggers are the native history.
	const cohort = `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT CASE WHEN n<=4800 THEN 'tenant-hot' ELSE 'tenant-'||(n%8)::text END,
 'user-'||n::text,'active',1 FROM generate_series(1,6000) n;
INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-foreign','user-1','active',1);
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(tenant_id||':'||user_id||':signup'),'hex'),tenant_id,'identity.password.signup',
 decode(repeat('01',32),'hex'),1,decode('01','hex') FROM identity.users;
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT command_id,tenant_id,purpose FROM identity.identity_command_id_claims;
CREATE TEMP TABLE privacy_totp_plan_seed AS
 WITH seeds AS (
  SELECT tenant_id,user_id,user_id||'-base' AS seed,1 AS ordinal,3 AS state
  FROM identity.users WHERE user_id NOT IN('user-1','user-3','user-5','user-6','user-7')
  UNION ALL SELECT 'tenant-hot','user-1','hot-'||n::text,n,1+(n%3) FROM generate_series(1,100) n
  UNION ALL SELECT 'tenant-hot','user-5','overflow-'||n::text,n,3 FROM generate_series(1,102) n
  UNION ALL SELECT 'tenant-hot','user-6','history-'||n::text,n,3 FROM generate_series(1,6000) n
  UNION ALL SELECT 'tenant-hot','user-7','boundary-'||n::text,n,3 FROM generate_series(1,101) n
  UNION ALL SELECT 'tenant-foreign','user-1','hot-1',1,3
 )
 SELECT tenant_id,user_id,seed,ordinal,state,
 translate(rtrim(encode(decode(md5(seed),'hex'),'base64'),'='),'+/','-_') AS factor_id,
 decode(md5(tenant_id||':'||seed||':enable'),'hex') AS command_id FROM seeds;
INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 SELECT u.tenant_id,u.user_id,1,COALESCE(c.active,0),decode(md5(u.tenant_id||':'||u.user_id||':signup'),'hex'),'identity.password.signup'
 FROM identity.users u LEFT JOIN (
  SELECT tenant_id,user_id,count(*)::integer AS active FROM privacy_totp_plan_seed WHERE state=2 GROUP BY tenant_id,user_id
 ) c USING(tenant_id,user_id);
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT command_id,tenant_id,'identity.mfa.enable',decode(repeat('01',32),'hex'),1,decode('01','hex') FROM privacy_totp_plan_seed;
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT command_id,tenant_id,'identity.mfa.enable' FROM privacy_totp_plan_seed;
INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,
 algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,last_step,created_command_id,created_purpose,
 created_at,enrollment_expires_at,confirmed_at)
 SELECT tenant_id,user_id,factor_id,state,1,1,'SHA1',8,30,0,'Fixture',
 CASE WHEN state=3 THEN NULL ELSE decode('01','hex') END,
 CASE WHEN state=2 THEN 1 ELSE NULL END,command_id,'identity.mfa.enable',
 timestamptz '2026-01-01 00:00:00+00'+ordinal*interval '1 second',
 timestamptz '2026-01-01 00:00:00+00'+ordinal*interval '1 second'+interval '5 minutes',
 CASE WHEN state=2 THEN timestamptz '2026-01-01 00:00:00+00'+ordinal*interval '1 second'+interval '1 minute' END
 FROM privacy_totp_plan_seed;
ANALYZE identity.users; ANALYZE identity_mfa.factor_authorities;
ANALYZE identity_mfa.factor_references; ANALYZE identity_mfa.totp_factors;`
	if _, err := conn.Exec(ctx, cohort); err != nil {
		t.Fatal("seed analyzed native skew and retained-history fixture", err)
	}
	// This is an insert-only baseline, not a churn benchmark. Derive each
	// authority's final active count before insertion: a synthetic UPDATE can
	// leave two bitmap index TIDs for one live unique-key row until MVCC cleanup.
	// Physical index entries and live heap rows are not interchangeable bounds.
	t.Log("Authority fixture is inserted once with final seed-derived active counts; physical bitmap TID bounds apply to this insert-only baseline, not an MVCC-churn workload.")
	var engine, columns, indexes string
	var subjects, references, factors, hotSubjects, tenants, retainedStates int
	var exactBoundaryRows, completeBitmapRows, denseHistoryRows int
	if err := conn.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),E'\n' ORDER BY table_name,ordinal_position)
  FROM information_schema.columns WHERE table_schema='identity_mfa' AND table_name IN('factor_authorities','factor_references','totp_factors')),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes
  WHERE schemaname='identity_mfa' AND tablename IN('factor_authorities','factor_references','totp_factors')),
 (SELECT count(*) FROM identity_mfa.factor_authorities),(SELECT count(*) FROM identity_mfa.factor_references),
 (SELECT count(*) FROM identity_mfa.totp_factors),(SELECT count(*) FROM identity.users WHERE tenant_id='tenant-hot'),
 (SELECT count(DISTINCT tenant_id) FROM identity.users),
 (SELECT count(DISTINCT state) FROM identity_mfa.totp_factors WHERE tenant_id='tenant-hot' AND user_id='user-1'),
 (SELECT count(*) FROM identity_mfa.factor_references WHERE tenant_id='tenant-hot' AND user_id='user-7'),
 (SELECT count(*) FROM identity_mfa.factor_references WHERE tenant_id='tenant-hot' AND user_id='user-5'),
 (SELECT count(*) FROM identity_mfa.factor_references WHERE tenant_id='tenant-hot' AND user_id='user-6')`).Scan(
		&engine, &columns, &indexes, &subjects, &references, &factors, &hotSubjects, &tenants, &retainedStates,
		&exactBoundaryRows, &completeBitmapRows, &denseHistoryRows); err != nil ||
		subjects != 6001 || references != 12299 || factors != references || hotSubjects != 4800 || tenants != 10 || retainedStates != 3 ||
		exactBoundaryRows != 101 || completeBitmapRows != 102 || denseHistoryRows != 6000 {
		t.Fatal("native representative fixture differs from declared scale", subjects, references, factors, hotSubjects, tenants, retainedStates, err)
	}
	t.Logf("engine=%s; subjects=%d refs=%d TOTP=%d hot-tenant-subjects=%d tenants=%d; hot bounded subject includes pending, active and revoked metadata; dense historical subject has 6000 rows; columns:\n%s\nindexes:\n%s",
		engine, subjects, references, factors, hotSubjects, tenants, columns, indexes)
	t.Logf("distinct native boundaries: exact maximum-plus-one=%d; complete scoped bitmap candidate=%d; dense retained overflow=%d; all inventory outputs remain capped at 101",
		exactBoundaryRows, completeBitmapRows, denseHistoryRows)
	t.Log("Synthetic-only new-query incremental cost: normal unforced planner, one native connection, exact text/text and text/text/int4 OIDs with binary parameters matching Work's fixed primitive encoder. One discarded warmup and three warm client samples include query transfer/decoding and validations; exclude setup, parameter encoding, EXPLAIN and portable encoding. Fragment also rechecks its tracked frontier; this fixture does not measure that read, admission, staging, locking, cold cache, concurrent load or production latency, and does not qualify tracked writer history.")

	for _, target := range []struct {
		name, tenant, user string
		count              int
		maximumBitmapRows  int
		authority          bool
	}{
		{"hot-complete-all-retained-states", "tenant-hot", "user-1", 100, 101, true},
		{"hot-sparse", "tenant-hot", "user-2", 1, 101, true},
		{"cold-sparse", "tenant-2", "user-4802", 1, 101, true},
		{"known-empty", "tenant-hot", "user-3", 0, 101, true},
		{"maximum-plus-one", "tenant-hot", "user-7", 101, 101, true},
		// A bitmap may build the whole exact subject partition before sorting
		// and applying LIMIT. Preserve the observed 102-row partition separately
		// from the exact 101-row boundary and the dense ordered-access case.
		{"scoped-bitmap-overflow", "tenant-hot", "user-5", 101, 102, true},
		{"dense-retained-overflow", "tenant-hot", "user-6", 101, 101, true},
		{"same-factor-other-tenant", "tenant-foreign", "user-1", 1, 101, true},
		{"wrong-tenant", "tenant-2", "user-1", 0, 101, false},
		{"missing-subject", "tenant-hot", "user-absent", 0, 101, false},
	} {
		t.Run(target.name, func(t *testing.T) {
			expected := make(map[string]time.Time)
			seedRows, err := conn.Query(ctx, `SELECT factor_id,ordinal FROM privacy_totp_plan_seed
 WHERE tenant_id=$1 AND user_id=$2 ORDER BY factor_id COLLATE "C" LIMIT 101`, target.tenant, target.user)
			if err != nil {
				t.Fatal("read independent fixture identities", err)
			}
			for seedRows.Next() {
				var id string
				var ordinal int
				if err := seedRows.Scan(&id, &ordinal); err != nil {
					seedRows.Close()
					t.Fatal("read fixture expectation", err)
				}
				expected[id] = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(ordinal) * time.Second)
			}
			seedErr := seedRows.Err()
			seedRows.Close()
			if seedErr != nil || len(expected) != target.count {
				t.Fatal("independent fixture expectation has wrong cardinality", len(expected), seedErr)
			}
			authorityValues, authorityOIDs, authorityFormats := privacyTOTPPlanBindings(t, target.tenant, target.user)
			values, oids, formats := privacyTOTPPlanBindings(t, target.tenant, target.user, int32(101))
			t.Logf("authority SQL=%s; args=%q,%q types=string,string OIDs=%v formats=%v; inventory SQL=%s; args=%q,%q,int32(101) OIDs=%v formats=%v",
				privacyTOTPExportAuthoritySQL, target.tenant, target.user, authorityOIDs, authorityFormats,
				privacyTOTPExportProjectionSQL, target.tenant, target.user, oids, formats)
			tx, err := conn.Begin(ctx)
			if err != nil {
				t.Fatal("begin bounded native query probe", err)
			}
			defer func() {
				cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
				defer stop()
				if err := tx.Rollback(cleanup); err != nil {
					t.Error("rollback native query probe", err)
				}
			}()
			if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'`); err != nil {
				t.Fatal("bound query probe", err)
			}
			native, codecs := tx.Conn().PgConn(), pgtype.NewMap()
			var samples []time.Duration
			for sample := 0; sample < 4; sample++ {
				started := time.Now()
				authorityRows := pgx.RowsFromResultReader(codecs, native.ExecParams(ctx, privacyTOTPExportAuthoritySQL, authorityValues, authorityOIDs, authorityFormats, nil))
				authorityCount := 0
				for authorityRows.Next() {
					var version string
					var active int32
					if err := authorityRows.Scan(&version, &active); err != nil || validatePrivacyTOTPExportAuthority(version, active) != nil {
						authorityRows.Close()
						t.Fatal("native authority query returned invalid metadata", err)
					}
					authorityCount++
				}
				authorityErr := authorityRows.Err()
				authorityRows.Close()
				if authorityErr != nil || authorityCount > 1 || (authorityCount == 1) != target.authority {
					t.Fatal("native authority selection changed subject existence", authorityCount, authorityErr)
				}
				rows := pgx.RowsFromResultReader(codecs, native.ExecParams(ctx, privacyTOTPExportProjectionSQL, values, oids, formats, nil))
				selected := make([]privacyTOTPExportRow, 0)
				previous := ""
				for rows.Next() {
					var row privacyTOTPExportRow
					var created *time.Time
					if err := rows.Scan(&row.referenceID, &row.method, &row.factorID, &created); err != nil {
						rows.Close()
						t.Fatal("decode exact native inventory query", err)
					}
					want, exists := expected[row.factorID]
					if !exists || row.factorID <= previous || row.referenceID != row.factorID || row.method != "totp" || created == nil || !created.Equal(want) || len(selected) >= 101 {
						rows.Close()
						t.Fatal("inventory changed scope, complete match, actual time, order or lookahead bound")
					}
					row.createdAt = pgtype.Timestamptz{Time: *created, Valid: true}
					selected = append(selected, row)
					previous = row.factorID
				}
				queryErr := rows.Err()
				rows.Close()
				elapsed := time.Since(started)
				if queryErr != nil || len(selected) != target.count {
					t.Fatal("inventory returned incorrect native row count", len(selected), queryErr)
				}
				if sample != 0 {
					samples = append(samples, elapsed)
				}
				content, encodeErr := encodePrivacyTOTPExport(selected)
				if target.count > 100 {
					var unavailable identity.UnavailableError
					if content != nil || !errors.As(encodeErr, &unavailable) {
						t.Fatal("lookahead overflow became a partial portable inventory", encodeErr)
					}
				} else if encodeErr != nil || (len(content) == 0) != (target.count == 0) {
					t.Fatal("complete or absent metadata changed portable encoding", encodeErr)
				}
			}
			minimum, maximum, total := samples[0], samples[0], time.Duration(0)
			for _, elapsed := range samples {
				minimum, maximum, total = min(minimum, elapsed), max(maximum, elapsed), total+elapsed
			}
			t.Logf("returned=%d; authority+inventory warm client samples=%v min=%s mean=%s max=%s", target.count, samples, minimum, total/time.Duration(len(samples)), maximum)
			wantAuthority := 0
			if target.authority {
				wantAuthority = 1
			}
			privacyTOTPPlanEvidence(t, ctx, native, privacyTOTPExportAuthoritySQL, authorityValues, authorityOIDs, authorityFormats, wantAuthority, 1, 1)
			privacyTOTPPlanEvidence(t, ctx, native, privacyTOTPExportProjectionSQL, values, oids, formats, target.count, 101, target.maximumBitmapRows)
		})
	}
}

func privacyTOTPPlanBindings(t *testing.T, args ...any) ([][]byte, []uint32, []int16) {
	t.Helper()
	codecs := pgtype.NewMap()
	values, oids, formats := make([][]byte, len(args)), make([]uint32, len(args)), make([]int16, len(args))
	for i, arg := range args {
		switch arg.(type) {
		case string:
			oids[i] = pgtype.TextOID
		case int32:
			oids[i] = pgtype.Int4OID
		default:
			t.Fatal("fixture received a binding outside Work's selected closed primitives")
		}
		formats[i] = pgtype.BinaryFormatCode
		var err error
		values[i], err = codecs.Encode(oids[i], formats[i], arg, make([]byte, 0))
		if err != nil {
			t.Fatal("encode fixed native binary binding", err)
		}
	}
	return values, oids, formats
}

func privacyTOTPPlanEvidence(t *testing.T, ctx context.Context, native *pgconn.PgConn, query string, values [][]byte, oids []uint32, formats []int16, expectedRows, maximumRelationRows, maximumBitmapRows int) {
	t.Helper()
	rows := pgx.RowsFromResultReader(pgtype.NewMap(), native.ExecParams(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, values, oids, formats, nil))
	wire, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
	if err != nil {
		t.Fatal("collect exact native executed query plan", err)
	}
	type node struct {
		Type           string  `json:"Node Type"`
		Relation       string  `json:"Relation Name"`
		Index          string  `json:"Index Name"`
		Condition      string  `json:"Index Cond"`
		Recheck        string  `json:"Recheck Cond"`
		LossyHeap      int64   `json:"Lossy Heap Blocks"`
		Rows           float64 `json:"Actual Rows"`
		Loops          float64 `json:"Actual Loops"`
		RemovedFilter  float64 `json:"Rows Removed by Filter"`
		RemovedRecheck float64 `json:"Rows Removed by Index Recheck"`
		Plans          []node  `json:"Plans"`
	}
	var plan []struct {
		Plan          node    `json:"Plan"`
		PlanningTime  float64 `json:"Planning Time"`
		ExecutionTime float64 `json:"Execution Time"`
	}
	if err := json.Unmarshal(wire, &plan); err != nil || len(plan) != 1 || plan[0].Plan.Rows != float64(expectedRows) {
		t.Fatal("executed plan did not describe the exact expected query result", err)
	}
	t.Logf("instrumented plan (per-loop rows/filters, loops, buffers, index names and timings):\n%s", wire)
	var inspect func(node)
	inspect = func(n node) {
		if n.Type == "Bitmap Index Scan" && n.Loops > 0 {
			if n.Index == "" || !strings.Contains(n.Condition, "tenant_id") || !strings.Contains(n.Condition, "user_id") || n.Rows*n.Loops > float64(maximumBitmapRows) {
				t.Error("bitmap did not use the bounded complete tenant/user index partition", n.Index, n.Condition, n.Rows, n.Loops, maximumBitmapRows)
			}
		}
		if n.Relation != "" {
			t.Logf("relation=%s access=%s index=%s condition=%s recheck=%s actual-per-loop=%g loops=%g removed-filter-per-loop=%g removed-recheck-per-loop=%g lossy-heap=%d",
				n.Relation, n.Type, n.Index, n.Condition, n.Recheck, n.Rows, n.Loops, n.RemovedFilter, n.RemovedRecheck, n.LossyHeap)
			if n.Loops > 0 && strings.Contains(n.Type, "Seq Scan") {
				t.Error("native scoped export query scanned an unrelated base partition", n.Relation)
			}
			work := (n.Rows + n.RemovedFilter + n.RemovedRecheck) * n.Loops
			maximum := maximumRelationRows
			if n.Type == "Bitmap Heap Scan" {
				maximum = maximumBitmapRows
				if !strings.Contains(n.Recheck, "tenant_id") || !strings.Contains(n.Recheck, "user_id") || n.LossyHeap != 0 || n.RemovedFilter != 0 || n.RemovedRecheck != 0 {
					t.Error("bitmap heap did not retain an exact complete tenant/user partition", n.Relation, n.Recheck)
				}
			}
			if work > float64(maximum) {
				t.Error("native relation work exceeded its indexed lookahead or complete bitmap partition", n.Relation, work, maximum)
			}
		}
		for _, child := range n.Plans {
			inspect(child)
		}
	}
	inspect(plan[0].Plan)
	t.Logf("server planning-ms=%g execution-ms=%g; ordered relation bound=%d; complete scoped bitmap bound=%d; rows/filters use reported per-loop averages and loops, not LIMIT or inclusive node-time sums",
		plan[0].PlanningTime, plan[0].ExecutionTime, maximumRelationRows, maximumBitmapRows)
}
