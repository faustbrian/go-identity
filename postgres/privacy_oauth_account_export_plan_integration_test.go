//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestPrivacyOAuthAccountExportQueriesAtScale(t *testing.T) {
	ctx, db := newPrivacyWorkerSchemaDatabase(t)
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal("native migration backend", err)
	}
	source := AccountMigrationSource{
		Base: CredentialMigrationSource{
			Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11,
		}, Version: 12,
	}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal("native account migration runner", err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply actual credential and account migrations", err)
	}
	connection, err := db.Conn(ctx)
	if err != nil {
		t.Fatal("reserve isolated native runner", err)
	}
	defer connection.Close()
	if err := connection.Raw(func(driverConnection any) error {
		conn := driverConnection.(*stdlib.Conn).Conn()
		// These are storage/query fixtures, not linked-account or tracked-cut
		// authority. Keep all current providers identical so only persisted owner
		// and association predicates can distinguish OAuth from enterprise SSO.
		const cohort = `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT CASE WHEN n<=4800 THEN 'tenant-hot' ELSE 'tenant-'||(n%8)::text END,
 'user-'||n::text,'active',1 FROM generate_series(1,6000) n;
INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-foreign','user-4','active',1);
WITH seeds AS (
 SELECT tenant_id,user_id,'base-live-'||user_id AS account_id,true AS linked
 FROM identity.users WHERE user_id NOT IN ('user-1','user-3','user-4','user-5')
 UNION ALL
 SELECT tenant_id,user_id,'base-retired-'||user_id,false FROM identity.users
 UNION ALL
 SELECT 'tenant-hot','user-1','history-'||lpad(n::text,5,'0'),false FROM generate_series(1,6000) n
 UNION ALL
 SELECT 'tenant-hot','user-1','live-'||lpad(n::text,3,'0'),true FROM generate_series(1,100) n
 UNION ALL
 SELECT 'tenant-hot','user-5','overflow-'||lpad(n::text,3,'0'),true FROM generate_series(1,102) n
 UNION ALL
 SELECT 'tenant-hot','user-4',account_id,linked FROM (VALUES
  ('keep-enabled',true),('keep-disabled',true),('keep-multi',true),('exclude-sso',true),
  ('exclude-unassociated',true),('exclude-password',true),('exclude-retired',false)
 ) classifier(account_id,linked)
 UNION ALL
 SELECT 'tenant-foreign','user-4','keep-enabled',true
)
INSERT INTO identity.accounts(tenant_id,user_id,account_id,provider,issuer,subject,subject_key,version,social_link_version,linked)
 SELECT tenant_id,user_id,account_id,'google','https://issuer.example.test',account_id,
 sha256(convert_to(octet_length('google')::text||':'||'google'||
 octet_length('https://issuer.example.test')::text||':'||'https://issuer.example.test'||
 octet_length(account_id)::text||':'||account_id,'UTF8')),1,1,linked FROM seeds;
INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled)
 SELECT tenant_id,user_id,account_id,CASE WHEN account_id='exclude-password' THEN 1 ELSE 3 END,
 CASE WHEN account_id='exclude-password' THEN 'identity/password'
 WHEN account_id='exclude-sso' OR (account_id LIKE 'base-live-%' AND substring(user_id FROM 6)::integer%2=1) THEN 'sso'
 ELSE 'identity/oauth' END,1,linked AND account_id<>'keep-disabled'
 FROM identity.accounts WHERE account_id<>'exclude-unassociated';
INSERT INTO identity.account_credentials(tenant_id,user_id,credential_id,account_id)
 SELECT tenant_id,user_id,credential_id,credential_id FROM identity.credential_references;
INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled)
 VALUES('tenant-hot','user-4','multi-extra-oauth',3,'identity/oauth',1,false),
 ('tenant-hot','user-4','multi-extra-sso',3,'sso',1,true);
INSERT INTO identity.account_credentials(tenant_id,user_id,credential_id,account_id)
 VALUES('tenant-hot','user-4','multi-extra-oauth','keep-multi'),('tenant-hot','user-4','multi-extra-sso','keep-multi');
ANALYZE identity.users; ANALYZE identity.accounts;
ANALYZE identity.credential_references; ANALYZE identity.account_credentials;`
		if _, err := conn.Exec(ctx, cohort); err != nil {
			t.Fatal("seed analyzed skewed account and retained-association corpus", err)
		}
		// Apply the additive concurrent successor to the populated native schema,
		// not an invented replacement table or an edited AccountMigrationSource.
		successor := OAuthAccountPrivacyExportMigrationSource{Base: source, Version: 13}
		before, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load original account migration history", err)
		}
		after, err := successor.Load(ctx)
		if err != nil || len(after) != len(before)+1 {
			t.Fatal("load additive OAuth account export index", err)
		}
		for i, original := range before {
			if after[i].Version() != original.Version() || after[i].Checksum() != original.Checksum() ||
				after[i].TransactionMode() != original.TransactionMode() || after[i].UpSQL() != original.UpSQL() || after[i].DownSQL() != original.DownSQL() {
				t.Fatal("OAuth export index changed installed predecessor history", i)
			}
		}
		indexMigration := after[len(after)-1]
		if indexMigration.TransactionMode() != migrations.TransactionModeNone || indexMigration.DownSQL() != "" {
			t.Fatal("online additive index requires one nontransactional forward migration")
		}
		upgraded, err := migrations.NewRunner(successor, backend)
		if err != nil {
			t.Fatal("create native concurrent index runner", err)
		}
		buildStarted := time.Now()
		if _, err := upgraded.Up(ctx); err != nil {
			t.Fatal("apply concurrent index to populated native schema", err)
		}
		var valid, ready bool
		var indexBytes int64
		if err := conn.QueryRow(ctx, `SELECT i.indisvalid,i.indisready,pg_relation_size(i.indexrelid)
 FROM pg_index i WHERE i.indexrelid='identity.identity_account_credentials_export_account'::regclass`).Scan(&valid, &ready, &indexBytes); err != nil || !valid || !ready || indexBytes <= 0 {
			t.Fatal("concurrent index was not built and validated", valid, ready, indexBytes, err)
		}
		t.Logf("additive concurrent index=%s; applied to 18,208 existing associations; valid=%t ready=%t bytes=%d elapsed=%s; predecessor checksums, modes and SQL unchanged; no account or credential row rewrite",
			indexMigration.UpSQL(), valid, ready, indexBytes, time.Since(buildStarted))
		var engine, columns, indexes string
		var users, accounts, credentials, associations, hotUsers, tenants, retained, subjectAssociations int
		if err := conn.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),E'\n' ORDER BY table_name,ordinal_position)
  FROM information_schema.columns WHERE table_schema='identity' AND table_name IN ('accounts','account_credentials','credential_references')),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes
  WHERE schemaname='identity' AND tablename IN ('accounts','account_credentials','credential_references')),
 (SELECT count(*) FROM identity.users),(SELECT count(*) FROM identity.accounts),
 (SELECT count(*) FROM identity.credential_references),(SELECT count(*) FROM identity.account_credentials),
 (SELECT count(*) FROM identity.users WHERE tenant_id='tenant-hot'),
 (SELECT count(DISTINCT tenant_id) FROM identity.users),
 (SELECT count(*) FROM identity.accounts WHERE NOT linked),
 (SELECT count(*) FROM identity.account_credentials WHERE tenant_id='tenant-hot' AND user_id='user-1')`).Scan(
			&engine, &columns, &indexes, &users, &accounts, &credentials, &associations, &hotUsers, &tenants, &retained, &subjectAssociations); err != nil ||
			users != 6001 || accounts != 18207 || credentials != 18208 || associations != 18208 || hotUsers != 4800 || tenants != 10 || retained != 12002 || subjectAssociations != 6101 {
			t.Fatal("representative native account corpus unavailable", users, accounts, credentials, associations, hotUsers, tenants, retained, subjectAssociations, err)
		}
		t.Logf("engine=%s; users=%d accounts=%d credentials=%d associations=%d hot-tenant-users=%d tenants=%d retained-account-history=%d dense-subject-associations=%d (100 live, 6001 retired); columns:\n%s\nindexes:\n%s",
			engine, users, accounts, credentials, associations, hotUsers, tenants, retained, subjectAssociations, columns, indexes)
		t.Log("Measure the selective projection on the same analyzed synthetic skew/history as the retained unfenced-query baseline. Normal unforced planner, one reserved native connection, exact Work OID/binary bindings, one discarded warmup and three warm client samples. Timings include native transfer/decoding and row validation; exclude setup, encoding, EXPLAIN, portable encoding and rollback. This is not a tracked-cohort, whole-fragment/export, cold-cache, concurrency, lock-contention or production latency claim. The owning fragment also performs the existing frontier read; admission captures a separate frontier. The dense case requires selected-account work instead of full table/subject-history scans, but does not choose an exact index name.")

		denseIDs, overflowIDs := make([]string, 100), make([]string, 101)
		for i := range denseIDs {
			denseIDs[i] = fmt.Sprintf("live-%03d", i+1)
		}
		for i := range overflowIDs {
			overflowIDs[i] = fmt.Sprintf("overflow-%03d", i+1)
		}
		for _, target := range []struct {
			name, tenant, user string
			ids                []string
		}{
			{"dense-retained-history", "tenant-hot", "user-1", denseIDs},
			{"hot-sparse", "tenant-hot", "user-2", []string{"base-live-user-2"}},
			{"cold-sparse", "tenant-2", "user-4802", []string{"base-live-user-4802"}},
			{"retired-only-empty", "tenant-hot", "user-3", nil},
			{"owner-link-association-classifier", "tenant-hot", "user-4", []string{"keep-disabled", "keep-enabled", "keep-multi"}},
			{"maximum-plus-one", "tenant-hot", "user-5", overflowIDs},
			{"same-account-other-tenant", "tenant-foreign", "user-4", []string{"keep-enabled"}},
			{"wrong-tenant", "tenant-2", "user-1", nil},
			{"missing-subject", "tenant-hot", "user-absent", nil},
		} {
			t.Run(target.name, func(t *testing.T) {
				args := []any{target.tenant, target.user, int16(identity.CredentialProvider), int32(maximumPrivacyExportOAuthAccounts + 1)}
				parameters, err := workParameters(privacyOAuthAccountProjectionSQL, args)
				if err != nil {
					t.Fatal("validate actual Work arguments", err)
				}
				codecs := pgtype.NewMap()
				values, oids, formats, err := encodeWorkParameters(codecs, parameters)
				if err != nil {
					t.Fatal("encode actual Work bindings", err)
				}
				t.Logf("exact SQL=%s; synthetic args=%v; native types=%T,%T,%T,%T OIDs=%v formats=%v",
					privacyOAuthAccountProjectionSQL, args, args[0], args[1], args[2], args[3], oids, formats)
				tx, err := conn.Begin(ctx)
				if err != nil {
					t.Fatal("begin bounded native query probe", err)
				}
				defer func() {
					cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
					defer stop()
					if err := tx.Rollback(cleanup); err != nil {
						t.Error("rollback account query probe", err)
					}
				}()
				if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'`); err != nil {
					t.Fatal("bound query probe", err)
				}
				native := tx.Conn().PgConn()
				var samples []time.Duration
				for sample := 0; sample <= 3; sample++ {
					started := time.Now()
					rows := pgx.RowsFromResultReader(codecs, native.ExecParams(ctx, privacyOAuthAccountProjectionSQL, values, oids, formats, nil))
					records := make([]privacyOAuthAccountExportRow, 0)
					for rows.Next() {
						var row privacyOAuthAccountExportRow
						if err := rows.Scan(&row.id, &row.provider); err != nil {
							rows.Close()
							t.Fatal("decode native portable account projection", err)
						}
						i := len(records)
						if i >= len(target.ids) || row.id != target.ids[i] || row.provider != "google" {
							rows.Close()
							t.Fatal("projection changed owner classification, scope, order or multiplicity", i, row.id, row.provider)
						}
						records = append(records, row)
					}
					queryErr := rows.Err()
					rows.Close()
					elapsed := time.Since(started)
					if queryErr != nil || len(records) != len(target.ids) {
						t.Fatal("native query returned a different scoped row count", len(records), len(target.ids), queryErr)
					}
					if sample != 0 {
						samples = append(samples, elapsed)
					}
					content, encodeErr := encodePrivacyOAuthAccountExport(records)
					if len(records) > maximumPrivacyExportOAuthAccounts {
						var unavailable identity.UnavailableError
						if content != nil || !errors.As(encodeErr, &unavailable) {
							t.Fatal("max-plus-one query result became partial portable data", encodeErr)
						}
					} else if encodeErr != nil || len(records) == 0 && len(content) != 0 || len(records) != 0 && len(content) == 0 {
						t.Fatal("complete or empty query result changed portable encoding", encodeErr)
					}
				}
				minimum, maximum, total := samples[0], samples[0], time.Duration(0)
				for _, elapsed := range samples {
					minimum = min(minimum, elapsed)
					maximum = max(maximum, elapsed)
					total += elapsed
				}
				t.Logf("returned=%d; warm client samples=%v min=%s mean=%s max=%s", len(target.ids), samples, minimum, total/time.Duration(len(samples)), maximum)
				rows := pgx.RowsFromResultReader(codecs, native.ExecParams(ctx,
					"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+privacyOAuthAccountProjectionSQL, values, oids, formats, nil))
				wire, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
				if err != nil {
					t.Fatal("collect exact native executed query plan", err)
				}
				t.Logf("instrumented server plan, actual per-loop rows, filtered/rechecked work, buffers and timing:\n%s", wire)
				// Report the actual relation work without asserting an index name
				// or inferring work from LIMIT. PostgreSQL reports rows/filters as
				// per-loop averages; retain loops rather than inventing exact totals.
				type planNode struct {
					NodeType       string     `json:"Node Type"`
					Relation       string     `json:"Relation Name"`
					Index          string     `json:"Index Name"`
					Condition      string     `json:"Index Cond"`
					Filter         string     `json:"Filter"`
					Rows           float64    `json:"Actual Rows"`
					Loops          float64    `json:"Actual Loops"`
					RemovedFilter  float64    `json:"Rows Removed by Filter"`
					RemovedRecheck float64    `json:"Rows Removed by Index Recheck"`
					SharedHits     int64      `json:"Shared Hit Blocks"`
					SharedReads    int64      `json:"Shared Read Blocks"`
					Plans          []planNode `json:"Plans"`
				}
				var plan []struct {
					Plan          planNode `json:"Plan"`
					PlanningTime  float64  `json:"Planning Time"`
					ExecutionTime float64  `json:"Execution Time"`
				}
				if err := json.Unmarshal(wire, &plan); err != nil || len(plan) != 1 || plan[0].Plan.Rows != float64(len(target.ids)) {
					t.Fatal("executed plan did not describe the exact scoped projection", err)
				}
				var report func(planNode)
				denseWork := make(map[string]float64)
				report = func(node planNode) {
					if node.Relation != "" {
						t.Logf("relation=%s access=%s index=%s condition=%s filter=%s actual-rows-per-loop=%g loops=%g removed-filter-per-loop=%g removed-recheck-per-loop=%g shared-hits=%d shared-reads=%d",
							node.Relation, node.NodeType, node.Index, node.Condition, node.Filter, node.Rows, node.Loops, node.RemovedFilter, node.RemovedRecheck, node.SharedHits, node.SharedReads)
						if target.name == "dense-retained-history" {
							if node.Loops > 0 && node.NodeType == "Seq Scan" {
								t.Error("dense export scanned a base table under the original user lock", node.Relation)
							}
							// These dense fixtures have exactly one association and
							// matching credential per selected account. The estimate
							// uses reported per-loop averages, not inclusive node time
							// or buffer sums, and exposes subject-history processing.
							denseWork[node.Relation] += (node.Rows + node.RemovedFilter + node.RemovedRecheck) * node.Loops
						}
					}
					for _, child := range node.Plans {
						report(child)
					}
				}
				report(plan[0].Plan)
				if target.name == "dense-retained-history" {
					for _, relation := range []string{"accounts", "account_credentials", "credential_references"} {
						work, present := denseWork[relation]
						if !present || work > float64(len(target.ids)) {
							t.Error("dense projection exceeded selected-account relation work", relation, work, "selected", len(target.ids))
						}
					}
					t.Logf("dense selected-account relation row-work from reported averages=%v; selected=%d, retained subject associations=6101, whole associations=18208", denseWork, len(target.ids))
				}
				t.Logf("server planning-ms=%g execution-ms=%g; inspect selected account/credential conditions, loops, filtering and buffers above rather than inferring examined work from LIMIT",
					plan[0].PlanningTime, plan[0].ExecutionTime)
			})
		}
		return nil
	}); err != nil {
		t.Fatal("native account query probe", err)
	}
}
