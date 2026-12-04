//go:build integration && queryperformance

package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	"github.com/jackc/pgx/v5"
)

// Reuses the installed native schema, disposable database and default-planner
// conventions of the provider-info query fixture. Opaque ciphertext is synthetic:
// this measures custody storage, not authorization, encryption or provider IO.
func TestUnlinkRevocationQueriesStayBounded(t *testing.T) {
	ctx, db, _ := providerInfoMetadataFixture(t, 30000)
	history, err := (UnlinkRevocationMigrationSource{Schema: "oauth_rp", Version: 102}).Load(ctx)
	if err != nil || len(history) != 1 {
		t.Fatal("load actual revocation migration", err)
	}
	if _, err := db.Exec(ctx, history[0].UpSQL()); err != nil {
		t.Fatal("install actual revocation migration", err)
	}
	for _, statement := range []string{
		`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT substring(sha256(convert_to('revoke-'||account_id::text,'UTF8')) FROM 1 FOR 16),tenant_id,'identity.account.unlink',decode(repeat('01',32),'hex'),1,decode('01','hex') FROM oauth_rp.token_sets`,
		`INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT command_id,tenant_id,purpose FROM identity.identity_command_id_claims WHERE purpose='identity.account.unlink'`,
		`WITH stamp AS (SELECT clock_timestamp() AS now), selected AS (
 SELECT *,substring(account_id::text FROM 9)::integer%10 AS bucket FROM oauth_rp.token_sets)
 INSERT INTO oauth_rp.unlink_revocations(tenant_id,user_id,account_id,command_id,previous_version,result_version,
 provider_id,issuer,client_id,configuration_version,account_version,social_link_version,version,social_connection_version,
 requested_scopes,granted_scopes,scope_reported,received_at_seconds,received_at_nanoseconds,
 access_expires_at_seconds,access_expires_at_nanoseconds,token_ciphertext,configuration_digest,state,staged_at,expires_at,
 invocation_id,invocation_until,settled_at)
 SELECT tenant_id,user_id,account_id,substring(sha256(convert_to('revoke-'||account_id::text,'UTF8')) FROM 1 FOR 16),5,6,
 provider_id,issuer,client_id,configuration_version,account_version,social_link_version,version,social_connection_version,
 requested_scopes,granted_scopes,scope_reported,received_at_seconds,received_at_nanoseconds,
 access_expires_at_seconds,access_expires_at_nanoseconds,CASE WHEN bucket<4 THEN token_ciphertext ELSE NULL END,
 decode(repeat('02',32),'hex'),CASE WHEN bucket<2 THEN 'pending' WHEN bucket<4 THEN 'invoking' ELSE 'acknowledged' END,
 stamp.now-interval '4 minutes',
 CASE WHEN bucket=1 THEN stamp.now-interval '1 minute' ELSE stamp.now+interval '1 minute' END,
 CASE WHEN bucket>=2 THEN decode(md5('invocation-'||account_id::text),'hex') ELSE NULL END,
 CASE WHEN bucket=2 THEN stamp.now-interval '1 minute' WHEN bucket>=3 THEN stamp.now+interval '30 seconds' ELSE NULL END,
 CASE WHEN bucket>=4 THEN stamp.now ELSE NULL END FROM selected CROSS JOIN stamp`,
		`SET statement_timeout='2s'; SET lock_timeout='1s'; ANALYZE oauth_rp.token_sets; ANALYZE oauth_rp.unlink_revocations; ANALYZE identity.commands`,
	} {
		if _, err := db.Exec(ctx, statement); err != nil {
			t.Fatal("seed bounded representative custody fixture", err)
		}
	}
	// Install the consumed dependency's embedded binding history, rather than
	// substituting a simplified test table or mutable binding implementation.
	files := lifecyclepg.Migrations()
	entries, err := fs.ReadDir(files, ".")
	if err != nil {
		t.Fatal("read pinned lifecycle binding migrations", err)
	}
	for _, entry := range entries {
		data, err := fs.ReadFile(files, entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(ctx, strings.Split(string(data), "-- +migrations Down")[0]); err != nil {
			t.Fatal("install pinned lifecycle binding migration", entry.Name(), err)
		}
	}
	if _, err := db.Exec(ctx, `INSERT INTO public.identity_outbox_bindings(effect_id,tenant_id,command_id,event_index,canonical_sha256)
 SELECT encode(sha256(convert_to('effect-'||account_id::text,'UTF8')),'hex'),tenant_id,command_id,0,
 sha256(convert_to('canonical-'||account_id::text,'UTF8')) FROM oauth_rp.unlink_revocations;
 ANALYZE public.identity_outbox_bindings`); err != nil {
		t.Fatal("seed representative immutable lifecycle bindings", err)
	}
	var engine string
	var total, dense, tenants, active, expired, smallest, largest int
	if err := db.QueryRow(ctx, `SELECT version()`).Scan(&engine); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE tenant_id='tenant'),count(DISTINCT tenant_id),
 count(*) FILTER(WHERE token_ciphertext IS NOT NULL),count(*) FILTER(WHERE token_ciphertext IS NOT NULL
 AND least(expires_at,coalesce(invocation_until,expires_at))<=statement_timestamp()) FROM oauth_rp.unlink_revocations`).Scan(&total, &dense, &tenants, &active, &expired); err != nil || total != 30000 || dense != 24000 || tenants != 61 || active != 12000 || expired != 6000 {
		t.Fatal("representative custody distribution differs", total, dense, tenants, active, expired, err)
	}
	if err := db.QueryRow(ctx, `SELECT min(n),max(n) FROM
 (SELECT count(*) n FROM oauth_rp.unlink_revocations WHERE tenant_id<>'tenant' GROUP BY tenant_id) sparse`).Scan(&smallest, &largest); err != nil || smallest != 100 || largest != 100 {
		t.Fatal("sparse tenant distribution differs", smallest, largest, err)
	}
	t.Logf("engine=%s; detached_rows=%d dense_tenant_rows=%d sparse_tenants=60 rows_each=100 active_rows=%d expired_rows=%d; 60%% terminal/40%% active; one isolated disposable database, default planner, sequential warm samples, no competing load; not production scale/cold-cache/contention evidence", engine, total, dense, active, expired)
	var bindings, denseBindings, bindingTenants int
	if err := db.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE tenant_id='tenant'),count(DISTINCT tenant_id) FROM public.identity_outbox_bindings`).Scan(&bindings, &denseBindings, &bindingTenants); err != nil || bindings != total || denseBindings != dense || bindingTenants != tenants {
		t.Fatal("representative immutable binding distribution differs", bindings, denseBindings, bindingTenants, err)
	}
	t.Logf("immutable lifecycle binding rows=%d dense_tenant_rows=%d tenants=%d; synthetic effect IDs/canonical hashes isolate the point lookup, not envelope parsing or canonical-authentication correctness", bindings, denseBindings, bindingTenants)
	for _, statement := range []string{
		`SELECT table_schema||'.'||table_name||'.'||column_name||'='||udt_schema||'.'||udt_name FROM information_schema.columns WHERE (table_schema='oauth_rp' AND table_name='unlink_revocations') OR (table_schema='public' AND table_name='identity_outbox_bindings') ORDER BY table_schema,table_name,ordinal_position`,
		`SELECT indexdef FROM pg_indexes WHERE (schemaname='oauth_rp' AND tablename IN ('unlink_revocations','token_sets')) OR (schemaname='public' AND tablename='identity_outbox_bindings') ORDER BY tablename,indexname`,
		`SELECT c.oid::regclass::text||' heap_bytes='||pg_relation_size(c.oid)::text||' index_bytes='||pg_indexes_size(c.oid)::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE (n.nspname='oauth_rp' AND c.relname IN ('unlink_revocations','token_sets')) OR (n.nspname='public' AND c.relname='identity_outbox_bindings') ORDER BY c.relname`,
	} {
		rows, err := db.Query(ctx, statement)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var metadata string
			if err := rows.Scan(&metadata); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			t.Log(metadata)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
	}

	// Matches providerUnlinkEventScope's actual point lookup and driver types:
	// effect string, tenant string, decoded command []byte, int32 event index,
	// canonical digest []byte. EXISTS always returns one boolean, even on a miss.
	const bindingSQL = `SELECT EXISTS(SELECT 1 FROM public.identity_outbox_bindings
WHERE effect_id=$1 AND tenant_id=$2 AND command_id=$3 AND event_index=$4 AND canonical_sha256=$5)`
	for _, selection := range []struct {
		name    string
		n       int
		changed string
		want    bool
	}{
		{"dense-hit", 10, "", true}, {"sparse-hit", 24010, "", true},
		{"absent-effect", 10, "effect", false}, {"changed-hash", 10, "hash", false},
		{"foreign-tenant", 10, "tenant", false},
	} {
		t.Run("event-binding/"+selection.name, func(t *testing.T) {
			scope := unlinkRevocationPerformanceScope(selection.n)
			scoped, err := scope.arguments()
			if err != nil {
				t.Fatal(err)
			}
			effect := sha256.Sum256([]byte("effect-" + string(scope.AccountID)))
			digest := sha256.Sum256([]byte("canonical-" + string(scope.AccountID)))
			args := []any{fmt.Sprintf("%x", effect), string(scope.TenantID), scoped[3], int32(0), digest[:]}
			switch selection.changed {
			case "effect":
				args[0] = strings.Repeat("0", 64)
			case "hash":
				digest[0] ^= 1
			case "tenant":
				args[1] = "absent"
			}
			scan := func(rows pgx.Rows) error {
				var bound bool
				if err := rows.Scan(&bound); err != nil {
					return err
				}
				if bound != selection.want {
					return fmt.Errorf("immutable binding lookup returned %t, want %t", bound, selection.want)
				}
				return nil
			}
			indexes := "identity_outbox_bindings_pkey|identity_outbox_bindings_tenant_id_command_id_event_index_key"
			unlinkRevocationMeasureSQL(t, ctx, db, bindingSQL, args, 1, 1, indexes, scan)
		})
	}

	stateSQL := `SELECT state FROM "oauth_rp".unlink_revocations WHERE ` + unlinkRevocationExactScope
	for _, selection := range []struct {
		name   string
		scope  unlinkRevocationScope
		change func(*unlinkRevocationScope)
		want   int64
	}{
		{"dense-hit", unlinkRevocationPerformanceScope(10), nil, 1},
		{"sparse-hit", unlinkRevocationPerformanceScope(24010), nil, 1},
		{"dense-miss", unlinkRevocationPerformanceScope(10), func(s *unlinkRevocationScope) { s.CommandID = unlinkRevocationPerformanceCommand("absent") }, 0},
		{"sparse-miss", unlinkRevocationPerformanceScope(24010), func(s *unlinkRevocationScope) { s.CommandID = unlinkRevocationPerformanceCommand("absent") }, 0},
		{"foreign-tenant", unlinkRevocationPerformanceScope(10), func(s *unlinkRevocationScope) { s.TenantID = "absent" }, 0},
		{"stale-version", unlinkRevocationPerformanceScope(10), func(s *unlinkRevocationScope) { s.BeforeVersion++; s.AfterVersion++ }, 0},
	} {
		t.Run("state/"+selection.name, func(t *testing.T) {
			scope := selection.scope
			if selection.change != nil {
				selection.change(&scope)
			}
			args, err := scope.arguments()
			if err != nil {
				t.Fatal(err)
			}
			unlinkRevocationMeasureSQL(t, ctx, db, stateSQL, args, selection.want, 1, "unlink_revocations_pkey", unlinkRevocationScanPending)
		})
	}
	for _, selection := range []struct {
		name, tenant string
		limit        int
		want         int64
	}{
		{"dense-one", "tenant", 1, 1}, {"dense-batch", "tenant", 100, 100},
		{"sparse-one", "sparse-0", 1, 1}, {"sparse-short-batch", "sparse-0", 100, 20},
		{"absent-tenant", "absent", 100, 0},
	} {
		t.Run("expiry/"+selection.name, func(t *testing.T) {
			statement := strings.ReplaceAll(unlinkRevocationExpireSQL, "@schema@", rpQuotedSchema("oauth_rp"))
			unlinkRevocationMeasureSQL(t, ctx, db, statement, []any{selection.tenant, selection.limit}, selection.want, selection.limit, "unlink_revocations_expiry", nil)
		})
	}
	for _, n := range []int{1, 24001} {
		t.Run(fmt.Sprintf("stage/account-%d", n), func(t *testing.T) {
			scope := unlinkRevocationPerformanceScope(n)
			scope.CommandID = unlinkRevocationPerformanceCommand(fmt.Sprintf("stage-%d", n))
			args, err := scope.arguments()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,'identity.account.unlink',decode(repeat('01',32),'hex'),1,decode('01','hex'))`, args[3], args[0]); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,$2,'identity.account.unlink')`, args[3], args[0]); err != nil {
				t.Fatal(err)
			}
			digest := [32]byte{2}
			args = append(args, uint64(7), "github", digest[:])
			statement := strings.ReplaceAll(unlinkRevocationStageSQL, "@schema@", rpQuotedSchema("oauth_rp"))
			unlinkRevocationMeasureSQL(t, ctx, db, statement, args, 1, 1, "token_sets_pkey", nil)
			t.Log("stage uses the exact native SQL/binding projection in rollback, not manufactured AccountUnlinkWork; protected password/session/account-lock/finalize/coordinator work is excluded")
		})
	}

	pool, err := database.Connect(ctx, database.Config{DSN: db.Config().ConnString(), MaxConns: 1, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.Database = db.Config().Database
		c.ConnConfig.RuntimeParams["statement_timeout"] = "2s"
		c.ConnConfig.RuntimeParams["lock_timeout"] = "1s"
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := pool.Close(cleanup); err != nil {
			t.Error(err)
		}
	}()
	link := &LinkService{pool: pool, config: func() LinkServiceConfig {
		return LinkServiceConfig{Schema: "oauth_rp", MaximumDuration: time.Second}
	}}
	var claims, settlements, reads, expirations []time.Duration
	for sample := range 14 {
		scope := unlinkRevocationPerformanceScope(10 + sample*10)
		start := time.Now()
		claim, err := claimUnlinkRevocation(ctx, link, scope, 30*time.Second)
		claimTime := time.Since(start)
		if err != nil || !claim.Claimed || claim.State != UnlinkProviderRevocationInvoking || len(claim.Prepared.Ciphertext) == 0 {
			t.Fatal("actual populated claim storage path differs", err)
		}
		clear(claim.Prepared.Ciphertext)
		start = time.Now()
		err = settleUnlinkRevocation(ctx, link, scope, claim, UnlinkProviderRevocationAcknowledged)
		settleTime := time.Since(start)
		if err != nil {
			t.Fatal("actual acknowledged settlement storage path differs", err)
		}
		start = time.Now()
		state, err := readUnlinkRevocationState(ctx, link, scope)
		readTime := time.Since(start)
		if err != nil || state != UnlinkProviderRevocationAcknowledged {
			t.Fatal("actual state read storage path differs", err)
		}
		start = time.Now()
		erased, err := expireUnlinkRevocations(ctx, link, "tenant", 100)
		expireTime := time.Since(start)
		if err != nil || erased != 100 {
			t.Fatal("actual bounded tenant expiry storage path differs", erased, err)
		}
		if sample >= 2 {
			claims = append(claims, claimTime)
			settlements = append(settlements, settleTime)
			reads = append(reads, readTime)
			expirations = append(expirations, expireTime)
		}
	}
	for _, measurement := range []struct {
		name    string
		samples []time.Duration
	}{
		{"claim: transaction BEGIN, exact lock/read, original metadata scan, configuration read, invocation CAS and acknowledged COMMIT", claims},
		{"settle: acknowledged invocation CAS, ciphertext erasure and implicit commit", settlements},
		{"state: exact typed safe projection", reads},
		{"expiry: tenant-selective ordered 100-row locked batch, erasure and implicit commit", expirations},
	} {
		slices.Sort(measurement.samples)
		t.Logf("actual local storage path=%s; warm_samples=12 median=%s range=%s..%s; includes pool acquisition, round trips/typed scan and commit, excludes provider/network/authenticated dispatcher and unlink admission", measurement.name, measurement.samples[6], measurement.samples[0], measurement.samples[11])
	}
	var foreignChanged, denseChanged int
	if err := db.QueryRow(ctx, `SELECT count(*) FILTER(WHERE tenant_id<>'tenant' AND state IN ('unknown','not_sent')),
 count(*) FILTER(WHERE tenant_id='tenant' AND state IN ('unknown','not_sent')) FROM oauth_rp.unlink_revocations`).Scan(&foreignChanged, &denseChanged); err != nil || foreignChanged != 0 || denseChanged != 1400 {
		t.Fatal("actual expiry crossed its tenant or batch bound", foreignChanged, denseChanged, err)
	}
}

func unlinkRevocationPerformanceCommand(input string) identity.CommandID {
	raw := sha256.Sum256([]byte(input))
	return identity.CommandID(base64.RawURLEncoding.EncodeToString(raw[:16]))
}

func unlinkRevocationPerformanceScope(n int) unlinkRevocationScope {
	p := providerInfoMetadataSelection(n)
	return unlinkRevocationScope{TenantID: p.Account.TenantID, UserID: p.Account.UserID, AccountID: p.Account.ID,
		CommandID: unlinkRevocationPerformanceCommand("revoke-" + string(p.Account.ID)), BeforeVersion: 5, AfterVersion: 6}
}

func unlinkRevocationScanPending(rows pgx.Rows) error {
	var state string
	if err := rows.Scan(&state); err != nil {
		return err
	}
	if state != string(UnlinkProviderRevocationPending) {
		return fmt.Errorf("native typed state projection differs")
	}
	return nil
}

func unlinkRevocationMeasureSQL(t *testing.T, ctx context.Context, db *pgx.Conn, statement string, args []any, want int64, maximumWork int, requiredIndex string, scan func(pgx.Rows) error) {
	t.Helper()
	bindings := make([]string, len(args))
	for i, arg := range args {
		bindings[i] = fmt.Sprintf("$%d=%T", i+1, arg)
	}
	t.Logf("native SQL=%s; actual driver bindings=%s", statement, strings.Join(bindings, ", "))
	var samples []time.Duration
	for sample := -1; sample < 14; sample++ {
		func() {
			tx, err := db.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			if sample == -1 {
				var raw []byte
				if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+statement, args...).Scan(&raw); err != nil {
					t.Fatal("explain exact native custody query", err)
				}
				var plans []struct{ Plan unlinkRevocationQueryPlan }
				if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
					t.Fatal("decode native custody plan", err)
				}
				found := false
				if !unlinkRevocationBoundedPlan(plans[0].Plan, maximumWork, requiredIndex, &found) || !found {
					t.Fatalf("native custody query exceeded its indexed work bound or omitted %s: %s", requiredIndex, raw)
				}
				t.Logf("default-planner instrumented execution=%s", raw)
				return
			}
			start := time.Now()
			var count int64
			if scan != nil {
				rows, err := tx.Query(ctx, statement, args...)
				if err != nil {
					t.Fatal(err)
				}
				for rows.Next() {
					if err := scan(rows); err != nil {
						rows.Close()
						t.Fatal("native typed state projection differs", err)
					}
					count++
				}
				rows.Close()
				if err := rows.Err(); err != nil {
					t.Fatal(err)
				}
			} else {
				tag, err := tx.Exec(ctx, statement, args...)
				if err != nil {
					t.Fatal("execute exact native custody mutation", err)
				}
				count = tag.RowsAffected()
			}
			elapsed := time.Since(start)
			if count != want {
				t.Fatal("native custody returned/changed row count differs", count, want)
			}
			if sample >= 2 {
				samples = append(samples, elapsed)
			}
		}()
	}
	slices.Sort(samples)
	t.Logf("returned_or_changed_rows=%d warm_samples=12 statement/transfer/typed-scan median=%s range=%s..%s; BEGIN/setup/ROLLBACK excluded; writes roll back but can generate local WAL/dead tuples; full acknowledged storage paths measured separately", want, samples[6], samples[0], samples[11])
}

type unlinkRevocationQueryPlan struct {
	Kind      string                      `json:"Node Type"`
	Relation  string                      `json:"Relation Name"`
	Index     string                      `json:"Index Name"`
	Condition string                      `json:"Index Cond"`
	Recheck   string                      `json:"Recheck Cond"`
	Rows      float64                     `json:"Actual Rows"`
	Loops     float64                     `json:"Actual Loops"`
	Filtered  float64                     `json:"Rows Removed by Filter"`
	Rejected  float64                     `json:"Rows Removed by Index Recheck"`
	Lossy     float64                     `json:"Lossy Heap Blocks"`
	Plans     []unlinkRevocationQueryPlan `json:"Plans"`
}

func unlinkRevocationBoundedPlan(p unlinkRevocationQueryPlan, maximumWork int, requiredIndex string, found *bool) bool {
	work := (p.Rows + p.Filtered + p.Rejected) * p.Loops
	if p.Kind == "Bitmap Index Scan" {
		if p.Index != "unlink_revocations_expiry" || !strings.Contains(p.Condition, "tenant_id") || work > float64(maximumWork) {
			return false
		}
		if p.Index == requiredIndex {
			*found = true
		}
	}
	if p.Relation != "" && p.Kind != "ModifyTable" {
		if p.Relation != "unlink_revocations" && p.Relation != "token_sets" && p.Relation != "identity_outbox_bindings" {
			return false
		}
		scoped := strings.Contains(p.Condition, "tenant_id")
		if p.Relation == "identity_outbox_bindings" && p.Index == "identity_outbox_bindings_pkey" {
			scoped = strings.Contains(p.Condition, "effect_id")
		}
		bitmap := p.Kind == "Bitmap Heap Scan" && p.Relation == "unlink_revocations" && p.Lossy == 0 &&
			strings.Contains(p.Recheck, "tenant_id") && len(p.Plans) == 1 && p.Plans[0].Kind == "Bitmap Index Scan"
		if work > float64(maximumWork) || !bitmap && (p.Kind != "Index Scan" && p.Kind != "Index Only Scan" || p.Index == "" || !scoped) {
			return false
		}
		if slices.Contains(strings.Split(requiredIndex, "|"), p.Index) {
			*found = true
		}
	}
	for _, child := range p.Plans {
		if !unlinkRevocationBoundedPlan(child, maximumWork, requiredIndex, found) {
			return false
		}
	}
	return true
}
