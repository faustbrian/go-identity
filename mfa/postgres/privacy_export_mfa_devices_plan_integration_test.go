//go:build integration

package mfapostgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/stdlib"
)

// This measures the actual combined contributor's new device statement, not
// the index prototype or encrypted Work/Stage. Synthetic native storage does
// not qualify lifecycle tracking, original command execution or known absence.
func TestPrivacyMFADevicesExportProjectionNativePlans(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	conn := privacyMFADevicesPlanDatabase(t, ctx)
	base := RecoveryMigrationSource{Base: TOTPFactorMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}
	factors, err := (FactorReferenceMigrationSource{Base: base, Version: 5}).Load(ctx)
	if err != nil {
		t.Fatal("load native factor/reference history", err)
	}
	for _, step := range factors {
		if _, err := conn.Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install native factor/reference history", step.Name(), err)
		}
	}
	deviceBase := TrustedDeviceRevokeStorageMigrationSource{
		Base: TrustedDeviceIssueMigrationSource{Version: 10}, Version: 11,
		ValidationVersion: 12, ActiveIndexVersion: 13, TombstoneIndexVersion: 14,
	}
	devices, err := (PrivacyExportTrustedDeviceSubjectMigrationSource{Base: deviceBase, Version: 15}).Load(ctx)
	if err != nil {
		t.Fatal("load native issuance/revocation and all-state index history", err)
	}
	for _, step := range devices {
		// Concurrent stages execute outside any schema transaction, as declared
		// by their real source. No substitute indexes or constraints are used.
		if _, err := conn.Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install native device history", step.Name(), err)
		}
	}
	use, err := (TrustedDeviceUseMigrationSource{Version: 16}).Load(ctx)
	if err != nil {
		t.Fatal("load native rotation issuance history", err)
	}
	for _, step := range use {
		if _, err := conn.Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install native rotation issuance history", step.Name(), err)
		}
	}
	if _, err := conn.Exec(ctx, privacyMFADevicesPlanOwnersSQL); err != nil {
		t.Fatal("seed native subject and factor parents", err)
	}
	if _, err := conn.Exec(ctx, privacyMFADevicesPlanSelectedSQL); err != nil {
		t.Fatal("seed all-state retained device corpus", err)
	}
	var engine, columns, indexes string
	var validIndex bool
	if err := conn.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_schema||'.'||table_name||'.'||column_name||':'||COALESCE(domain_name,udt_name),E'\n' ORDER BY table_schema,table_name,ordinal_position)
 FROM information_schema.columns WHERE (table_schema='identity_mfa' AND table_name IN('trusted_devices','totp_factors','factor_references')) OR (table_schema='identity' AND table_name IN('commands','identity_command_id_claims'))),
 (SELECT string_agg(indexdef,E'\n' ORDER BY schemaname,tablename,indexname) FROM pg_indexes WHERE (schemaname='identity_mfa' AND tablename IN('trusted_devices','totp_factors','factor_references')) OR (schemaname='identity' AND tablename IN('commands','identity_command_id_claims'))),
 (SELECT indisvalid AND indisready AND indpred IS NULL FROM pg_index WHERE indexrelid='identity_mfa.mfa_trusted_device_privacy_subject'::regclass)`).Scan(&engine, &columns, &indexes, &validIndex); err != nil || !validIndex {
		t.Fatal("native schema or complete retained subject index unavailable", err)
	}
	t.Logf("engine=%s; native columns:\n%s\nindexes:\n%s", engine, columns, indexes)
	t.Log("New-query incremental cost only: exact production device SQL, normal unforced planner, one native connection, text/text/int4 binary bindings matching Work primitives; one discarded warmup plus three warm client samples include transfer/decoding, exclude fixture setup, EXPLAIN, other contributor queries, frontier/admission/locking, encrypted Stage, cold cache, concurrent load and production latency. Empty SQL results alone do not establish supported not-applicable absence.")

	for _, noise := range []struct{ first, last int }{{1, 1000}, {1001, 12000}} {
		if _, err := conn.Exec(ctx, fmt.Sprintf(privacyMFADevicesPlanNoiseSQL, noise.first, noise.last)); err != nil {
			t.Fatal("grow independent same-tenant native history", err)
		}
		if _, err := conn.Exec(ctx, `ANALYZE identity_mfa.trusted_devices; ANALYZE identity_mfa.totp_factors; ANALYZE identity_mfa.factor_references; ANALYZE identity.commands; ANALYZE identity.identity_command_id_claims`); err != nil {
			t.Fatal("analyze representative native history", err)
		}
		var deviceCount, factorCount, commandCount int
		if err := conn.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity_mfa.trusted_devices WHERE tenant_id='tenant-hot' AND user_id='noise'),
 (SELECT count(*) FROM identity_mfa.totp_factors WHERE tenant_id='tenant-hot' AND user_id='noise'),
 (SELECT count(*) FROM identity.commands WHERE tenant_id='tenant-hot')`).Scan(&deviceCount, &factorCount, &commandCount); err != nil || deviceCount != noise.last || factorCount != noise.last+1 || commandCount != 2*noise.last+6223 {
			t.Fatal("independent native noise distribution differs", deviceCount, factorCount, commandCount, err)
		}
		t.Logf("same-tenant unrelated devices=%d independent factors/references=%d commands=%d; selected partitions unchanged", deviceCount, factorCount, commandCount)
		for _, target := range []struct {
			name, tenant, user string
			count              int
			matched            bool
		}{
			{"current-and-revoked-expired", "tenant-hot", "sparse", 2, true},
			{"maximum", "tenant-hot", "maximum", 100, true},
			{"maximum-plus-one", "tenant-hot", "lookahead", 101, true},
			{"dense-retained", "tenant-hot", "dense", 101, true},
			{"same-user-other-tenant", "tenant-cold", "sparse", 2, true},
			{"empty-existing-owner", "tenant-hot", "empty", 0, true},
			{"missing-owner", "tenant-hot", "absent", 0, true},
			{"wrong-tenant", "tenant-absent", "sparse", 0, true},
			{"unproved-native-original", "tenant-hot", "unproved", 1, false},
			{"mismatched-native-factor-owner", "tenant-hot", "mismatch", 1, false},
		} {
			t.Run(fmt.Sprintf("unrelated-%d/%s", noise.last, target.name), func(t *testing.T) {
				expected := make(map[string]time.Time)
				rows, err := conn.Query(ctx, `SELECT device,issued FROM privacy_mfa_devices_plan_seed WHERE tenant=$1 AND owner=$2 ORDER BY device COLLATE "C" LIMIT 101`, target.tenant, target.user)
				if err != nil {
					t.Fatal("independent fixture expectation", err)
				}
				for rows.Next() {
					var id string
					var issued time.Time
					if err := rows.Scan(&id, &issued); err != nil {
						rows.Close()
						t.Fatal(err)
					}
					expected[id] = issued
				}
				rows.Close()
				if err := rows.Err(); err != nil || len(expected) != target.count {
					t.Fatal("fixture result count", len(expected), err)
				}
				values, oids, formats := privacyTOTPPlanBindings(t, target.tenant, target.user, int32(101))
				t.Logf("SQL=%s; bindings=string(%q),string(%q),int32(101); binary OIDs=%v formats=%v", privacyMFADevicesExportProjectionSQL, target.tenant, target.user, oids, formats)
				tx, err := conn.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() {
					cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
					defer stop()
					if err := tx.Rollback(cleanup); err != nil {
						t.Error("rollback native plan probe", err)
					}
				}()
				if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'`); err != nil {
					t.Fatal(err)
				}
				var samples []time.Duration
				for sample := 0; sample < 4; sample++ {
					started := time.Now()
					rows := pgx.RowsFromResultReader(pgtype.NewMap(), tx.Conn().PgConn().ExecParams(ctx, privacyMFADevicesExportProjectionSQL, values, oids, formats, nil))
					var selected []privacyMFADeviceExportRow
					previous := ""
					for rows.Next() {
						var row privacyMFADeviceExportRow
						var issued time.Time
						if err := rows.Scan(&row.id, &issued, &row.matched); err != nil {
							rows.Close()
							t.Fatal("decode native device projection", err)
						}
						want, exists := expected[row.id]
						if !exists || row.id <= previous || !issued.Equal(want) || row.matched != target.matched || len(selected) >= 101 {
							rows.Close()
							t.Fatal("device query changed retained identity/time, order, custody match, scope or lookahead")
						}
						row.issuedAt = pgtype.Timestamptz{Time: issued, Valid: true}
						selected = append(selected, row)
						previous = row.id
					}
					rows.Close()
					if err := rows.Err(); err != nil || len(selected) != target.count {
						t.Fatal("native device count", len(selected), err)
					}
					if sample != 0 {
						samples = append(samples, time.Since(started))
					}
					content, encodeErr := encodePrivacyMFADevicesExport(nil, selected)
					if target.count > 100 || !target.matched {
						var unavailable identity.UnavailableError
						if content != nil || !errors.As(encodeErr, &unavailable) {
							t.Fatal("overflow or unproved custody became portable partial data", encodeErr)
						}
					} else if encodeErr != nil || (len(content) == 0) != (target.count == 0) {
						t.Fatal("device metadata encoding differs", encodeErr)
					}
				}
				t.Logf("returned=%d; warm client samples=%v", target.count, samples)
				result := tx.Conn().PgConn().ExecParams(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+privacyMFADevicesExportProjectionSQL, values, oids, formats, nil).Read()
				if result.Err != nil || len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
					t.Fatal("native device plan unavailable", result.Err)
				}
				var plan []struct{ Plan privacyMFADevicesPlanNode }
				if err := json.Unmarshal(result.Rows[0][0], &plan); err != nil || len(plan) != 1 || plan[0].Plan.Rows != float64(target.count) {
					t.Fatal("native device plan result differs", err)
				}
				t.Logf("instrumented normal plan (per-loop rows/filters, loops, buffers and timings): %s", result.Rows[0][0])
				privacyMFADevicesInspectPlan(t, plan[0].Plan, target.count)
			})
		}
	}
}

func privacyMFADevicesPlanDatabase(t *testing.T, ctx context.Context) *pgx.Conn {
	t.Helper()
	dsn, directory := os.Getenv("IDENTITY_MFA_TEST_DSN"), os.Getenv("IDENTITY_POSTGRES_TEST_DATA_DIRECTORY")
	config, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || config.Host != "127.0.0.1" || config.Database != "identity_test" || !filepath.IsAbs(directory) {
		t.Fatal("explicit disposable loopback identity_test cluster and exact data directory required")
	}
	admin, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal("owned cluster unavailable", err)
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	var actual string
	if err := admin.QueryRow(ctx, "SHOW data_directory").Scan(&actual); err != nil || actual != directory {
		t.Fatal("not the exact task-owned cluster", err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	name := "mfa_devices_plan_" + string(id)
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal("create owned device-plan database", err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+quoted); err != nil {
			t.Error("drop owned device-plan database", err)
		}
	})
	config.Database = name
	db := stdlib.OpenDB(*config)
	t.Cleanup(func() { _ = db.Close() })
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(kernel.MigrationSource{}, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("install actual native kernel history", err)
	}
	conn, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn
}

type privacyMFADevicesPlanNode struct {
	Type           string                      `json:"Node Type"`
	Relation       string                      `json:"Relation Name"`
	Index          string                      `json:"Index Name"`
	Condition      string                      `json:"Index Cond"`
	Filter         string                      `json:"Filter"`
	Recheck        string                      `json:"Recheck Cond"`
	Rows           float64                     `json:"Actual Rows"`
	Loops          float64                     `json:"Actual Loops"`
	RemovedFilter  float64                     `json:"Rows Removed by Filter"`
	RemovedRecheck float64                     `json:"Rows Removed by Index Recheck"`
	LossyHeap      int64                       `json:"Lossy Heap Blocks"`
	Plans          []privacyMFADevicesPlanNode `json:"Plans"`
}

func privacyMFADevicesInspectPlan(t *testing.T, root privacyMFADevicesPlanNode, selected int) {
	t.Helper()
	totals := make(map[string]float64)
	var inspect func(privacyMFADevicesPlanNode)
	inspect = func(n privacyMFADevicesPlanNode) {
		if n.Relation != "" && n.Loops > 0 {
			work := (n.Rows + n.RemovedFilter + n.RemovedRecheck) * n.Loops
			totals[n.Relation] += work
			predicate := n.Condition + " " + n.Filter + " " + n.Recheck
			if n.Index == "" && n.Type != "Bitmap Heap Scan" || strings.Contains(n.Type, "Seq Scan") || n.LossyHeap != 0 {
				t.Errorf("native device projection lost bounded index access: relation=%s access=%s index=%s lossy=%d", n.Relation, n.Type, n.Index, n.LossyHeap)
			}
			keys := []string{"tenant_id", "user_id", "factor_id"}
			switch n.Relation {
			case "trusted_devices":
				keys = []string{"tenant_id", "user_id"}
			case "commands", "identity_command_id_claims":
				keys = []string{"tenant_id", "purpose", "command_id"}
			}
			for _, key := range keys {
				if !strings.Contains(predicate, key) {
					t.Errorf("native %s lookup omitted full scoped key %s: %s", n.Relation, key, predicate)
				}
			}
			if n.Relation != "trusted_devices" && (n.Rows+n.RemovedFilter+n.RemovedRecheck > 1 || n.Loops > float64(selected)) {
				t.Errorf("native original/reference access is not one keyed tuple per selected device: relation=%s per-loop=%g loops=%g selected=%d", n.Relation, n.Rows+n.RemovedFilter+n.RemovedRecheck, n.Loops, selected)
			}
		}
		if n.Type == "Bitmap Index Scan" && n.Loops > 0 && n.Rows*n.Loops > float64(selected) {
			t.Errorf("bitmap built an unbounded partition before LIMIT: index=%s entries=%g selected=%d", n.Index, n.Rows*n.Loops, selected)
		}
		for _, child := range n.Plans {
			inspect(child)
		}
	}
	inspect(root)
	for relation, work := range totals {
		if work > float64(selected) {
			t.Errorf("native projection exceeded selected-device work bound: relation=%s examined=%g selected=%d", relation, work, selected)
		}
	}
}

const privacyMFADevicesPlanOwnersSQL = `CREATE TEMP TABLE privacy_mfa_devices_plan_owners AS
 SELECT 'tenant-hot'::text AS tenant,owner FROM unnest(ARRAY['sparse','maximum','lookahead','dense','empty','unproved','mismatch','factor-owner','noise']) owner
 UNION ALL SELECT 'tenant-cold','sparse';
INSERT INTO identity.users(tenant_id,user_id,status,version) SELECT tenant,owner,'active',1 FROM privacy_mfa_devices_plan_owners;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(tenant||':'||owner||':signup'),'hex'),tenant,'identity.password.signup',decode(repeat('01',32),'hex'),1,decode('01','hex') FROM privacy_mfa_devices_plan_owners;
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5(tenant||':'||owner||':signup'),'hex'),tenant,'identity.password.signup' FROM privacy_mfa_devices_plan_owners;
INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 SELECT tenant,owner,1,0,decode(md5(tenant||':'||owner||':signup'),'hex'),'identity.password.signup' FROM privacy_mfa_devices_plan_owners;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(tenant||':'||owner||':enable'),'hex'),tenant,'identity.mfa.enable',decode(repeat('01',32),'hex'),1,decode('01','hex') FROM privacy_mfa_devices_plan_owners;
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5(tenant||':'||owner||':enable'),'hex'),tenant,'identity.mfa.enable' FROM privacy_mfa_devices_plan_owners;
INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,created_command_id,created_purpose,created_at,enrollment_expires_at)
 SELECT tenant,owner,translate(rtrim(encode(decode(md5(tenant||':'||owner||':factor'),'hex'),'base64'),'='),'+/','-_'),3,1,1,'SHA1',8,30,0,'Fixture',NULL,decode(md5(tenant||':'||owner||':enable'),'hex'),'identity.mfa.enable',timestamptz '2026-01-01 00:00+00',timestamptz '2026-01-01 00:05+00' FROM privacy_mfa_devices_plan_owners;`

const privacyMFADevicesPlanSelectedSQL = `CREATE TEMP TABLE privacy_mfa_devices_plan_seed AS
 SELECT tenant,owner,n,translate(rtrim(encode(decode(md5(tenant||':'||owner||':device:'||n),'hex'),'base64'),'='),'+/','-_') AS device,
 decode(md5(tenant||':'||owner||':origin:'||n),'hex') AS origin,
 CASE WHEN n%2=0 THEN 'identity.mfa.trusted-device-use' ELSE 'identity.mfa.totp-verify' END AS purpose,
 timestamptz '2026-01-01 00:00+00'+n*interval '1 second' AS issued
 FROM privacy_mfa_devices_plan_owners CROSS JOIN LATERAL generate_series(1,CASE owner WHEN 'sparse' THEN 2 WHEN 'maximum' THEN 100 WHEN 'lookahead' THEN 101 WHEN 'dense' THEN 6000 WHEN 'unproved' THEN 1 WHEN 'mismatch' THEN 1 ELSE 0 END) n;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT origin,tenant,purpose,decode(repeat('01',32),'hex'),1,decode('01','hex') FROM privacy_mfa_devices_plan_seed;
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 SELECT origin,tenant,purpose,CASE WHEN owner<>'unproved' THEN 'committed' END,
 CASE WHEN owner<>'unproved' THEN 1 END,CASE WHEN owner<>'unproved' THEN 1 END,
 CASE WHEN owner<>'unproved' THEN origin END,CASE WHEN owner<>'unproved' THEN issued END,CASE WHEN owner<>'unproved' THEN issued END,CASE WHEN owner<>'unproved' THEN issued END,CASE WHEN owner<>'unproved' THEN issued END,
 CASE WHEN owner<>'unproved' THEN 1 END,CASE WHEN owner<>'unproved' THEN 'committed' END,CASE WHEN owner<>'unproved' THEN decode('01','hex') END,CASE WHEN owner<>'unproved' THEN issued END FROM privacy_mfa_devices_plan_seed;
INSERT INTO identity_mfa.trusted_devices(tenant_id,user_id,device_id,deployment,state,version,digest_version,digest,issued_at,expires_at,factor_id,enrollment_version,factor_authority_version,issuing_command_id,issuing_purpose,primary_command_id,continuation_id,continuation_scope_digest,continuation_version,session_schema,session_id,session_version,family_id,family_version,session_digest_version,session_digest,session_authority)
 SELECT tenant,owner,device,'fixture',CASE WHEN n%2=0 OR owner='dense' THEN 'revoked' ELSE 'active' END,1,1,sha256(convert_to(device,'UTF8')),issued,issued+CASE WHEN n%2=0 THEN interval '1 hour' ELSE interval '24 hours' END,
 translate(rtrim(encode(decode(md5(tenant||':'||CASE WHEN owner='mismatch' THEN 'factor-owner' ELSE owner END||':factor'),'hex'),'base64'),'='),'+/','-_'),1,1,origin,purpose,device,device,sha256(convert_to(device,'UTF8')),1,'fixture_session',device,1,device,1,1,sha256(convert_to(device,'UTF8')),'{}'::jsonb FROM privacy_mfa_devices_plan_seed;`

const privacyMFADevicesPlanNoiseSQL = `CREATE TEMP TABLE privacy_mfa_devices_plan_noise ON COMMIT DROP AS
 SELECT n,translate(rtrim(encode(decode(md5('noise-factor:'||n),'hex'),'base64'),'='),'+/','-_') AS factor,
 translate(rtrim(encode(decode(md5('noise-device:'||n),'hex'),'base64'),'='),'+/','-_') AS device,
 decode(md5('noise-enable:'||n),'hex') AS enable,decode(md5('noise-origin:'||n),'hex') AS origin FROM generate_series(%d,%d) n;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT enable,'tenant-hot','identity.mfa.enable',decode(repeat('01',32),'hex'),1,decode('01','hex') FROM privacy_mfa_devices_plan_noise
 UNION ALL SELECT origin,'tenant-hot','identity.mfa.totp-verify',decode(repeat('01',32),'hex'),1,decode('01','hex') FROM privacy_mfa_devices_plan_noise;
INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT enable,'tenant-hot','identity.mfa.enable' FROM privacy_mfa_devices_plan_noise;
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 SELECT origin,'tenant-hot','identity.mfa.totp-verify','committed',1,1,origin,timestamptz '2026-01-01 00:00+00',timestamptz '2026-01-01 00:00+00',timestamptz '2026-01-01 00:00+00',timestamptz '2026-01-01 00:00+00',1,'committed',decode('01','hex'),timestamptz '2026-01-01 00:00+00' FROM privacy_mfa_devices_plan_noise;
INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,created_command_id,created_purpose,created_at,enrollment_expires_at)
 SELECT 'tenant-hot','noise',factor,3,1,1,'SHA1',8,30,0,'Fixture',NULL,enable,'identity.mfa.enable',timestamptz '2026-01-01 00:00+00',timestamptz '2026-01-01 00:05+00' FROM privacy_mfa_devices_plan_noise;
INSERT INTO identity_mfa.trusted_devices(tenant_id,user_id,device_id,deployment,state,version,digest_version,digest,issued_at,expires_at,factor_id,enrollment_version,factor_authority_version,issuing_command_id,issuing_purpose,primary_command_id,continuation_id,continuation_scope_digest,continuation_version,session_schema,session_id,session_version,family_id,family_version,session_digest_version,session_digest,session_authority)
 SELECT 'tenant-hot','noise',device,'fixture','revoked',1,1,sha256(convert_to(device,'UTF8')),timestamptz '2026-01-01 00:00+00',timestamptz '2026-01-02 00:00+00',factor,1,1,origin,'identity.mfa.totp-verify',device,device,sha256(convert_to(device,'UTF8')),1,'fixture_session',device,1,device,1,1,sha256(convert_to(device,'UTF8')),'{}'::jsonb FROM privacy_mfa_devices_plan_noise;`
