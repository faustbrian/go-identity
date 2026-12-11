//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"time"

	password "github.com/faustbrian/go-identity/password"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestUserAnonymizePhoneResetCompletionOriginQueriesAtScale(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "user anonymize phone reset origin plans", func(t *testing.T, ctx context.Context, pool *database.Pool, _ *SignupService, _ SignupConfig, _ *keyring.Provider, _ func(string, byte) password.SignupRequest) {
		phone := PhonePasswordResetMigrationSource{Base: MigrationSource{}, Version: 509}
		history, err := (UserAnonymizePhoneResetCompletionOriginsMigrationSource{Base: phone, Version: 510}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, history[len(history)-2].UpSQL()); err != nil {
			t.Fatal("install authentic phone replacement predecessor", err)
		}
		// Real native CHECKs and command foreign keys remain installed. Opaque
		// retained payload bytes model width, not authenticated reset execution.
		if _, err := pool.Raw().Exec(ctx, `WITH claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(lpad(to_hex(g),32,'0'),'hex'),CASE WHEN g<=12288 THEN 'phone-origin-dense' ELSE 'phone-origin-sparse' END,
 CASE WHEN g BETWEEN 4097 AND 6144 THEN 'identity.password.reset-complete' WHEN g BETWEEN 6145 AND 8192 THEN 'identity.password.change' ELSE 'identity.phone.password-reset-complete' END,
 decode(repeat('01',32),'hex'),1,decode('a0','hex') FROM generate_series(1,16384) g
 RETURNING command_id,tenant_id,purpose)
 INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at)
 SELECT command_id,tenant_id,purpose,'committed',1,1,command_id,now(),now(),now(),now(),decode('a0','hex'),1,'committed',decode(repeat('5a',256),'hex'),now() FROM claims;
 INSERT INTO identity_password.replacements(tenant_id,command_id,purpose,user_id,credential_id,before_version,after_version,binding_digest)
 SELECT tenant_id,command_id,purpose,CASE WHEN n<=8192 OR n IN (12289,16384) THEN 'target' ELSE 'sibling-'||n END,'password',1,2,decode(repeat('03',32),'hex')
 FROM (SELECT tenant_id,command_id,purpose,('x'||right(encode(command_id,'hex'),8))::bit(32)::int AS n FROM identity.commands WHERE tenant_id IN ('phone-origin-dense','phone-origin-sparse')) originals;
 ANALYZE identity_password.replacements;`); err != nil {
			t.Fatal("populate mixed native phone/email/change corpus", err)
		}
		conn, err := pool.Raw().Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Release()
		statement, err := conn.Conn().Prepare(ctx, "", userAnonymizePhoneResetCompletionOriginsSQL)
		if err != nil || len(statement.ParamOIDs) != 4 || statement.ParamOIDs[2] != pgtype.ByteaOID {
			t.Fatal("prepare exact binary seek SQL", err)
		}
		t.Logf("production SQL=%s; Go bindings string,string,[]byte,int32; prepared OIDs=%v", statement.SQL, statement.ParamOIDs)
		key := func(n uint64) []byte { raw := make([]byte, 16); binary.BigEndian.PutUint64(raw[8:], n); return raw }
		cases := []struct {
			name, tenant, user string
			cursor             []byte
			limit              int32
			rows               float64
		}{
			{"dense-first", "phone-origin-dense", "target", []byte{}, 33, 33},
			{"dense-tail", "phone-origin-dense", "target", key(4090), 33, 6},
			{"dense-exhausted-with-email-change-tail", "phone-origin-dense", "target", key(4096), 33, 0},
			{"sparse-first", "phone-origin-sparse", "target", []byte{}, 33, 2},
			{"sparse-next", "phone-origin-sparse", "target", key(12289), 2, 1},
			{"sibling", "phone-origin-dense", "sibling-8193", []byte{}, 33, 1},
			{"no-user", "phone-origin-dense", "absent", []byte{}, 33, 0},
			{"no-tenant", "phone-origin-absent", "target", []byte{}, 33, 0},
		}
		measure := func(indexed bool) {
			codecs := pgtype.NewMap()
			for _, test := range cases {
				args := []any{test.tenant, test.user, test.cursor, test.limit}
				for i, arg := range args {
					if _, err := codecs.Encode(statement.ParamOIDs[i], pgtype.BinaryFormatCode, arg, nil); err != nil {
						t.Fatal("exact native driver binding failed", i, err)
					}
				}
				for sample := range 4 {
					started := time.Now()
					var raw []byte
					if err := conn.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+userAnonymizePhoneResetCompletionOriginsSQL, args...).Scan(&raw); err != nil {
						t.Fatal("measure exact phone seek query", err)
					}
					var plans []struct {
						Plan      phoneResetCompletionOriginQueryPlan
						Execution float64 `json:"Execution Time"`
					}
					if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 || plans[0].Plan.ActualRows != test.rows {
						t.Fatal("phone seek returned the wrong mixed-corpus rows", test.name, err)
					}
					plan := plans[0].Plan
					boundedSeek := phoneResetCompletionOriginExactSeek(plan)
					if test.name == "no-tenant" {
						boundedSeek = boundedSeek || phoneResetCompletionOriginEmptyTenantSeek(plan)
					}
					if indexed && (!boundedSeek || plan.SharedHit+plan.SharedRead > 64) {
						t.Fatal("normal planner exceeded bounded exact phone seek", test.name, string(raw))
					}
					if sample != 0 {
						t.Logf("case=%s indexed=%t sample=%d server_ms=%g client_explain=%s plan=%s", test.name, indexed, sample, plans[0].Execution, time.Since(started), raw)
					}
				}
			}
		}
		measure(false)
		buildStarted := time.Now()
		if _, err := conn.Exec(ctx, history[len(history)-1].UpSQL()); err != nil {
			t.Fatal("build exact concurrent phone origin index", err)
		}
		buildDuration := time.Since(buildStarted)
		if _, err := conn.Exec(ctx, `ANALYZE identity_password.replacements`); err != nil {
			t.Fatal(err)
		}
		var ready bool
		if err := conn.QueryRow(ctx, userAnonymizePhoneResetCompletionOriginsIndexReadySQL).Scan(&ready); err != nil || !ready {
			t.Fatal("built phone index did not satisfy exact catalog readiness", err)
		}
		for sample := range 3 {
			started := time.Now()
			var raw []byte
			if err := conn.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+userAnonymizePhoneResetCompletionOriginsIndexReadySQL).Scan(&raw); err != nil {
				t.Fatal("measure exact phone index readiness query", err)
			}
			var plans []struct {
				Plan      phoneResetCompletionOriginQueryPlan
				Execution float64 `json:"Execution Time"`
			}
			if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 || plans[0].Plan.ActualRows != 1 || plans[0].Plan.SharedHit+plans[0].Plan.SharedRead > 128 {
				t.Fatal("phone readiness query exceeded the isolated catalog bound", err)
			}
			t.Logf("readiness sample=%d params=none server_ms=%g client_explain=%s plan=%s", sample+1, plans[0].Execution, time.Since(started), raw)
		}
		var engine, columns, indexes string
		var volume int
		var indexBytes int64
		if err := conn.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY ordinal_position) FROM information_schema.columns WHERE table_schema='identity_password' AND table_name='replacements'),
 (SELECT string_agg(indexdef,'; ' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity_password' AND tablename='replacements'),
 (SELECT count(*) FROM identity_password.replacements),pg_relation_size('identity_password.replacements_user_anonymize_phone_reset_completion_origins')`).Scan(&engine, &columns, &indexes, &volume, &indexBytes); err != nil || volume != 16384 || indexBytes <= 0 {
			t.Fatal("capture native phone query and index context", err)
		}
		t.Logf("engine=%s columns=%s indexes=%s rows=%d index_bytes=%d index_build=%s; dense target=4096 phone+2048 EMAIL+2048 change; dense siblings=4096 phone; sparse=4096 phone with two distant target matches", engine, columns, indexes, volume, indexBytes, buildDuration)
		measure(true)
		t.Log("New query incremental cost with/without index, native bindings, unforced planner, one discarded warmup and three warm samples. No cold-cache, concurrency, production throughput, full admission or erasure latency claim. One additive index entry per phone completion, none per EMAIL/change; build/WAL/maintenance sizing beyond this isolated corpus remains deployment input.")
	})
}

type phoneResetCompletionOriginQueryPlan struct {
	NodeType      string                                `json:"Node Type"`
	IndexName     string                                `json:"Index Name"`
	IndexCond     string                                `json:"Index Cond"`
	ActualRows    float64                               `json:"Actual Rows"`
	ActualLoops   float64                               `json:"Actual Loops"`
	RowsRemoved   float64                               `json:"Rows Removed by Filter"`
	RowsRechecked float64                               `json:"Rows Removed by Index Recheck"`
	IndexSearches int                                   `json:"Index Searches"`
	SharedHit     int                                   `json:"Shared Hit Blocks"`
	SharedRead    int                                   `json:"Shared Read Blocks"`
	Plans         []phoneResetCompletionOriginQueryPlan `json:"Plans"`
}

func phoneResetCompletionOriginExactSeek(plan phoneResetCompletionOriginQueryPlan) bool {
	if plan.NodeType == "Sort" || plan.NodeType == "Seq Scan" || plan.RowsRemoved != 0 {
		return false
	}
	if plan.IndexName == "replacements_user_anonymize_phone_reset_completion_origins" {
		return strings.Contains(plan.IndexCond, "tenant_id") && strings.Contains(plan.IndexCond, "user_id") && strings.Contains(plan.IndexCond, "command_id >")
	}
	for _, child := range plan.Plans {
		if phoneResetCompletionOriginExactSeek(child) {
			return true
		}
	}
	return false
}

func phoneResetCompletionOriginEmptyTenantSeek(plan phoneResetCompletionOriginQueryPlan) bool {
	// The native PostgreSQL no-tenant sample uses replacements_pkey instead of
	// the partial index: one exact tenant/command seek, zero rows or filtering,
	// and two shared hits. Accept that measured empty-range shape only for the
	// absent-tenant case; populated/exhausted/sparse cases retain exactSeek.
	if plan.NodeType != "Limit" || plan.ActualRows != 0 || plan.ActualLoops != 1 ||
		plan.RowsRemoved != 0 || plan.RowsRechecked != 0 || len(plan.Plans) != 1 || plan.SharedHit+plan.SharedRead > 64 {
		return false
	}
	seek := plan.Plans[0]
	if (seek.NodeType != "Index Scan" && seek.NodeType != "Index Only Scan") || seek.IndexName != "replacements_pkey" || len(seek.Plans) != 0 {
		return false
	}
	if seek.ActualRows != 0 || seek.ActualLoops != 1 || seek.RowsRemoved != 0 || seek.RowsRechecked != 0 || seek.IndexSearches != 1 || seek.SharedHit+seek.SharedRead > 64 {
		return false
	}
	return strings.Contains(seek.IndexCond, "tenant_id") &&
		strings.Contains(seek.IndexCond, "= 'phone-origin-absent'::text") && strings.Contains(seek.IndexCond, "command_id >")
}

func TestUserAnonymizePhoneResetCompletionOriginEmptyTenantPlanBound(t *testing.T) {
	// This is the actual access-path shape from the initial native plan run,
	// not a forced plan. Each mutation below would invalidate its work bound.
	seek := phoneResetCompletionOriginQueryPlan{
		NodeType: "Index Scan", IndexName: "replacements_pkey", ActualLoops: 1, IndexSearches: 1, SharedHit: 2,
		IndexCond: "(((tenant_id)::text = 'phone-origin-absent'::text) AND (command_id > '\\x'::bytea))",
	}
	plan := func(child phoneResetCompletionOriginQueryPlan) phoneResetCompletionOriginQueryPlan {
		return phoneResetCompletionOriginQueryPlan{NodeType: "Limit", ActualLoops: 1, SharedHit: 2, Plans: []phoneResetCompletionOriginQueryPlan{child}}
	}
	if !phoneResetCompletionOriginEmptyTenantSeek(plan(seek)) || phoneResetCompletionOriginExactSeek(plan(seek)) {
		t.Fatal("measured empty primary seek is not distinct from the required populated phone seek")
	}
	for _, edit := range []func(*phoneResetCompletionOriginQueryPlan){
		func(p *phoneResetCompletionOriginQueryPlan) { p.NodeType = "Seq Scan" },
		func(p *phoneResetCompletionOriginQueryPlan) { p.IndexName = "another_index" },
		func(p *phoneResetCompletionOriginQueryPlan) { p.IndexCond = "command_id > '\\x'::bytea" },
		func(p *phoneResetCompletionOriginQueryPlan) {
			p.IndexCond = "tenant_id = 'phone-origin-dense'::text AND command_id > '\\x'::bytea"
		},
		func(p *phoneResetCompletionOriginQueryPlan) { p.ActualRows = 1 },
		func(p *phoneResetCompletionOriginQueryPlan) { p.ActualLoops = 2 },
		func(p *phoneResetCompletionOriginQueryPlan) { p.RowsRemoved = 1 },
		func(p *phoneResetCompletionOriginQueryPlan) { p.RowsRechecked = 1 },
		func(p *phoneResetCompletionOriginQueryPlan) { p.IndexSearches = 2 },
		func(p *phoneResetCompletionOriginQueryPlan) { p.SharedHit = 65 },
	} {
		changed := seek
		edit(&changed)
		if phoneResetCompletionOriginEmptyTenantSeek(plan(changed)) {
			t.Fatal("nonempty, repeated, filtered or unbounded primary work was admitted")
		}
	}
	for _, node := range []string{"Sort", "Seq Scan", "Index Scan"} {
		changed := plan(seek)
		changed.NodeType = node
		if phoneResetCompletionOriginEmptyTenantSeek(changed) {
			t.Fatal("non-limit outer work was admitted as an empty tenant seek")
		}
	}
}
