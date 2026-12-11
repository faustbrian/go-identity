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

func TestUserAnonymizePasswordResetCompletionOriginQueriesAtScale(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "user anonymize password reset completion origin plans", func(t *testing.T, ctx context.Context, pool *database.Pool, _ *SignupService, _ SignupConfig, _ *keyring.Provider, _ func(string, byte) password.SignupRequest) {
		// Actual native migrations, CHECKs, bytea primary key and original
		// command FK remain installed. Opaque command bytes model retained
		// width, not genuine password authentication or output generation.
		if _, err := pool.Raw().Exec(ctx, `WITH claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(lpad(to_hex(g),32,'0'),'hex'),CASE WHEN g<=12288 THEN 'origin-dense' ELSE 'origin-sparse' END,
 CASE WHEN g BETWEEN 4097 AND 8192 THEN 'identity.password.change' ELSE 'identity.password.reset-complete' END,
 decode(repeat('01',32),'hex'),1,decode('a0','hex') FROM generate_series(1,16384) g
 RETURNING command_id,tenant_id,purpose)
 INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 command_plan,result_version,terminal_class,result,terminal_at)
 SELECT command_id,tenant_id,purpose,'committed',1,1,command_id,now(),now(),now(),now(),decode('a0','hex'),1,'committed',decode(repeat('5a',256),'hex'),now() FROM claims;
 INSERT INTO identity_password.replacements(tenant_id,command_id,purpose,user_id,credential_id,before_version,after_version,binding_digest)
 SELECT CASE WHEN g<=12288 THEN 'origin-dense' ELSE 'origin-sparse' END,decode(lpad(to_hex(g),32,'0'),'hex'),
 CASE WHEN g BETWEEN 4097 AND 8192 THEN 'identity.password.change' ELSE 'identity.password.reset-complete' END,
 CASE WHEN g<=8192 OR g IN (12289,16384) THEN 'target' ELSE 'sibling-'||g END,'password',1,2,decode(repeat('03',32),'hex')
 FROM generate_series(1,16384) g;
 ANALYZE identity_password.replacements;`); err != nil {
			t.Fatal("populate mixed native replacement corpus", err)
		}
		conn, err := pool.Raw().Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Release()
		statement, err := conn.Conn().Prepare(ctx, "", userAnonymizePasswordResetCompletionOriginsSQL)
		if err != nil {
			t.Fatal("prepare exact production SQL", err)
		}
		if len(statement.ParamOIDs) != 4 || statement.ParamOIDs[2] != pgtype.ByteaOID {
			t.Fatal("binary seek binding was not native bytea", statement.ParamOIDs)
		}
		t.Logf("production SQL=%s; Go bindings string,string,[]byte,int32; prepared OIDs=%v; empty non-NULL bytea is initial seek", statement.SQL, statement.ParamOIDs)
		key := func(n uint64) []byte { raw := make([]byte, 16); binary.BigEndian.PutUint64(raw[8:], n); return raw }
		cases := []struct {
			name, tenant, user string
			cursor             []byte
			limit              int32
			rows               int
		}{
			{"dense-first", "origin-dense", "target", []byte{}, 33, 33},
			{"dense-tail", "origin-dense", "target", key(4090), 33, 6},
			{"dense-exhausted-with-change-tail", "origin-dense", "target", key(4096), 33, 0},
			{"sparse-first", "origin-sparse", "target", []byte{}, 33, 2},
			{"sparse-next", "origin-sparse", "target", key(12289), 2, 1},
			{"same-tenant-sibling", "origin-dense", "sibling-8193", []byte{}, 33, 1},
			{"no-user", "origin-dense", "absent", []byte{}, 33, 0},
			{"no-tenant", "origin-absent", "target", []byte{}, 33, 0},
		}
		measure := func(t *testing.T, test struct {
			name, tenant, user string
			cursor             []byte
			limit              int32
			rows               int
		}, indexed bool) {
			t.Helper()
			args := []any{test.tenant, test.user, test.cursor, test.limit}
			codecs := pgtype.NewMap()
			for i, arg := range args {
				if _, err := codecs.Encode(statement.ParamOIDs[i], pgtype.BinaryFormatCode, arg, nil); err != nil {
					t.Fatal("native typed binding cannot encode", i, err)
				}
			}
			for sample := range 4 {
				started := time.Now()
				var raw []byte
				if err := conn.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+userAnonymizePasswordResetCompletionOriginsSQL, args...).Scan(&raw); err != nil {
					t.Fatal("measure exact production query", err)
				}
				elapsed := time.Since(started)
				var plans []struct {
					Plan      passwordResetCompletionOriginQueryPlan
					Execution float64 `json:"Execution Time"`
					Planning  float64 `json:"Planning Time"`
				}
				if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
					t.Fatal("decode native normal-planner sample", err)
				}
				root := plans[0].Plan
				if root.ActualRows != float64(test.rows) {
					t.Fatal("mixed native corpus returned incorrect rows", root.ActualRows, test.rows)
				}
				if indexed {
					if !root.exactSeek() {
						t.Fatal("normal planner did not use the bounded tenant/user/binary seek", string(raw))
					}
					if root.SharedHit+root.SharedRead > 64 {
						t.Fatal("bounded candidate page exceeded native fixture buffer bound", root.SharedHit, root.SharedRead)
					}
				}
				if sample != 0 {
					t.Logf("case=%s indexed=%t sample=%d rows=%g shared_hit=%d shared_read=%d server_ms=%g planning_ms=%g client=%s plan=%s", test.name, indexed, sample, root.ActualRows, root.SharedHit, root.SharedRead, plans[0].Execution, plans[0].Planning, elapsed, raw)
				}
			}
		}
		for _, test := range cases {
			measure(t, test, false)
		}
		history, err := (UserAnonymizePasswordResetCompletionOriginsMigrationSource{Base: MigrationSource{}, Version: 510}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		buildStarted := time.Now()
		if _, err := conn.Exec(ctx, history[len(history)-1].UpSQL()); err != nil {
			t.Fatal("build exact concurrent production access path", err)
		}
		buildDuration := time.Since(buildStarted)
		if _, err := conn.Exec(ctx, `ANALYZE identity_password.replacements`); err != nil {
			t.Fatal(err)
		}
		var ready bool
		if err := conn.QueryRow(ctx, userAnonymizePasswordResetCompletionOriginsIndexReadySQL).Scan(&ready); err != nil || !ready {
			t.Fatal("candidate physical index not ready", err)
		}
		for sample := range 3 {
			started := time.Now()
			var raw []byte
			if err := conn.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+userAnonymizePasswordResetCompletionOriginsIndexReadySQL).Scan(&raw); err != nil {
				t.Fatal("measure exact no-parameter readiness query", err)
			}
			elapsed := time.Since(started)
			var plans []struct {
				Plan      passwordResetCompletionOriginQueryPlan
				Execution float64 `json:"Execution Time"`
			}
			if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 || plans[0].Plan.ActualRows != 1 {
				t.Fatal("readiness catalog probe did not return one Boolean plan result", err)
			}
			plan := plans[0].Plan
			if plan.SharedHit+plan.SharedRead > 128 {
				t.Fatal("readiness lookup exceeded the isolated catalog work bound", plan.SharedHit, plan.SharedRead)
			}
			t.Logf("readiness sample=%d params=none server_ms=%g client_explain=%s shared_hit=%d shared_read=%d", sample+1, plans[0].Execution, elapsed, plan.SharedHit, plan.SharedRead)
		}
		var engine, columns, indexes string
		var volume int
		var indexBytes int64
		if err := conn.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY ordinal_position) FROM information_schema.columns WHERE table_schema='identity_password' AND table_name='replacements'),
 (SELECT string_agg(indexdef,'; ' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity_password' AND tablename='replacements'),
 (SELECT count(*) FROM identity_password.replacements),pg_relation_size('identity_password.replacements_user_anonymize_reset_completion_origins')`).Scan(&engine, &columns, &indexes, &volume, &indexBytes); err != nil || volume != 16384 || indexBytes <= 0 {
			t.Fatal("record representative database/index context", err)
		}
		t.Logf("engine=%s columns=%s indexes=%s native_rows=%d index_bytes=%d isolated_index_build=%s; dense_target=4096 EMAIL reset completions+4096 changes; dense_siblings=4096; sparse_tenant=4096 EMAIL reset completions with 2 distant target matches", engine, columns, indexes, volume, indexBytes, buildDuration)
		for _, test := range cases {
			t.Run(test.name, func(t *testing.T) { measure(t, test, true) })
		}
		t.Log("New query incremental cost with/without dedicated index, unforced normal planner, native driver bindings, one discarded warmup and three warm samples each. Setup/index-build cost excluded; no concurrent workload, cold-cache, production-throughput, commit, full consumer admission or output-erasure latency claim. Partial index adds one entry per EMAIL reset completion, none per change; immutable replacement keys add no material-update/HOT dependency. Index build storage/WAL/maintenance cost beyond this isolated corpus remains deployment sizing input.")
	})
}

type passwordResetCompletionOriginQueryPlan struct {
	NodeType    string                                   `json:"Node Type"`
	IndexName   string                                   `json:"Index Name"`
	IndexCond   string                                   `json:"Index Cond"`
	ActualRows  float64                                  `json:"Actual Rows"`
	RowsRemoved float64                                  `json:"Rows Removed by Filter"`
	SharedHit   int                                      `json:"Shared Hit Blocks"`
	SharedRead  int                                      `json:"Shared Read Blocks"`
	Plans       []passwordResetCompletionOriginQueryPlan `json:"Plans"`
}

func (p passwordResetCompletionOriginQueryPlan) exactSeek() bool {
	if p.NodeType == "Sort" || p.NodeType == "Seq Scan" || p.RowsRemoved != 0 {
		return false
	}
	if p.IndexName == "replacements_user_anonymize_reset_completion_origins" {
		return strings.Contains(p.IndexCond, "tenant_id") && strings.Contains(p.IndexCond, "user_id") && strings.Contains(p.IndexCond, "command_id >")
	}
	for _, child := range p.Plans {
		if child.exactSeek() {
			return true
		}
	}
	return false
}
