//go:build integration && queryperformance

package postgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestOneTapPreAuthRetirementQueryIsOriginalPointCAS(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	for _, source := range []migrations.Source{PreAuthMigrationSource{Schema: "session_store", Version: 25}, PreAuthIssueMigrationSource{Schema: "session_store", Version: 26}, OneTapStartPreAuthMigrationSource{Schema: "session_store", Version: 27, ValidationVersion: 28}} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal(err)
			}
		}
	}
	connection, err := pool.Raw().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Release()
	db := connection.Conn()
	body := bytes.Repeat([]byte{1}, 2048)
	digest, evidence := sha256.Sum256(body), [32]byte{37}
	if _, err := db.Exec(ctx, `CREATE TEMP TABLE onetap_retirement_seed AS SELECT n,
 CASE WHEN n<=18000 THEN 'onetap-hot' ELSE 'onetap-cold-'||(n%20)::text END tenant,
 decode(lpad(to_hex(n),32,'0'),'hex') command,lpad(n::text,21,'0')||'A' flow FROM generate_series(1,20000) n;
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT command,tenant,'identity.oauth.onetap-start',decode(repeat('01',32),'hex'),1,decode('a0','hex') FROM onetap_retirement_seed;
 INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT command,tenant,'identity.oauth.onetap-start' FROM onetap_retirement_seed;`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO session_store.preauth_transactions(tenant_id,flow_id,record,issued_at,expires_at,digest_version,digest,issued_version,version,state,command_id,fingerprint,generation)
 SELECT tenant,flow,$1,'2026-01-01T00:00:00.000000000Z','2026-01-01T00:05:00.000000000Z',1,sha256(convert_to(flow,'UTF8')),1,
 CASE WHEN n%3=1 THEN 1 WHEN n%3=2 THEN 2 ELSE 3 END,
 CASE WHEN n%3=1 THEN 'issued' WHEN n%3=2 THEN 'reserved' ELSE 'consumed' END,
 CASE WHEN n%3<>1 THEN command END,CASE WHEN n%3<>1 THEN $2::bytea END,CASE WHEN n%3<>1 THEN 1 END
 FROM onetap_retirement_seed`, body, evidence[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO session_store.preauth_issuances(tenant_id,command_id,purpose,flow_id,record_digest,binding_digest)
 SELECT tenant,command,'identity.oauth.onetap-start',flow,$1,$2 FROM onetap_retirement_seed`, digest[:], evidence[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `ANALYZE session_store.preauth_transactions; ANALYZE session_store.preauth_issuances`); err != nil {
		t.Fatal(err)
	}
	var engine string
	var total, dense int
	if err := db.QueryRow(ctx, `SELECT version(),(SELECT count(*) FROM session_store.preauth_transactions),(SELECT count(*) FROM session_store.preauth_transactions WHERE tenant_id='onetap-hot')`).Scan(&engine, &total, &dense); err != nil || total != 20000 || dense != 18000 {
		t.Fatal("representative native corpus differs", total, dense, err)
	}
	t.Logf("engine=%s; native DDL, 20k flows+issuances, 18k hot tenant,20 sparse tenants of100,2KiB records,expired original deadlines; isolated warm serial connection; planner data is not authentication proof", engine)
	for _, table := range []string{"preauth_transactions", "preauth_issuances"} {
		rows, err := db.Query(ctx, `SELECT column_name||'='||udt_schema||'.'||udt_name AS metadata FROM information_schema.columns WHERE table_schema='session_store' AND table_name=$1
 UNION ALL SELECT indexdef FROM pg_indexes WHERE schemaname='session_store' AND tablename=$1 ORDER BY metadata`, table)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var definition string
			if err := rows.Scan(&definition); err != nil {
				t.Fatal(err)
			}
			t.Log(definition)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
	}
	statement := oneTapPreAuthRetirementSQL(`"session_store"`)
	t.Logf("actual SQL=%s; Work binary bindings string/text25, string/text25, []byte/bytea17, string/text25, []byte/bytea17,[]byte/bytea17,[]byte/bytea17,[]byte/bytea17,[]byte/bytea17,string/text25; numeric casts explicit; one incremental CAS per cleanup", statement)
	command := func(n uint64) []byte { id := make([]byte, 16); binary.BigEndian.PutUint64(id[8:], n); return id }
	for _, test := range []struct {
		name, tenant string
		ordinal      uint64
		changed      bool
		want         int64
	}{
		{"issued", "onetap-hot", 1, false, 1}, {"reserved", "onetap-hot", 2, false, 1}, {"sparse", "onetap-cold-1", 18001, false, 1},
		{"absent", "onetap-hot", 30001, false, 0}, {"terminal", "onetap-hot", 3, false, 0}, {"foreign-commitment", "onetap-hot", 1, true, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			boundEvidence := evidence
			if test.changed {
				boundEvidence[0]++
			}
			args := []any{test.tenant, fmt.Sprintf("%021dA", test.ordinal), body, "1", command(test.ordinal), digest[:], boundEvidence[:], command(40001), evidence[:], "3"}
			tx, err := db.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			var samples []time.Duration
			for sample := range 13 {
				if _, err := tx.Exec(ctx, `SAVEPOINT sample`); err != nil {
					t.Fatal(err)
				}
				started := time.Now()
				rows, err := accountSetWorkPlanQuery(ctx, tx, statement, args...)
				if err != nil {
					t.Fatal(err)
				}
				for rows.Next() {
				}
				rows.Close()
				elapsed := time.Since(started)
				if rows.Err() != nil || rows.CommandTag().RowsAffected() != test.want {
					t.Fatal("exact native CAS result differs", rows.Err())
				}
				if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT sample; RELEASE SAVEPOINT sample`); err != nil {
					t.Fatal(err)
				}
				if sample > 0 {
					samples = append(samples, elapsed)
				}
			}
			rows, err := accountSetWorkPlanQuery(ctx, tx, "EXPLAIN(ANALYZE,BUFFERS,WAL,FORMAT JSON) "+statement, args...)
			if err != nil {
				t.Fatal(err)
			}
			var raw []byte
			if !rows.Next() {
				t.Fatal("missing point CAS plan")
			}
			if err := rows.Scan(&raw); err != nil {
				t.Fatal(err)
			}
			rows.Close()
			if rows.Err() != nil {
				t.Fatal(rows.Err())
			}
			var plans []struct{ Plan adminRevokePairQueryPlan }
			if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
				t.Fatal("invalid plan", err)
			}
			var inspect func(adminRevokePairQueryPlan)
			inspect = func(p adminRevokePairQueryPlan) {
				if (p.Relation == "preauth_transactions" || p.Relation == "preauth_issuances") && strings.Contains(p.NodeType, "Scan") {
					point := p.Index != "" && strings.Contains(p.IndexCondition, "tenant_id") && (strings.Contains(p.IndexCondition, "flow_id") || strings.Contains(p.IndexCondition, "command_id"))
					if !point || (p.ActualRows+p.RemovedFilter+p.RemovedRecheck)*p.ActualLoops > 1 {
						t.Fatal("retirement CAS lost existing exact-key bound", string(raw))
					}
				}
				for _, child := range p.Plans {
					inspect(child)
				}
			}
			inspect(plans[0].Plan)
			slices.Sort(samples)
			t.Logf("rows=%d,warm12 median=%s min=%s max=%s; one native statement/client roundtrip; no setup/acquisition/savepoint/rollback/commit; normal planner no knobs; no production/concurrency claim\n%s", test.want, samples[6], samples[0], samples[11], raw)
		})
	}
}
