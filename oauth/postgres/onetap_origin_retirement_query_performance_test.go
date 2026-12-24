//go:build integration && queryperformance

package postgres

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestOneTapOriginRetirementExpiredErasureStaysPointBounded(t *testing.T) {
	ctx, pool, config, _ := oneTapStartIntegrationFixture(t)
	connection, err := pool.Raw().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Release()
	db := connection.Conn()
	body := make([]byte, 2048)
	for offset := 0; offset < len(body); offset += sha256.Size {
		part := sha256.Sum256([]byte(fmt.Sprintf("onetap-retirement-query:%d", offset)))
		copy(body[offset:], part[:])
	}
	digest := sha256.Sum256(body)
	issued := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	expires := issued.Add(5 * time.Minute)
	if _, err := db.Exec(ctx, `CREATE TEMP TABLE onetap_retirement_seed AS SELECT n,
 CASE WHEN n<=18000 THEN $1::text ELSE 'onetap-cold-'||(n%20)::text END tenant,
 decode(md5('onetap-retirement-command:'||n::text),'hex') command,decode(md5('onetap-retirement-flow:'||n::text),'hex') flow
 FROM generate_series(1,20000) n`, string(config.TenantID)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT command,tenant,'identity.oauth.onetap-start',decode(repeat('01',32),'hex'),1,decode('a0','hex') FROM onetap_retirement_seed;
 INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT command,tenant,'identity.oauth.onetap-start' FROM onetap_retirement_seed`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO `+rpQuotedSchema(config.Schema)+`.onetap_callback_grants(tenant_id,flow_id,origin_command_id,origin_operation,issued_at,expires_at,proof_ciphertext)
 SELECT tenant,flow,command,'identity.oauth.onetap-start',$1,$2,$3 FROM onetap_retirement_seed`, issued, expires, body); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `ANALYZE `+rpQuotedSchema(config.Schema)+`.onetap_callback_grants`); err != nil {
		t.Fatal(err)
	}
	var engine string
	var total, dense int
	if err := db.QueryRow(ctx, `SELECT version(),count(*),count(*) FILTER(WHERE tenant_id=$1) FROM `+rpQuotedSchema(config.Schema)+`.onetap_callback_grants`, string(config.TenantID)).Scan(&engine, &total, &dense); err != nil || total != 20000 || dense != 18000 {
		t.Fatal("representative native corpus differs", total, dense, err)
	}
	t.Logf("engine=%s; native DDL,20k rows,18k hot tenant,20 sparse tenants of100,2KiB sealed-body-shaped payloads,expired original deadlines; isolated warm serial connection; planner data is not credential proof", engine)
	rows, err := db.Query(ctx, `SELECT column_name||'='||udt_schema||'.'||udt_name AS metadata FROM information_schema.columns WHERE table_schema=$1 AND table_name='onetap_callback_grants'
 UNION ALL SELECT indexdef FROM pg_indexes WHERE schemaname=$1 AND tablename='onetap_callback_grants' ORDER BY metadata`, config.Schema)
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
	statement := oneTapRetirementEraseSQL(config.Schema)
	t.Logf("actual SQL=%s; Work binary string/text25,[]byte/bytea17,[]byte/bytea17,string/text25,time.Time/timestamptz1184,time.Time/timestamptz1184,[]byte/bytea17,time.Time/timestamptz1184; one added terminal erasure; no renewed deadline or callback-expiry bypass", statement)
	flow := func(n int) []byte { id := md5.Sum([]byte(fmt.Sprintf("onetap-retirement-flow:%d", n))); return id[:] }
	command := func(n int) []byte {
		id := md5.Sum([]byte(fmt.Sprintf("onetap-retirement-command:%d", n)))
		return id[:]
	}
	for _, test := range []struct {
		name, tenant    string
		n               int
		erased, changed bool
		want            int64
	}{
		{"expired-hot", string(config.TenantID), 1, false, false, 1}, {"expired-sparse", "onetap-cold-1", 18001, false, false, 1},
		{"absent", string(config.TenantID), 30001, false, false, 0}, {"already-erased", string(config.TenantID), 2, true, false, 0}, {"changed-body", string(config.TenantID), 1, false, true, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			tx, err := db.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				if err := tx.Rollback(cleanup); err != nil {
					t.Error(err)
				}
			}()
			if test.erased {
				if _, err := tx.Exec(ctx, `UPDATE `+rpQuotedSchema(config.Schema)+`.onetap_callback_grants SET proof_ciphertext=NULL,erased_at=clock_timestamp() WHERE tenant_id=$1 AND flow_id=$2`, test.tenant, flow(test.n)); err != nil {
					t.Fatal(err)
				}
			}
			selectedDigest := digest
			if test.changed {
				selectedDigest[0]++
			}
			// The erasure instant is the judged database time; the fixture issues
			// before it, so it never needs the stamp-lead allowance.
			args := []any{test.tenant, flow(test.n), command(test.n), oneTapStartOperationID, issued, expires, selectedDigest[:], time.Now().UTC()}
			var samples []time.Duration
			for sample := range 13 {
				if _, err := tx.Exec(ctx, `SAVEPOINT sample`); err != nil {
					t.Fatal(err)
				}
				started := time.Now()
				rows := proxyRetirementNativeRows(t, ctx, tx, statement, args)
				for rows.Next() {
				}
				rows.Close()
				elapsed := time.Since(started)
				if rows.Err() != nil || rows.CommandTag().RowsAffected() != test.want {
					t.Fatal("expired-safe erasure result differs", rows.Err())
				}
				if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT sample; RELEASE SAVEPOINT sample`); err != nil {
					t.Fatal(err)
				}
				if sample > 0 {
					samples = append(samples, elapsed)
				}
			}
			rows := proxyRetirementNativeRows(t, ctx, tx, "EXPLAIN(ANALYZE,BUFFERS,WAL,FORMAT JSON) "+statement, args)
			var raw []byte
			if !rows.Next() {
				t.Fatal("missing point erasure plan")
			}
			if err := rows.Scan(&raw); err != nil {
				t.Fatal(err)
			}
			rows.Close()
			if rows.Err() != nil {
				t.Fatal(rows.Err())
			}
			var plans []oneTapCustodyQueryPlan
			if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
				t.Fatal("invalid plan", err)
			}
			// The UPDATE's ModifyTable names the relation too; bound its scan.
			var index *oneTapCustodyPlanNode
			for _, child := range plans[0].Plan.Plans {
				if index = oneTapCustodyPointIndex(t, child); index != nil {
					break
				}
			}
			if index == nil || index.Loops != 1 || index.Rows+index.Filtered > 1 || !strings.Contains(index.IndexCond, "tenant_id") || !strings.Contains(index.IndexCond, "flow_id") {
				t.Fatal("retirement erasure lost complete tenant/flow point bound", string(raw))
			}
			slices.Sort(samples)
			t.Logf("rows=%d,warm12 median=%s min=%s max=%s; one exact Work statement/client roundtrip; setup/acquisition/savepoint/rollback/commit excluded; normal planner no knobs; body hash bounded65536B/one row; no production/concurrency claim\n%s", test.want, samples[6], samples[0], samples[11], raw)
		})
	}
}
