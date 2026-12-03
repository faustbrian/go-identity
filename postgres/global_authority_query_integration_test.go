//go:build integration

package postgres

import (
	"encoding/base64"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestGlobalAuthorityWritePlansAtScale(t *testing.T) {
	ctx, pool, _ := newAccountAuthorityStore(t)
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, directoryAuthoritySchemaSQL+globalAuthorityCascadeSQL); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	contracts := map[string]StatusConsumerContract{}
	for _, id := range GlobalAuthorityAdvanceConsumers() {
		contracts[id] = StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}}
	}
	snapshot, err := freezeGlobalAuthorityConsumers(contracts)
	if err != nil {
		t.Fatal(err)
	}
	const history = `INSERT INTO identity.global_authorities(authority_id,version)
SELECT 'deployment-'||n,CASE WHEN n=1 THEN 9223372036854775808 ELSE 50 END FROM generate_series(1,8000) n;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
SELECT decode(lpad(to_hex(n),32,'0'),'hex'),'control-plane','identity.authority.global-advance',decode(repeat('01',32),'hex'),1,decode('a0','hex') FROM generate_series(1,1201) n;
INSERT INTO identity.commands(tenant_id,purpose,command_id) SELECT tenant_id,purpose,command_id FROM identity.identity_command_id_claims;
INSERT INTO identity.global_authority_cascades(cascade_id,authority_id,before_version,after_version,generation,manifest_version,event_type,event_id,state,partition_id,operation,command_key,requested_at)
SELECT lpad(n::text,22,'A'),'deployment-'||(2+(n%40)),1+floor(n/40),2+floor(n/40),1,'identity-lifecycle-consumers-v1','authority.global_logged_out.v1','prior-'||n,'pending','control-plane','identity.authority.global-advance',decode(lpad(to_hex(n),32,'0'),'hex'),clock_timestamp() FROM generate_series(1,1200) n;
ANALYZE identity.global_authorities; ANALYZE identity.commands; ANALYZE identity.global_authority_cascades;`
	if _, err := pool.Raw().Exec(ctx, history); err != nil {
		t.Fatal("seed deployment and command history", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.global_authority_consumers(cascade_id,consumer_id,contract_version,contract_fingerprint,state)
SELECT a.cascade_id,c.consumer_id,c.contract_version,decode(c.contract_fingerprint,'hex'),'pending'
FROM identity.global_authority_cascades a CROSS JOIN jsonb_to_recordset($1::text::jsonb) AS c(consumer_id text,contract_version bigint,contract_fingerprint text)`, snapshot); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `ANALYZE identity.global_authority_consumers`); err != nil {
		t.Fatal(err)
	}
	commandKey := make([]byte, 16)
	commandKey[14], commandKey[15] = 4, 177 // 1201; the only reserved command without effects
	cascade := base64.RawURLEncoding.EncodeToString(commandKey)
	stamp := time.Now().UTC().Truncate(time.Microsecond)
	cases := []struct {
		name, stmt, planContains string
		args                     []any
		count                    int64
	}{
		{"exact uint64 CAS", advanceGlobalAuthoritySQL, "global_authorities_pkey", []any{"deployment-1", "9223372036854775808"}, 1},
		{"stale epoch", advanceGlobalAuthoritySQL, "global_authorities_pkey", []any{"deployment-1", "9223372036854775809"}, 0},
		{"missing deployment", advanceGlobalAuthoritySQL, "global_authorities_pkey", []any{"missing-deployment", "1"}, 0},
		{"admit 28 pending consumers", insertGlobalAuthorityCascadeSQL, "Function Scan on jsonb_to_recordset", []any{cascade, "deployment-1", "9223372036854775808", "9223372036854775809", globalAuthorityLogoutEvent, "candidate-event", "control-plane", identity.GlobalAuthorityAdvanceOperation, commandKey, stamp, snapshot}, 28},
	}
	var server string
	if err := pool.Raw().QueryRow(ctx, `SELECT current_setting('server_version')`).Scan(&server); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL %s; 8000 deployments, 1201 journal keys, 1200 admissions and 33600 consumer rows; local synthetic warm data without production traffic", server)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='500ms'; SAVEPOINT sample`); err != nil {
				t.Fatal(err)
			}
			params, err := workParameters(c.stmt, c.args)
			if err != nil {
				t.Fatal(err)
			}
			codecs := pgtype.NewMap()
			values, oids, formats, err := encodeWorkParameters(codecs, params)
			if err != nil {
				t.Fatal(err)
			}
			conn := tx.Conn().PgConn()
			rows := pgx.RowsFromResultReader(codecs, conn.ExecParams(ctx, "EXPLAIN (ANALYZE, BUFFERS) "+c.stmt, values, oids, formats, nil))
			var plan []string
			for rows.Next() {
				var line string
				if err := rows.Scan(&line); err != nil {
					rows.Close()
					t.Fatal(err)
				}
				plan = append(plan, line)
			}
			if rows.Err() != nil || !strings.Contains(strings.Join(plan, "\n"), c.planContains) {
				t.Fatalf("expected bounded plan: %v\n%s", rows.Err(), strings.Join(plan, "\n"))
			}
			if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT sample`); err != nil {
				t.Fatal(err)
			}
			var timings []time.Duration
			for range 12 {
				start := time.Now()
				tag, err := conn.ExecParams(ctx, c.stmt, values, oids, formats, nil).Close()
				timings = append(timings, time.Since(start))
				if err != nil || tag.RowsAffected() != c.count {
					t.Fatalf("actual work rows=%d, wanted %d: %v", tag.RowsAffected(), c.count, err)
				}
				if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT sample`); err != nil {
					t.Fatal(err)
				}
			}
			slices.Sort(timings)
			t.Logf("Work binding OIDs=%v; 12 warm executions affected %d rows each; min/median/max=%s/%s/%s; %s", oids, c.count, timings[0], timings[len(timings)/2], timings[len(timings)-1], strings.Join(plan, "\n"))
		})
	}
}
