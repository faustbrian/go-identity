//go:build integration && queryperformance

package postgres

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// Measure the new provenance read, not whole password-set latency or production
// contention. Seeded rows preserve real types/indexes but are not native proofs.
func TestReauthenticationFirstPasswordOriginQueryRemainsPointBounded(t *testing.T) {
	f := firstPasswordOriginFixture(t)
	started, err := f.service.Start(f.ctx, f.startRequest(t, "first-password-origin-query"))
	if err != nil {
		t.Fatal(err)
	}
	callback := f.callback(t, started, "fresh")
	defer callback.Input.Destroy()
	result, err := f.service.Callback(f.ctx, callback)
	if err != nil {
		t.Fatal(err)
	}
	db := f.pool.Raw()
	for _, statement := range []string{
		`CREATE TABLE onetap_oauth.origin_read_query_seed AS SELECT n,
 CASE WHEN n<=24000 THEN $1::text ELSE 'origin-sparse-'||((n-24001)/100)::text END tenant,
 decode(md5('origin-read-command:'||n::text),'hex') command,
 decode(md5('origin-read-state-a:'||n::text)||md5('origin-read-state-b:'||n::text),'hex') digest
 FROM generate_series(1,30000) n`,
		`INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT DISTINCT tenant,$2,'active',1 FROM onetap_oauth.origin_read_query_seed WHERE tenant<>$1`,
		`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT command,tenant,'identity.oauth.reauthentication-start',digest,1,decode('01','hex') FROM onetap_oauth.origin_read_query_seed`,
		`INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT command,tenant,'identity.oauth.reauthentication-start' FROM onetap_oauth.origin_read_query_seed`,
		`INSERT INTO onetap_oauth.transactions(tenant_id,transaction_id,origin_command_id,operation,user_id,session_id,session_version,
 provider_id,configuration_version,issuer,client_id,redirect_uri,response_mode,state_key_version,state_digest,
 pkce_key_version,pkce_commitment,binding_ciphertext,issued_at,expires_at,version,secrets_erased_at)
 SELECT seed.tenant,rtrim(translate(encode(seed.command,'base64'),'+/','-_'),'='),seed.command,
 'identity.oauth.reauthentication-start',original.user_id,original.session_id,original.session_version,
 original.provider_id,original.configuration_version,original.issuer,original.client_id,original.redirect_uri,'query',
 original.state_key_version,seed.digest,original.pkce_key_version,original.pkce_commitment,
 original.binding_ciphertext,original.issued_at,original.expires_at,2,original.secrets_erased_at
 FROM onetap_oauth.origin_read_query_seed seed CROSS JOIN onetap_oauth.transactions original
 WHERE original.tenant_id=$1 AND original.transaction_id=$2`,
		`ANALYZE onetap_oauth.transactions`,
	} {
		var args []any
		switch {
		case strings.Contains(statement, "generate_series"):
			args = []any{string(f.source.TenantID)}
		case strings.Contains(statement, "INSERT INTO identity.users"):
			args = []any{string(f.source.TenantID), string(f.source.UserID)}
		case strings.Contains(statement, "CROSS JOIN"):
			args = []any{string(f.source.TenantID), started.TransactionID}
		}
		if _, err := db.Exec(f.ctx, statement, args...); err != nil {
			t.Fatal("seed representative original RP history", err)
		}
	}
	var engine string
	var rows, dense, sparse int
	if err := db.QueryRow(f.ctx, `SELECT version()`).Scan(&engine); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(f.ctx, `SELECT count(*),count(*) FILTER(WHERE tenant_id=$1),count(DISTINCT tenant_id) FROM onetap_oauth.transactions WHERE operation='identity.oauth.reauthentication-start'`, string(f.source.TenantID)).Scan(&rows, &dense, &sparse); err != nil || rows != 30001 || dense != 24001 || sparse != 61 {
		t.Fatal("RP volume and skew differ", rows, dense, sparse, err)
	}
	t.Logf("engine=%s; retained reauthentication rows=%d dense=%d sparse tenants=60 each=100; default planner, warm sequential samples, no competing load; not production scale/cold-cache/contention evidence", engine, rows, dense)
	for _, statement := range []string{
		`SELECT column_name||'='||udt_schema||'.'||udt_name FROM information_schema.columns WHERE table_schema='onetap_oauth' AND table_name='transactions' ORDER BY ordinal_position`,
		`SELECT indexdef FROM pg_indexes WHERE schemaname='onetap_oauth' AND tablename='transactions' ORDER BY indexname`,
	} {
		metadata, err := db.Query(f.ctx, statement)
		if err != nil {
			t.Fatal(err)
		}
		for metadata.Next() {
			var value string
			if err := metadata.Scan(&value); err != nil {
				metadata.Close()
				t.Fatal(err)
			}
			t.Log(value)
		}
		metadata.Close()
		if err := metadata.Err(); err != nil {
			t.Fatal(err)
		}
	}
	tx := firstPasswordOriginBegin(t, f)
	trace := &firstPasswordOriginQueryTrace{oauthConsumptionSQLWork: oauthConsumptionSQLWork{tx}}
	for range 2 {
		if _, err := f.service.loadFirstPasswordOrigin(f.ctx, trace, f.source.TenantID, f.source.UserID, started.TransactionID, result.CommandID); err != nil {
			t.Fatal("measure actual native origin loader", err)
		}
	}
	if trace.calls != 2 || len(trace.args) != 4 {
		t.Fatal("origin read amplified its one exact transaction query")
	}
	var bindings []string
	for i, arg := range trace.args {
		bindings = append(bindings, fmt.Sprintf("$%d=%T", i+1, arg))
	}
	t.Logf("native SQL=%s; native bindings=%s", trace.statement, strings.Join(bindings, ", "))
	var sparseCommand []byte
	if err := tx.QueryRow(f.ctx, `SELECT command FROM onetap_oauth.origin_read_query_seed WHERE n=24001`).Scan(&sparseCommand); err != nil {
		t.Fatal(err)
	}
	for _, selection := range []struct {
		name, tenant, origin, user string
		want                       int
	}{
		{"dense-hit", string(f.source.TenantID), started.TransactionID, string(f.source.UserID), 1},
		{"sparse-hit", "origin-sparse-0", base64.RawURLEncoding.EncodeToString(sparseCommand), string(f.source.UserID), 1},
		{"dense-miss", string(f.source.TenantID), "missing", string(f.source.UserID), 0},
		{"sparse-miss", "origin-sparse-0", "missing", string(f.source.UserID), 0},
		{"foreign-user", string(f.source.TenantID), started.TransactionID, "foreign-user", 0},
		{"foreign-tenant", "missing", started.TransactionID, string(f.source.UserID), 0},
	} {
		t.Run(selection.name, func(t *testing.T) {
			args := slices.Clone(trace.args)
			args[0], args[1], args[2] = selection.tenant, selection.origin, selection.user
			var raw []byte
			if err := tx.QueryRow(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+trace.statement, args...).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var plans []struct{ Plan firstPasswordOriginQueryPlan }
			if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 || plans[0].Plan.Rows != float64(selection.want) || !firstPasswordOriginPointPlan(plans[0].Plan, selection.name == "foreign-tenant") {
				t.Fatalf("origin read exceeded exact primary-key work: %v\n%s", err, raw)
			}
			t.Logf("default-planner instrumented execution=%s", raw)
			var samples []time.Duration
			for sample := range 14 {
				began := time.Now()
				rows, err := tx.Query(f.ctx, trace.statement, args...)
				if err != nil {
					t.Fatal(err)
				}
				returned := 0
				for rows.Next() {
					returned++
				}
				rows.Close()
				if err := rows.Err(); err != nil || returned != selection.want {
					t.Fatal("origin read changed result cardinality", returned, err)
				}
				if sample >= 2 {
					samples = append(samples, time.Since(began))
				}
			}
			slices.Sort(samples)
			t.Logf("new query, no predecessor; warm full-transfer 12 samples median=%s range=%s..%s; extra helper cost=one query, no pool acquisition/provider/password-write timing", samples[6], samples[0], samples[11])
		})
	}
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
}

type firstPasswordOriginQueryTrace struct {
	oauthConsumptionSQLWork
	statement string
	args      []any
	calls     int
}

func (w *firstPasswordOriginQueryTrace) Query(ctx context.Context, statement string, args ...any) (oauthReauthenticationConsumptionRows, error) {
	w.statement, w.args = statement, slices.Clone(args)
	w.calls++
	return w.oauthConsumptionSQLWork.Query(ctx, statement, args...)
}

type firstPasswordOriginQueryPlan struct {
	Kind      string                         `json:"Node Type"`
	Relation  string                         `json:"Relation Name"`
	Index     string                         `json:"Index Name"`
	Condition string                         `json:"Index Cond"`
	Rows      float64                        `json:"Actual Rows"`
	Loops     float64                        `json:"Actual Loops"`
	Filtered  float64                        `json:"Rows Removed by Filter"`
	Rechecked float64                        `json:"Rows Removed by Index Recheck"`
	Hit       float64                        `json:"Shared Hit Blocks"`
	Read      float64                        `json:"Shared Read Blocks"`
	Plans     []firstPasswordOriginQueryPlan `json:"Plans"`
}

func firstPasswordOriginPointPlan(p firstPasswordOriginQueryPlan, emptyTenant bool) bool {
	if p.Loops > 1 || p.Rows+p.Filtered+p.Rechecked > 1 || p.Hit+p.Read > 8 {
		return false
	}
	if p.Relation != "" {
		primaryPoint := p.Kind == "Index Scan" && p.Index == "transactions_pkey" && strings.Contains(p.Condition, "transaction_id")
		// PostgreSQL 18.7 used this existing index for an absent tenant: zero
		// examined tuples and three shared buffers, not a scan of its history.
		emptyTenantPoint := emptyTenant && (p.Kind == "Index Scan" || p.Kind == "Index Only Scan") &&
			p.Index == "transactions_tenant_id_state_key_version_state_digest_key" &&
			p.Rows+p.Filtered+p.Rechecked == 0 && p.Hit+p.Read <= 4
		if p.Relation != "transactions" || !strings.Contains(p.Condition, "tenant_id") || (!primaryPoint && !emptyTenantPoint) {
			return false
		}
	}
	for _, child := range p.Plans {
		if !firstPasswordOriginPointPlan(child, emptyTenant) {
			return false
		}
	}
	return true
}
