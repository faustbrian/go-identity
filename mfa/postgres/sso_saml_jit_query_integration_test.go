//go:build integration

package mfapostgres

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

// This measures only the owned single-row INSERT in a populated disposable
// native schema. Raw SQL fixture rows are not callback admission or JIT proof;
// the registered native test separately exercises the actual kernel receipt.
func TestSSOSAMLJITFactorInsertPlanPostgres(t *testing.T) {
	source := SSOSAMLJITFactorMigrationSource{Base: ssoSAMLJITFactorBase(), Version: 8, ValidationVersion: 9, IndexVersion: 10}
	f := newSSOOIDCJITFactorMigrationFixture(t, source)
	const population = `WITH input AS (
 SELECT n,CASE WHEN n<=4500 THEN 'tenant-a' ELSE 'tenant-sparse' END AS tenant,
 CASE WHEN n%10=0 THEN 'identity.sso.oidc-callback' WHEN n%10=1 THEN 'identity.sso.oauth-callback' WHEN n%10=2 THEN 'identity.sso.saml-acs' ELSE 'identity.password.signup' END AS purpose,
 decode('55'||lpad(to_hex(n),30,'0'),'hex') AS command
 FROM generate_series(1,5000) AS n
), users AS (
 INSERT INTO identity.users(tenant_id,user_id,status,version) SELECT tenant,'factor-pop-'||n,'active',1 FROM input
), claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT command,tenant,purpose,decode(repeat('01',32),'hex'),1,decode('01','hex') FROM input
), commands AS (
 INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT command,tenant,purpose FROM input
)
INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose,sso_oidc_initialized_purpose,sso_oauth2_initialized_purpose,sso_saml_initialized_purpose)
SELECT tenant,'factor-pop-'||n,1,0,command,
 CASE WHEN n%10 NOT IN(0,1,2) THEN purpose END,
 CASE WHEN n%10=0 THEN purpose END,
 CASE WHEN n%10=1 THEN purpose END,
 CASE WHEN n%10=2 THEN purpose END FROM input;`
	if _, err := f.pool.Raw().Exec(f.ctx, population); err != nil {
		t.Fatal("bounded populated native schema", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `ANALYZE identity.users; ANALYZE identity.commands; ANALYZE identity_mfa.factor_authorities`); err != nil {
		t.Fatal(err)
	}
	var engine string
	var count, legacy, oidc, oauth, saml int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT current_setting('server_version'),count(*),count(initialized_purpose),count(sso_oidc_initialized_purpose),count(sso_oauth2_initialized_purpose),count(sso_saml_initialized_purpose) FROM identity_mfa.factor_authorities`).Scan(&engine, &count, &legacy, &oidc, &oauth, &saml); err != nil || count != 5000 || legacy != 3500 || oidc != 500 || oauth != 500 || saml != 500 {
		t.Fatal("unexpected measurement population", count, legacy, oidc, oauth, saml, err)
	}
	t.Logf("engine=%s factor rows=%d legacy=%d oidc=%d oauth2=%d saml=%d; tenant distribution4500/500; no concurrent writers; synthetic four-protocol mix exercises retained writer constraints/indexes, not a production distribution; no production latency claim; warm repeated measurements", engine, count, legacy, oidc, oauth, saml)
	indexes, err := f.pool.Raw().Query(f.ctx, `SELECT indexrelid::regclass::text,indisvalid AND indisready,pg_get_indexdef(indexrelid) FROM pg_index WHERE indrelid='identity_mfa.factor_authorities'::regclass ORDER BY indexrelid::regclass::text`)
	if err != nil {
		t.Fatal(err)
	}
	for indexes.Next() {
		var name, definition string
		var valid bool
		if err := indexes.Scan(&name, &valid, &definition); err != nil || !valid {
			indexes.Close()
			t.Fatal("measurement requires usable indexes", err)
		}
		t.Logf("%s: %s", name, definition)
	}
	if err := indexes.Err(); err != nil {
		indexes.Close()
		t.Fatal(err)
	}
	indexes.Close()
	const previous = ssoOAuth2JITFactorInsertSQL
	for _, tenant := range []string{"tenant-a", "tenant-sparse"} {
		for _, selected := range []struct{ name, purpose, sql string }{
			{"existing-oauth2", "identity.sso.oauth-callback", previous},
			{"new-saml", "identity.sso.saml-acs", ssoSAMLJITFactorInsertSQL},
		} {
			f.sequence++
			user := fmt.Sprintf("measurement-%d", f.sequence)
			command := make([]byte, 16)
			command[0], command[15] = 0x4a, f.sequence
			if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, tenant, user); err != nil {
				t.Fatal(err)
			}
			if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,$3,decode(repeat('01',32),'hex'),1,decode('01','hex'))`, command, tenant, selected.purpose); err != nil {
				t.Fatal(err)
			}
			if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,$2,$3)`, command, tenant, selected.purpose); err != nil {
				t.Fatal(err)
			}
			bindings := []any{tenant, user, command, selected.purpose}
			t.Logf("%s/%s SQL=%s bindings=(tenant=%q,user=%q,command_hex=%x,purpose=%q); types=(%T,%T,%T[%d],%T)", selected.name, tenant, selected.sql, tenant, user, command, selected.purpose, bindings[0], bindings[1], bindings[2], len(command), bindings[3])
			var server, client []float64
			for sample := 0; sample < 10; sample++ {
				tx, err := f.pool.Raw().Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				started := time.Now()
				var wire []byte
				err = tx.QueryRow(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+selected.sql, bindings...).Scan(&wire)
				client = append(client, float64(time.Since(started).Microseconds())/1000)
				if err != nil {
					_ = tx.Rollback(f.ctx)
					t.Fatal("actual typed single-row INSERT", err)
				}
				var plan []struct {
					Execution float64 `json:"Execution Time"`
					Plan      struct {
						Type      string `json:"Node Type"`
						Operation string `json:"Operation"`
					} `json:"Plan"`
				}
				if err := json.Unmarshal(wire, &plan); err != nil || len(plan) != 1 || plan[0].Plan.Type != "ModifyTable" || plan[0].Plan.Operation != "Insert" {
					_ = tx.Rollback(f.ctx)
					t.Fatal("single-row insertion plan unavailable", err)
				}
				server = append(server, plan[0].Execution)
				if sample == 0 {
					t.Logf("%s/%s first native plan=%s", selected.name, tenant, wire)
				}
				if err := tx.Rollback(f.ctx); err != nil {
					t.Fatal(err)
				}
			}
			t.Logf("%s/%s server_ms=%v client_ms=%v (EXPLAIN-instrumented; transaction begin/rollback excluded)", selected.name, tenant, server, client)
		}
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity_mfa.factor_authorities`).Scan(&count); err != nil || count != 5000 {
		t.Fatal("measurement did not roll back every factor write", count, err)
	}
}
