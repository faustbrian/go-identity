//go:build integration

package passwordpostgres

import (
	"encoding/base64"
	"encoding/json"
	"io/fs"
	"strings"
	"testing"

	issuerpg "github.com/faustbrian/go-capability/postgres/identity"
)

// This uses actual native tables, indexes and typed query bindings. Opaque
// retained origins model discovery, not code validity or reset execution.
func TestEmailOTPResetOriginQueriesPostgres(t *testing.T) {
	ctx, pool, _ := firstPasswordMaterialDatabase(t)
	for _, source := range []fs.FS{issuerpg.Migrations(), issuerpg.EmailOTPResetOriginIndexMigrations()} {
		files, err := fs.ReadDir(source, ".")
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			wire, err := fs.ReadFile(source, file.Name())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Raw().Exec(ctx, strings.Split(string(wire), "-- +migrations Down")[0]); err != nil {
				t.Fatal("published native capability origin storage/index", err)
			}
		}
	}
	material, err := (EmailOTPPasswordResetMigrationSource{Version: 401}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	origins, err := (UserAnonymizeEmailOTPResetCompletionOriginsMigrationSource{Version: 403}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range append(material, origins...) {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal(step.Name(), err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, `WITH corpus AS (
 SELECT n,CASE WHEN n IN (3,4) THEN 'identity.password.reset-complete' ELSE 'identity.otp.password-reset' END AS purpose,
 CASE WHEN n<=4 THEN 'target' ELSE 'sibling-'||n::text END AS subject,
 translate(rtrim(encode(decode('e1'||lpad(to_hex(n),30,'0'),'hex'),'base64'),'='),'+/','-_') AS origin FROM generate_series(1,1004) n)
INSERT INTO public.capability_identity_one_use(tenant_id,purpose,replay_key_version,replay_digest,capability_id,proof_fingerprint,expires_at,max_uses,state,origin_command_id,origin_fingerprint,origin_generation,subject_id,signed_issued_at,signed_not_before,signing_key_id,payload_digest,created_at)
 SELECT 'origin-native',purpose,1,sha256(convert_to('selected-origin-'||n,'UTF8')),'selected-origin-'||n,decode(repeat('02',32),'hex'),date_trunc('second',now())+interval '1 hour',1,'expired',origin,decode(repeat('01',32),'hex'),1,subject,date_trunc('second',now()),date_trunc('second',now()),'fixture-key',decode(repeat('03',32),'hex'),date_trunc('second',now()) FROM corpus;
WITH claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode('e2'||lpad(to_hex(n),30,'0'),'hex'),'origin-native',CASE WHEN n IN (3,4) THEN 'identity.password.reset-complete' ELSE 'identity.otp.password-reset' END,decode(repeat('01',32),'hex'),1,decode('a0','hex') FROM generate_series(1,1004) n RETURNING command_id,tenant_id,purpose)
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 SELECT command_id,tenant_id,purpose,'committed',1,1,command_id,now(),now(),now(),now(),1,'committed',decode('a0','hex'),now() FROM claims;
INSERT INTO identity_password.replacements(tenant_id,command_id,purpose,user_id,credential_id,before_version,after_version,binding_digest)
 SELECT 'origin-native',decode('e2'||lpad(to_hex(n),30,'0'),'hex'),CASE WHEN n IN (3,4) THEN 'identity.password.reset-complete' ELSE 'identity.otp.password-reset' END,
 CASE WHEN n<=4 THEN 'target' ELSE 'sibling-'||n::text END,'password',1,2,decode(repeat('03',32),'hex') FROM generate_series(1,1004) n;
ANALYZE public.capability_identity_one_use;ANALYZE identity_password.replacements;`); err != nil {
		t.Fatal("bounded mixed native origin corpus", err)
	}
	queries := []struct {
		name, sql, ready, index string
		args                    []any
		want                    int
	}{
		{"request", userAnonymizeEmailOTPResetRequestOriginsSQL, userAnonymizeEmailOTPResetRequestOriginsIndexReadySQL, "capability_email_otp_reset_origins", []any{"origin-native", "target", "", int32(3)}, 2},
		{"completion", userAnonymizeEmailOTPResetCompletionOriginsSQL, userAnonymizeEmailOTPResetCompletionOriginsIndexReadySQL, "replacements_user_anonymize_email_otp_reset_origins", []any{"origin-native", "target", []byte{}, int32(3)}, 2},
	}
	for i, original := range queries[:2] {
		missing := original
		missing.name += "/missing"
		missing.args = append([]any(nil), original.args...)
		missing.args[1], missing.want = "missing-subject", 0
		queries = append(queries, missing)
		for ordinal := byte(1); ordinal <= 2; ordinal++ {
			page := original
			page.name += "/after-" + string(rune('0'+ordinal))
			page.args = append([]any(nil), original.args...)
			cursor := make([]byte, 16)
			cursor[0], cursor[15] = byte(0xe1+i), ordinal
			page.args[2] = cursor
			if i == 0 {
				page.args[2] = base64.RawURLEncoding.EncodeToString(cursor)
			}
			page.want = 2 - int(ordinal)
			queries = append(queries, page)
		}
	}
	for _, query := range queries {
		var ready bool
		if err := pool.Raw().QueryRow(ctx, query.ready).Scan(&ready); err != nil || !ready {
			t.Fatal("selected origin index is not ready", query.name, err)
		}
		rows, err := pool.Raw().Query(ctx, query.sql, query.args...)
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		for rows.Next() {
			count++
		}
		rows.Close()
		if rows.Err() != nil || count != query.want {
			t.Fatal("selected origin query included ordinary/sibling custody", query.name, count)
		}
		for sample := range 4 {
			var wire []byte
			if err := pool.Raw().QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+query.sql, query.args...).Scan(&wire); err != nil {
				t.Fatal(err)
			}
			var plans []struct {
				Plan      passwordChangeOriginQueryPlan
				Execution float64 `json:"Execution Time"`
			}
			if json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
				t.Fatal("invalid selected origin query plan")
			}
			found := false
			var inspect func(passwordChangeOriginQueryPlan)
			inspect = func(node passwordChangeOriginQueryPlan) {
				if node.NodeType == "Seq Scan" || node.NodeType == "Sort" || node.RowsRemoved != 0 {
					t.Fatal("selected origin lost bounded indexed seek", query.name)
				}
				if node.IndexName == query.index {
					found = true
					if node.ActualRows > 3 {
						t.Fatal("origin lookup exceeded bounded page")
					}
				}
				for _, child := range node.Plans {
					inspect(child)
				}
			}
			inspect(plans[0].Plan)
			if !found {
				t.Fatal("selected origin index was not used", query.name)
			}
			if sample > 0 {
				t.Logf("selected-origin query=%s sample=%d returned=%d corpus=1004 selected=2 ordinary=2 siblings=1000 Go_bindings=%T,%T,%T,%T server_ms=%g plan=%s", query.name, sample, count, query.args[0], query.args[1], query.args[2], query.args[3], plans[0].Execution, wire)
			}
		}
	}
}
