//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestUserAnonymizeNativeMaterialObservationQueryPlans(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "native material query plans", func(t *testing.T, ctx context.Context, pool *database.Pool, service *SignupService, _ SignupConfig, _ *keyring.Provider, fresh func(string, byte) password.SignupRequest) {
		original, err := service.Signup(ctx, fresh("native-material-query@example.test", 'Q'))
		if err != nil || original.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("create original command custody for the query-only corpus", err)
		}
		material := UserAnonymizeMaterialMigrationSource{Base: MigrationSource{}, AddVersion: 400, ValidateVersion: 401, CutoverVersion: 402}
		signin := UserAnonymizeSigninRecordMigrationSource{Base: MigrationSource{}, AddVersion: 410, ValidateVersion: 411, CutoverVersion: 412}
		reauth := UserAnonymizeReauthenticationRecordMigrationSource{Base: MigrationSource{}, AddVersion: 420, ValidateVersion: 421, CutoverVersion: 422}
		mfa := UserAnonymizeMFAPrimaryRecordMigrationSource{Base: MigrationSource{}, AddVersion: 430, ValidateVersion: 431, CutoverVersion: 432}
		for i, source := range []migrations.Source{material, signin, reauth, mfa,
			UserAnonymizeSigninRecordOriginsMigrationSource{Base: MigrationSource{}, Version: 440},
			UserAnonymizeReauthenticationRecordOriginsMigrationSource{Base: reauth, Version: 441},
			UserAnonymizeMFAPrimaryOriginsMigrationSource{Base: mfa, Version: 442},
		} {
			minimum := migrations.Version(400)
			if i >= 4 {
				minimum = 440
			}
			testPhoneMFAForward(t, ctx, pool, source, minimum)
		}
		probeNativeMaterialResidueQuery(t, ctx, pool, base64Command(t, original.Recovery))
	})
}

// Storage-only rows measure the scalar statement, not authentication, admission
// or the complete observer. The genuine journeys have separate behavioral tests.
func probeNativeMaterialResidueQuery(t *testing.T, ctx context.Context, pool *database.Pool, template []byte) {
	t.Helper()
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(cleanup)
	}()
	if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='5s'; SET LOCAL lock_timeout='1s';
INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT 'native-residue-plan','credential-live-'||n,'active',1 FROM generate_series(1,8192) n;
INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled)
 SELECT tenant_id,user_id,'password',1,'identity/password',1,true FROM identity.users WHERE tenant_id='native-residue-plan';
INSERT INTO identity_password.credentials(tenant_id,user_id,credential_id,version,algorithm,encoded_hash)
 SELECT tenant_id,user_id,credential_id,1,'argon2id','query-corpus-only' FROM identity.credential_references WHERE tenant_id='native-residue-plan';
UPDATE identity_password.credentials SET encoded_hash=NULL,erased_cascade_id='AAAAAAAAAAAAAAAAAAAAAQ',erased_generation=1,
 erased_contract_version=1,erased_contract_fingerprint=decode(repeat('01',32),'hex'),erased_retention_policy_version=1
 WHERE tenant_id='native-residue-plan' AND user_id='credential-live-8192';`); err != nil {
		t.Fatal("populate rollback-owned credential query corpus", err)
	}
	for i, family := range []struct{ table, subject, purpose string }{
		{"signin_records", "signin", "identity.password.signin"},
		{"reauthentication_records", "reauth", "identity.password.verify"},
		{"mfa_primary_records", "mfa", "identity.password.signin"},
	} {
		qualified := pgx.Identifier{"identity_password", family.table}.Sanitize()
		digestColumn, digestValue := "", ""
		if family.table == "mfa_primary_records" {
			digestColumn, digestValue = ",record_digest", ",decode(repeat('01',32),'hex')"
		}
		// Each family has 4096 dense live rows, two sparse live rows among
		// 4094 unrelated subjects, and 4096 disposed rows for a live-index miss.
		if _, err := tx.Exec(ctx, `CREATE TEMP TABLE native_residue_corpus ON COMMIT DROP AS
 SELECT n,decode(lpad(to_hex($1::integer),2,'0')||lpad(to_hex(n),30,'0'),'hex') AS command,
 $2::text||CASE WHEN n<=4096 THEN '-dense' WHEN n IN (4097,8192) THEN '-sparse'
 WHEN n>8192 THEN '-disposed' ELSE '-sibling-'||n END AS subject FROM generate_series(1,12288) n;
INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT DISTINCT 'native-residue-plan',subject,'active',1 FROM native_residue_corpus;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT c.command,'native-residue-plan',$3,fingerprint,fingerprint_key_version,safe_fields
 FROM native_residue_corpus c CROSS JOIN identity.identity_command_id_claims original WHERE original.command_id=$4;
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at)
 SELECT command,'native-residue-plan',$3,'committed',3,3,command,now(),now(),now(),now(),decode('a0','hex'),1,'committed',decode('a0','hex'),now()
 FROM native_residue_corpus;
INSERT INTO `+qualified+`(proof_id,tenant_id,user_id,command_id,purpose,record`+digestColumn+`)
 SELECT translate(rtrim(encode(command,'base64'),'='),'+/','-_'),'native-residue-plan',subject,command,$3,decode('01','hex')`+digestValue+`
 FROM native_residue_corpus;
UPDATE `+qualified+` SET record=NULL,erased_cascade_id='AAAAAAAAAAAAAAAAAAAAAQ',erased_generation=1,
 erased_contract_version=1,erased_contract_fingerprint=decode(repeat('01',32),'hex'),erased_retention_policy_version=1
 WHERE tenant_id='native-residue-plan' AND user_id=$2||'-disposed';
DROP TABLE native_residue_corpus; ANALYZE `+qualified+`;`, pgx.QueryExecModeSimpleProtocol, 246+i, family.subject, family.purpose, template); err != nil {
			t.Fatal("populate rollback-owned signed-record query corpus", family.table, err)
		}
	}
	if _, err := tx.Exec(ctx, `ANALYZE identity_password.credentials`); err != nil {
		t.Fatal(err)
	}
	var engine, indexes, columns string
	var credentials, signin, reauth, mfa int
	if err := tx.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(indexdef,'; ' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity_password' AND tablename IN ('credentials','signin_records','reauthentication_records','mfa_primary_records')),
 (SELECT string_agg(c.relname||'.'||a.attname||'='||pg_catalog.format_type(a.atttypid,a.atttypmod),'; ' ORDER BY c.relname,a.attname)
 FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid=a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='identity_password' AND c.relname IN ('credentials','signin_records','reauthentication_records','mfa_primary_records')
 AND a.attname IN ('tenant_id','user_id','encoded_hash','record') AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT count(*) FROM identity_password.credentials),(SELECT count(*) FROM identity_password.signin_records),
 (SELECT count(*) FROM identity_password.reauthentication_records),(SELECT count(*) FROM identity_password.mfa_primary_records)`).Scan(&engine, &indexes, &columns, &credentials, &signin, &reauth, &mfa); err != nil {
		t.Fatal("observe native residue query context", err)
	}
	t.Logf("engine=%s columns=%s indexes=%s rows=credentials:%d,signin:%d,reauth:%d,mfa:%d; added credential points=8192, each signed family dense_live=4096 sparse_live=2 unrelated_live=4094 disposed_target=4096; normal unforced planner", engine, columns, indexes, credentials, signin, reauth, mfa)
	statement, err := tx.Conn().Prepare(ctx, "", userAnonymizeNativeMaterialResidueSQL)
	if err != nil || !reflect.DeepEqual(statement.ParamOIDs, []uint32{pgtype.TextOID, pgtype.TextOID}) {
		t.Fatal("native residue statement lost string/string native text bindings", err)
	}
	for _, variant := range []struct {
		name, tenant, subject, denseFamily string
		remaining                          bool
	}{
		{"credential-present", "native-residue-plan", "credential-live-1", "", true},
		{"credential-disposed", "native-residue-plan", "credential-live-8192", "", false},
		{"signin-dense", "native-residue-plan", "signin-dense", "signin_records", true},
		{"signin-sparse", "native-residue-plan", "signin-sparse", "", true},
		{"signin-disposed", "native-residue-plan", "signin-disposed", "", false},
		{"reauth-dense", "native-residue-plan", "reauth-dense", "reauthentication_records", true},
		{"reauth-sparse", "native-residue-plan", "reauth-sparse", "", true},
		{"reauth-disposed", "native-residue-plan", "reauth-disposed", "", false},
		{"mfa-dense", "native-residue-plan", "mfa-dense", "mfa_primary_records", true},
		{"mfa-sparse", "native-residue-plan", "mfa-sparse", "", true},
		{"mfa-disposed", "native-residue-plan", "mfa-disposed", "", false},
		{"absent-subject", "native-residue-plan", "absent", "", false},
		{"absent-tenant", "native-residue-absent", "signin-dense", "", false},
	} {
		t.Run(variant.name, func(t *testing.T) {
			args := []any{variant.tenant, variant.subject}
			for sample := range 4 {
				started := time.Now()
				var remaining bool
				if err := tx.QueryRow(ctx, userAnonymizeNativeMaterialResidueSQL, args...).Scan(&remaining); err != nil || remaining != variant.remaining {
					t.Fatal("scalar residue statement returned the wrong existence result", remaining, err)
				}
				elapsed := time.Since(started)
				var wire []byte
				if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+userAnonymizeNativeMaterialResidueSQL, args...).Scan(&wire); err != nil {
					t.Fatal(err)
				}
				var plans []struct {
					Plan      resetRequestOutputQueryPlan
					Execution float64 `json:"Execution Time"`
					Planning  float64 `json:"Planning Time"`
				}
				if json.Unmarshal(wire, &plans) != nil || len(plans) != 1 || plans[0].Plan.ActualRows != 1 {
					t.Fatal("decode exact scalar native residue plan")
				}
				assertNativeMaterialResidueQueryPlan(t, plans[0].Plan, variant.denseFamily)
				if sample > 0 {
					t.Logf("case=%s warm_sample=%d Go_bindings=string,string native_OIDs=%v returned_scalar=1 remaining=%t direct_query=%s server_ms=%g planning_ms=%g plan=%s", variant.name, sample, statement.ParamOIDs, remaining, elapsed, plans[0].Execution, plans[0].Planning, wire)
				}
			}
		})
	}
	t.Log("Exact new scalar statement incremental cost only; one discarded warmup and three warm samples, acquisition/setup excluded. Credential tenant/user uniqueness makes a dense same-subject partition inapplicable. OR short circuit is retained; family-only subjects exercise each later branch. No cold-cache, concurrent-load, complete-observer, commit/durability or production-scale throughput claim.")
}

func assertNativeMaterialResidueQueryPlan(t *testing.T, node resetRequestOutputQueryPlan, denseFamily string) {
	t.Helper()
	if node.Relation != "" && node.ActualLoops > 0 {
		indexed := node.NodeType == "Index Scan" || node.NodeType == "Index Only Scan"
		keyed := strings.Contains(node.IndexCond, "tenant_id") && strings.Contains(node.IndexCond, "user_id")
		// A dense EXISTS may stop at its first heap row. It is not a defect
		// merely to use that path; sparse and miss cases must still seek.
		denseFirstRow := node.Relation == denseFamily && node.ActualRows == 1 && node.Removed == 0
		if (!indexed || !keyed) && !denseFirstRow || (node.ActualRows+node.Removed)*node.ActualLoops > 1 {
			t.Errorf("native residue query examined unrelated storage: relation=%s node=%s index=%s rows=%g removed=%g loops=%g condition=%s", node.Relation, node.NodeType, node.IndexName, node.ActualRows, node.Removed, node.ActualLoops, node.IndexCond)
		}
	}
	for _, child := range node.Plans {
		assertNativeMaterialResidueQueryPlan(t, child, denseFamily)
	}
}
