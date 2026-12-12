//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/password"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestTrustedDevicePasswordPrimaryBoundedQueryPostgres(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "trusted device password primary query", func(t *testing.T, ctx context.Context, pool *database.Pool, _ *SignupService, _ SignupConfig, _ *keyring.Provider, _ func(string, byte) password.SignupRequest) {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(context.Background())
		if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='5s'; SET LOCAL lock_timeout='250ms'`); err != nil {
			t.Fatal(err)
		}
		const tenant = "trusted-primary-query"
		if tag, err := tx.Exec(ctx, populateMFAPrimaryOriginsPlanSQL, tenant); err != nil || tag.RowsAffected() != 2210 {
			t.Fatal("populate existing native dense/sparse/foreign primary corpus", err)
		}
		command := func(n uint64) []byte {
			raw := make([]byte, 16)
			copy(raw, []byte{0xde, 0xca, 0xf0, 0x37})
			binary.BigEndian.PutUint64(raw[8:], n)
			return raw
		}
		if _, err := tx.Exec(ctx, `UPDATE identity.commands SET state='committed',generation=1,attempt=1,
lease_owner=command_id,lease_until=now(),heartbeat_at=now(),created_at=now(),updated_at=now(),
result_version=1,terminal_class='committed',result=decode('01','hex'),terminal_at=now()
WHERE tenant_id IN($1,'mfa-origin-plan-other') AND command_id<>$2;
ANALYZE identity_password.mfa_primary_records; ANALYZE identity.commands`, pgx.QueryExecModeSimpleProtocol, tenant, command(2)); err != nil {
			t.Fatal("retain real committed command custody and one pending-origin miss", err)
		}
		var engine, columns, indexes string
		var total, dense, sparse, foreign int
		if err := tx.QueryRow(ctx, `SELECT version(),
(SELECT string_agg(table_schema||'.'||table_name||'.'||column_name||':'||COALESCE(domain_name,udt_name),',' ORDER BY table_schema,table_name,ordinal_position) FROM information_schema.columns WHERE (table_schema='identity_password' AND table_name='mfa_primary_records') OR (table_schema='identity' AND table_name='commands')),
(SELECT string_agg(indexdef,E'\n' ORDER BY schemaname,indexname) FROM pg_indexes WHERE (schemaname='identity_password' AND tablename='mfa_primary_records') OR (schemaname='identity' AND tablename='commands')),
(SELECT count(*) FROM identity_password.mfa_primary_records),
(SELECT count(*) FROM identity_password.mfa_primary_records WHERE tenant_id=$1 AND user_id='mfa-origin-plan-dense'),
(SELECT count(*) FROM identity_password.mfa_primary_records WHERE tenant_id=$1 AND user_id='mfa-origin-plan-sparse'),
(SELECT count(*) FROM identity_password.mfa_primary_records WHERE tenant_id='mfa-origin-plan-other')`, tenant).Scan(&engine, &columns, &indexes, &total, &dense, &sparse, &foreign); err != nil || total < 2210 || dense != 96 || sparse != 2 || foreign != 64 {
			t.Fatal("unexpected representative password primary point distribution", err, total, dense, sparse, foreign)
		}
		t.Logf("engine=%s columns=%s indexes=%s primary_rows=%d dense_owner=%d sparse_owner=%d foreign_same_owner=%d sibling_owners=2048", engine, columns, indexes, total, dense, sparse, foreign)
		for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
			for _, target := range []struct {
				name, tenant, user string
				command            uint64
				proof              uint64
				rows               int
			}{
				{"dense-hit", tenant, "mfa-origin-plan-dense", 1, 1, 1},
				{"sparse-hit", tenant, "mfa-origin-plan-sparse", 97, 97, 1},
				{"foreign-tenant-hit", "mfa-origin-plan-other", "mfa-origin-plan-dense", 2147, 2147, 1},
				{"absent-tenant", "trusted-primary-absent", "mfa-origin-plan-dense", 1, 1, 0},
				{"absent-owner", tenant, "trusted-primary-absent", 1, 1, 0},
				{"absent-command", tenant, "mfa-origin-plan-dense", 99999, 99999, 0},
				{"wrong-command", tenant, "mfa-origin-plan-dense", 3, 1, 0},
				{"pending-origin", tenant, "mfa-origin-plan-dense", 2, 2, 0},
			} {
				t.Run(mode+"/"+target.name, func(t *testing.T) {
					args := []any{target.tenant, target.user, command(target.command), maximumSigninRecordBytes, base64.RawURLEncoding.EncodeToString(command(target.proof))}
					measureTrustedDevicePasswordPrimaryPoint(t, ctx, tx, mode, args, target.rows)
				})
			}
		}
		t.Log("New query incremental cost only, with exact string,string,16-byte []byte,int,string Work bindings. Primary proof uniqueness limits every partition to zero or one result; pagination and dense result sets are inapplicable. Four direct samples and one instrumented cached plan per case exclude setup, pool acquisition, authentication, commit/durability, cold-cache and concurrent-load effects. Existing corpus rows retain native FKs and indexes but are storage fixtures, not signed password evidence. All additions roll back; no record, digest or binding value is logged.")
	})
}

func measureTrustedDevicePasswordPrimaryPoint(t *testing.T, ctx context.Context, tx pgx.Tx, mode string, args []any, expected int) {
	t.Helper()
	if len(args) != 5 || len(args[2].([]byte)) != 16 {
		t.Fatal("point witness must retain all five production bindings and exact command width")
	}
	if _, err := tx.Exec(ctx, "SET LOCAL plan_cache_mode="+mode); err != nil {
		t.Fatal(err)
	}
	// This is the existing Work closed scalar encoding, including Go int as
	// binary int8. PostgreSQL's inferred int4 for octet_length is not the caller.
	oids := []uint32{pgtype.TextOID, pgtype.TextOID, pgtype.ByteaOID, pgtype.Int8OID, pgtype.TextOID}
	values, formats := make([][]byte, len(args)), make([]int16, len(args))
	codecs := pgtype.NewMap()
	for i, arg := range args {
		formats[i] = pgtype.BinaryFormatCode
		if integer, ok := arg.(int); ok {
			arg = int64(integer)
		}
		var err error
		values[i], err = codecs.Encode(oids[i], formats[i], arg, nil)
		if err != nil {
			t.Fatal("encode unchanged native Work scalar binding", i, err)
		}
	}
	const name = "trusted_primary_query_witness"
	if _, err := tx.Conn().PgConn().Prepare(ctx, name, readTrustedDevicePasswordPrimarySQL, oids); err != nil {
		t.Fatal("prepare exact production password-primary SQL and OIDs", err)
	}
	defer func() {
		if err := tx.Conn().Deallocate(ctx, name); err != nil {
			t.Error(err)
		}
	}()
	var samples [4]time.Duration
	for sample := range samples {
		started := time.Now()
		rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecPrepared(ctx, name, values, formats, nil))
		count := 0
		for rows.Next() {
			var record, digest []byte
			var purpose string
			if err := rows.Scan(&record, &digest, &purpose); err != nil {
				rows.Close()
				t.Fatal("decode native Work projection", err)
			}
			valid := len(record) == 1 && len(digest) == 32 && purpose == "identity.password.signin"
			clear(record)
			clear(digest)
			if !valid {
				rows.Close()
				t.Fatal("native point statement changed its bounded projection")
			}
			count++
		}
		rows.Close()
		samples[sample] = time.Since(started)
		if err := rows.Err(); err != nil || count != expected {
			t.Fatal("native point statement changed exact scoped count", err, count, expected)
		}
	}
	// Driver quoting belongs only to EXPLAIN EXECUTE's diagnostic wrapper;
	// the underlying cached statement retains its native parameter OIDs.
	var wire []byte
	explain := "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) EXECUTE " + name + "($1,$2,$3,$4,$5)"
	if err := tx.QueryRow(ctx, explain, append([]any{pgx.QueryExecModeSimpleProtocol}, args...)...).Scan(&wire); err != nil {
		t.Fatal("explain exact cached password-primary statement", err)
	}
	defer clear(wire)
	var plans []struct {
		Plan      trustedDevicePasswordPrimaryQueryPlan
		Execution float64 `json:"Execution Time"`
		Planning  float64 `json:"Planning Time"`
	}
	if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 || plans[0].Plan.Rows != float64(expected) {
		t.Fatal("decode cached native password-primary plan or wrong result count", err)
	}
	inspectTrustedDevicePasswordPrimaryPoint(t, plans[0].Plan)
	var custom, generic int64
	if err := tx.QueryRow(ctx, `SELECT custom_plans,generic_plans FROM pg_prepared_statements WHERE name=$1`, name).Scan(&custom, &generic); err != nil || mode == "force_custom_plan" && (custom != 5 || generic != 0) || mode == "force_generic_plan" && (generic != 5 || custom != 0) {
		t.Fatal("password measurements did not execute the selected cached-plan mode", err, custom, generic)
	}
	t.Logf("SQL=%s Go_bindings=string,string,[]byte,int,string native_OIDs=%v custom_plans=%d generic_plans=%d first_client=%s warm_client=%v server_ms=%g planning_ms=%g shared_hits=%g shared_reads=%g", readTrustedDevicePasswordPrimarySQL, oids, custom, generic, samples[0], samples[1:], plans[0].Execution, plans[0].Planning, plans[0].Plan.SharedHits, plans[0].Plan.SharedReads)
}

type trustedDevicePasswordPrimaryQueryPlan struct {
	Node        string  `json:"Node Type"`
	Relation    string  `json:"Relation Name"`
	Index       string  `json:"Index Name"`
	Condition   string  `json:"Index Cond"`
	Rows        float64 `json:"Actual Rows"`
	Loops       float64 `json:"Actual Loops"`
	Removed     float64 `json:"Rows Removed by Filter"`
	Rechecked   float64 `json:"Rows Removed by Index Recheck"`
	SharedHits  float64 `json:"Shared Hit Blocks"`
	SharedReads float64 `json:"Shared Read Blocks"`
	Plans       []trustedDevicePasswordPrimaryQueryPlan
}

func inspectTrustedDevicePasswordPrimaryPoint(t *testing.T, node trustedDevicePasswordPrimaryQueryPlan) {
	t.Helper()
	if node.Relation != "" && node.Loops > 0 {
		indexed := node.Node == "Index Scan" || node.Node == "Index Only Scan"
		keyed := strings.Contains(node.Condition, "proof_id") || strings.Contains(node.Condition, "command_id")
		examined := (node.Rows + node.Removed + node.Rechecked) * node.Loops
		if !indexed || !keyed || examined > 1 || (node.Relation != "mfa_primary_records" && node.Relation != "commands") {
			t.Errorf("password-primary lookup lost bounded exact native key access: relation=%s node=%s index=%s examined=%g", node.Relation, node.Node, node.Index, examined)
		}
		t.Logf("relation=%s access=%s index=%s rows=%g removed=%g rechecked=%g loops=%g examined=%g", node.Relation, node.Node, node.Index, node.Rows, node.Removed, node.Rechecked, node.Loops, examined)
	}
	for _, child := range node.Plans {
		inspectTrustedDevicePasswordPrimaryPoint(t, child)
	}
}
