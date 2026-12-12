//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgtype"
)

func probeUserAnonymizeReauthenticationRecordOrigins(t *testing.T, ctx context.Context, pool *database.Pool, repository *Repository, scope kernel.UserAnonymizeCascadeScope, selection UserAnonymizeMaterialSelection) {
	t.Helper()
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	// These unsigned pending storage rows supply physical scale and skew only.
	// They are not behavioral witnesses of verification, consumption or recovery.
	// The native producer fixture supplies those independently before this probe.
	if _, err := tx.Exec(ctx, `WITH corpus AS (
 SELECT n,decode(lpad(to_hex(n),32,'0'),'hex') AS command_id,
 CASE WHEN n<8000 THEN $1::text ELSE 'origin-other-tenant' END AS tenant_id
 FROM generate_series(6000,10095) n
), claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT command_id,tenant_id,'identity.password.verify',decode(repeat('08',32),'hex'),1,decode('09','hex') FROM corpus
 RETURNING command_id,tenant_id,purpose
), journals AS (
 INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT command_id,tenant_id,purpose FROM claims
)
INSERT INTO identity_password.reauthentication_records(proof_id,tenant_id,user_id,command_id,purpose,record)
SELECT translate(rtrim(encode(command_id,'base64'),'='),'+/','-_'),tenant_id,
 CASE WHEN n<7800 THEN $2::text WHEN n<7807 THEN 'origin-sparse-proof-subject' ELSE 'origin-other-proof-subject' END,
 command_id,'identity.password.verify',convert_to('unsigned-storage-only-plan-custody','UTF8') FROM corpus`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("populate rollback-only proof-subject skew", err)
	}
	if _, err := tx.Exec(ctx, `ANALYZE identity_password.reauthentication_records`); err != nil {
		t.Fatal(err)
	}
	var engine string
	var population int
	var tableBytes, indexBytes int64
	if err := tx.QueryRow(ctx, `SELECT current_setting('server_version'),count(*),
 pg_relation_size('identity_password.reauthentication_records'),pg_relation_size('identity_password.reauthentication_records_user_anonymize_origins')
 FROM identity_password.reauthentication_records`).Scan(&engine, &population, &tableBytes, &indexBytes); err != nil || population != 4099 {
		t.Fatal("populated native proof context unavailable", err)
	}
	description, err := tx.Prepare(ctx, "", userAnonymizeReauthenticationRecordOriginsSQL)
	if err != nil || len(description.ParamOIDs) != 4 || description.ParamOIDs[2] != pgtype.ByteaOID || len(description.Fields) != 1 || description.Fields[0].Name != "command_id" || description.Fields[0].DataTypeOID != pgtype.ByteaOID {
		t.Fatal("native origin query changed bindings or projected signed payload", err)
	}
	var nearEnd []byte
	if err := tx.QueryRow(ctx, `SELECT command_id FROM identity_password.reauthentication_records
 WHERE tenant_id=$1 AND user_id=$2 AND purpose='identity.password.verify' AND record IS NOT NULL
 ORDER BY command_id DESC LIMIT 1 OFFSET 16`, string(scope.TenantID), string(scope.UserID)).Scan(&nearEnd); err != nil || len(nearEnd) != 16 {
		t.Fatal("native corpus did not supply the bounded tail cursor", err)
	}
	first, err := repository.ListUserAnonymizeReauthenticationRecordOrigins(ctx, tx, scope, selection, UserAnonymizeReauthenticationRecordOriginPage{Limit: 1})
	if err != nil || len(first.Commands) != 1 || !first.HasMore || first.NextCursor != first.Commands[0] {
		t.Fatal("populated native page lost its lookahead", err)
	}
	second, err := repository.ListUserAnonymizeReauthenticationRecordOrigins(ctx, tx, scope, selection, UserAnonymizeReauthenticationRecordOriginPage{After: first.NextCursor, Limit: 1})
	if err != nil || len(second.Commands) != 1 || !second.HasMore || second.Commands[0] == first.Commands[0] {
		t.Fatal("populated exclusive cursor replayed or skipped lookahead", err)
	}
	for _, id := range []identity.CommandID{first.Commands[0], second.Commands[0]} {
		var selected bool
		raw, err := base64.RawURLEncoding.DecodeString(string(id))
		if err != nil {
			t.Fatal(err)
		}
		if err := tx.QueryRow(ctx, `SELECT user_id=$2 AND record IS NOT NULL FROM identity_password.reauthentication_records WHERE tenant_id=$1 AND command_id=$3`, string(scope.TenantID), string(scope.UserID), raw).Scan(&selected); err != nil || !selected {
			t.Fatal("discovery crossed into a disjoint proof subject", err)
		}
		if result, err := repository.StageUserAnonymizeReauthenticationRecordErasure(ctx, tx, scope, selection, id); err == nil || result != 0 {
			t.Fatal("discovered pending storage row bypassed the exact committed-original eraser", err)
		}
	}
	t.Logf("PostgreSQL %s; rows=%d, dense selected=1801, sparse subject=7, other subjects/tenants=2291; heap=%d bytes, additive index=%d bytes; exact SQL=%s; Go bindings string,string,[]byte,int32; OIDs=%v; ordinary planner without overrides", engine, population, tableBytes, indexBytes, userAnonymizeReauthenticationRecordOriginsSQL, description.ParamOIDs)
	for _, test := range []struct {
		name, tenant, user string
		cursor             []byte
		want               float64
	}{
		{"dense_first", string(scope.TenantID), string(scope.UserID), []byte{}, 33},
		{"dense_tail", string(scope.TenantID), string(scope.UserID), nearEnd, 16},
		{"sparse_subject", string(scope.TenantID), "origin-sparse-proof-subject", []byte{}, 7},
		{"no_match", "origin-absent-tenant", string(scope.UserID), []byte{}, 0},
	} {
		args := []any{test.tenant, test.user, test.cursor, int32(33)}
		codecs := pgtype.NewMap()
		for i, arg := range args {
			if _, err := codecs.Encode(description.ParamOIDs[i], pgtype.BinaryFormatCode, arg, nil); err != nil {
				t.Fatal("native origin argument does not encode using its parameter type", err)
			}
		}
		for sample := range 4 {
			started := time.Now()
			var wire []byte
			if err := tx.QueryRow(ctx, `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) `+userAnonymizeReauthenticationRecordOriginsSQL, args...).Scan(&wire); err != nil {
				t.Fatal("measure exact populated native origin seek", err)
			}
			elapsed := time.Since(started)
			var plans []struct {
				Plan          signinRecordOriginPagePlan
				ExecutionTime float64 `json:"Execution Time"`
				PlanningTime  float64 `json:"Planning Time"`
			}
			err := json.Unmarshal(wire, &plans)
			clear(wire)
			if err != nil || len(plans) != 1 {
				t.Fatal("decode native origin plan", err)
			}
			root := plans[0].Plan
			if root.Node != "Limit" || root.Rows != test.want || root.Loops != 1 || len(root.Plans) != 1 {
				t.Fatal("native origin plan lost its bounded ordered limit")
			}
			seek := root.Plans[0]
			if (seek.Node != "Index Scan" && seek.Node != "Index Only Scan") || seek.Index != "reauthentication_records_user_anonymize_origins" || seek.Relation != "reauthentication_records" || seek.Direction != "Forward" || seek.Rows != test.want || seek.Rows > 33 || seek.Loops != 1 || seek.Removed != 0 || seek.Rechecked != 0 || len(seek.Plans) != 0 || !strings.Contains(seek.Condition, "tenant_id") || !strings.Contains(seek.Condition, "user_id") || !strings.Contains(seek.Condition, "command_id >") {
				t.Fatalf("%s did not seek at most 33 exact proof-subject candidates: node=%s index=%s rows=%g loops=%g filtered=%g rechecked=%g", test.name, seek.Node, seek.Index, seek.Rows, seek.Loops, seek.Removed, seek.Rechecked)
			}
			if sample != 0 {
				t.Logf("reauthentication_origin_page=%s sample=%d returned=%g visible_candidates=%g loops=%g filtered=%g rechecked=%g heap_fetches=%g; scan=%s direction=%s; shared hit=%d read=%d; server=%gms planning=%gms client=%s; rollback-only", test.name, sample, root.Rows, seek.Rows+seek.Removed+seek.Rechecked, seek.Loops, seek.Removed, seek.Rechecked, seek.HeapFetches, seek.Node, seek.Direction, root.SharedHits, root.SharedReads, plans[0].ExecutionTime, plans[0].PlanningTime, elapsed)
			}
		}
	}
	t.Log("New query has no predecessor timing baseline. One warmup and three warm samples measure the exact native seek only; no signed/proof bytes or raw identifiers are logged. Visible candidates exclude invisible MVCC entries. Setup, admission, acquisition, contention and commit are excluded. This bounds the populated page scan, not production throughput or concurrent index-build cost. The additive index is maintained on native insertion and payload disposal, retains no payload, and needs build I/O/storage/WAL headroom; deployment cadence and future volume are caller-owned, not inferred here.")
}
