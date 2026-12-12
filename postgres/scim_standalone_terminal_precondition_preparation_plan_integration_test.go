//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	database "github.com/faustbrian/go-postgres"
)

func probeSCIMStandaloneTerminalPreconditionPointPlan(t *testing.T, ctx context.Context, pool *database.Pool, namespace string, original, disposition []byte) {
	t.Helper()
	// Give the actual guarded update a representative mapping, journal and
	// claim population. These unrelated rows are not execution authorities.
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal("start standalone preparation point-plan transaction", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `WITH corpus AS (
 SELECT n,decode(lpad(to_hex(n),32,'0'),'hex') AS command_id FROM generate_series(6000,8047) n
), claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT command_id,'plan-tenant','identity.scim.user-patch',decode(repeat('08',32),'hex'),1,decode('09','hex') FROM corpus
 RETURNING command_id,tenant_id,purpose
), journals AS (
 INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT command_id,tenant_id,purpose FROM claims
)
INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,route_id,
 key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext)
SELECT $1,'plan-tenant','plan-actor','service-account','PATCH','identity.scim.user-patch',decode(lpad(to_hex(n),64,'0'),'hex'),command_id,
 decode(repeat('03',32),'hex'),1,decode('01','hex'),decode(repeat('04',32),'hex'),decode('0506','hex') FROM corpus`, namespace); err != nil {
		t.Fatal("populate unrelated standalone custody", err)
	}
	if _, err := tx.Exec(ctx, `ANALYZE identity.identity_command_id_claims; ANALYZE identity.commands; ANALYZE identity.request_key_mappings`); err != nil {
		t.Fatal("analyze populated custody", err)
	}
	var tenant string
	if err := tx.QueryRow(ctx, `SELECT tenant_id FROM identity.request_key_mappings WHERE command_id=$1`, original).Scan(&tenant); err != nil {
		t.Fatal("read exact selected custody scope", err)
	}
	// This is the production UPDATE, so the SQL guard executes on the selected
	// row as well as being traced through source. Keep all effects in rollback.
	started := time.Now()
	var wire []byte
	if err := tx.QueryRow(ctx, `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) `+eraseSCIMStandalonePatchMappingSQL, original, disposition, tenant).Scan(&wire); err != nil {
		t.Fatal("measure the actual selected terminal preparation disposition", err)
	}
	type node struct {
		IndexName  string  `json:"Index Name"`
		ActualRows float64 `json:"Actual Rows"`
		Plans      []node
	}
	var plans []struct {
		Plan     node
		Triggers []struct {
			Name  string `json:"Trigger Name"`
			Calls int
			Time  float64
		}
	}
	if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 || len(plans[0].Plan.Plans) != 1 {
		t.Fatal("decode the actual guarded update plan", err)
	}
	point := plans[0].Plan.Plans[0]
	if point.IndexName != "request_key_mappings_command_id_key" || point.ActualRows != 1 {
		t.Fatal("guarded disposition was not a single indexed mapping update", point.IndexName, point.ActualRows)
	}
	for _, trigger := range plans[0].Triggers {
		if trigger.Name == "request_key_mapping_preparation_guard" && trigger.Calls == 1 {
			t.Logf("2,048 unrelated mappings, claims and journals; one exact indexed native update and one guard call; guard %.3f ms, warm client %s; rollback-only", trigger.Time, time.Since(started))
			return
		}
	}
	t.Fatal("selected native preparation guard was not executed exactly once")
}
