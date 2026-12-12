//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

// Account admission is real; the separate password journal inputs only
// exercise the kernel's own persisted reader, not the password adapter.
func proveUserAnonymizePasswordMFAOrigin(t *testing.T, ctx context.Context, pool *database.Pool, admitted identity.CommandResult, contract StatusConsumerContract) {
	t.Helper()
	result := admitted.UserAnonymize
	scope := UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID, CascadeID: result.CascadeID, Generation: result.Generation}
	selection := UserAnonymizeConsumerSelection{ID: passwordOutputConsumer, Contract: contract, RetentionPolicyVersion: result.RetentionPolicyVersion}
	read := func(id identity.CommandID) (UserAnonymizePasswordMFAOrigin, error) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("begin native borrowed consumer transaction", err)
		}
		defer func() { _ = rollbackPreparation(tx) }()
		return ReadUserAnonymizePasswordMFAOrigin(ctx, tx, scope, selection, id)
	}
	missing, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	if held, err := read(missing); err != nil || held != (UserAnonymizePasswordMFAOrigin{Held: true}) {
		t.Fatal("live hold did not suppress the otherwise missing origin lookup", err)
	}
	if tag, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID)); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the selected disposable user's hold", err)
	}
	if got, err := read(missing); got != (UserAnonymizePasswordMFAOrigin{}) || !errors.Is(err, identity.ConflictError{}) {
		t.Fatal("unheld missing origin disclosed metadata", err)
	}

	committed := insertPasswordMFAOriginFixture(t, ctx, pool, scope.TenantID, scope.UserID, true)
	pending := insertPasswordMFAOriginFixture(t, ctx, pool, scope.TenantID, scope.UserID, false)
	other := insertPasswordMFAOriginFixture(t, ctx, pool, scope.TenantID, "test-admin", true)
	if got, err := read(committed.Binding.CommandID); err != nil || got != committed {
		t.Fatal("kernel did not lend the exact original challenge to its admitted consumer", err)
	}
	for _, candidate := range []UserAnonymizePasswordMFAOrigin{pending, other} {
		if got, err := read(candidate.Binding.CommandID); got != (UserAnonymizePasswordMFAOrigin{}) || !errors.Is(err, identity.ConflictError{}) {
			t.Fatal("pending or other-account journal exposed a challenge", err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, `WITH claims AS (
 SELECT decode('fe'||lpad(to_hex(n),30,'0'),'hex') id,
 CASE WHEN n%8=0 THEN 'isolated-neighbor' ELSE 'test-tenant' END tenant FROM generate_series(1,2500) n
), inserted AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT id,tenant,'identity.password.signin',decode(repeat('01',32),'hex'),1,decode('a0','hex') FROM claims
 RETURNING command_id,tenant_id,purpose
)
INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT command_id,tenant_id,purpose FROM inserted;
ANALYZE identity.identity_command_id_claims; ANALYZE identity.commands;`); err != nil {
		t.Fatal("populate neighboring command keys in the disposable journal", err)
	}
	var version string
	if err := pool.Raw().QueryRow(ctx, "SHOW server_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL %s: 2500 neighboring claims/journals, seven eighths in selected tenant; warm, isolated", version)
	for _, original := range []identity.CommandID{committed.Binding.CommandID, pending.Binding.CommandID, missing} {
		key, err := base64.RawURLEncoding.Strict().DecodeString(string(original))
		if err != nil {
			t.Fatal(err)
		}
		for sample := range 3 {
			var raw []byte
			started := time.Now()
			err := pool.Raw().QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+readUserAnonymizePasswordMFAOriginSQL, string(scope.TenantID), key).Scan(&raw)
			var plans []scimStandaloneMappingPlan
			if err != nil || json.Unmarshal(raw, &plans) != nil || len(plans) != 1 {
				t.Fatal("cannot measure the exact native read with text/bytea bindings", err)
			}
			root := plans[0].Plan
			inspectPasswordMFAOriginPlan(t, root)
			want := 0.0
			if original == committed.Binding.CommandID {
				want = 1
			}
			if root.ActualRows != want {
				t.Fatal("point query returned unexpected candidate count")
			}
			t.Logf("matched=%g sample=%d server_ms=%g client_explain=%s shared_hits=%g shared_reads=%g", want, sample, plans[0].ExecutionTime, time.Since(started), root.SharedHits, root.SharedReads)
		}
	}
}

func insertPasswordMFAOriginFixture(t *testing.T, ctx context.Context, pool *database.Pool, tenant identity.TenantID, user identity.UserID, committed bool) UserAnonymizePasswordMFAOrigin {
	t.Helper()
	binding, plan := passwordMFAPlanFixture(t)
	var err error
	binding.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	binding.TenantID = tenant
	plan.MFAContinuation.UserID, plan.MFAContinuation.PolicyVersion = user, binding.PolicyVersion
	plan.CapabilityIssuance.MFAContinuationUserID = user
	fingerprint := [32]byte{1}
	claim := commandSafeFields(binding, &plan.Feature.Operation)
	encoded, err := encodeFeaturePlan(binding, fingerprint, plan)
	if err != nil {
		t.Fatal(err)
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(binding.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `WITH claim AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,$3,$4,1,$5) RETURNING command_id,tenant_id,purpose
)
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,
 heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at)
SELECT command_id,tenant_id,purpose,CASE WHEN $7 THEN 'committed' ELSE 'pending' END,1,1,
 command_id,now(),now(),now(),now(),$6,CASE WHEN $7 THEN 1 END,CASE WHEN $7 THEN 'committed' END,
 CASE WHEN $7 THEN decode('a0','hex') END,CASE WHEN $7 THEN now() END FROM claim`, key, string(tenant), binding.OperationID, fingerprint[:], claim, encoded, committed); err != nil {
		t.Fatal("insert bounded synthetic command journal fixture", err)
	}
	return UserAnonymizePasswordMFAOrigin{Binding: binding, Plan: *plan.MFAContinuation}
}

func inspectPasswordMFAOriginPlan(t *testing.T, root scimStandaloneMappingPlanNode) {
	t.Helper()
	seen := make(map[string]bool)
	var inspect func(scimStandaloneMappingPlanNode)
	inspect = func(node scimStandaloneMappingPlanNode) {
		if node.Relation != "" {
			seen[node.Relation] = true
			if node.Relation != "commands" && node.Relation != "identity_command_id_claims" ||
				node.IndexName == "" || !strings.Contains(node.IndexCond, "command_id") ||
				node.ActualLoops > 1 || (node.ActualRows+node.Removed)*node.ActualLoops > 1 {
				t.Errorf("unexpected point-query work: relation=%s node=%s rows=%g removed=%g loops=%g", node.Relation, node.NodeType, node.ActualRows, node.Removed, node.ActualLoops)
			}
		}
		for _, child := range node.Plans {
			inspect(child)
		}
	}
	inspect(root)
	if !seen["commands"] || !seen["identity_command_id_claims"] || root.SharedHits+root.SharedReads > 64 {
		t.Fatal("bounded MFA origin query lost its exact claim/journal probes")
	}
}
