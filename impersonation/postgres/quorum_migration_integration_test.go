//go:build integration

package impersonationpostgres

import (
	"context"
	"reflect"
	"testing"
	"time"

	database "github.com/faustbrian/go-postgres"
)

func TestImpersonationConfigurableQuorumMigrationPreservesLegacyWritersPostgres(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	legacy, err := (DenialMigrationSource{}).Load(ctx)
	if err != nil || len(legacy) != 9 {
		t.Fatal("load committed v1-v9 predecessor history", err)
	}
	for _, migration := range legacy {
		applyRevocationMigration(t, ctx, pool, migration.UpSQL())
	}
	pending, approved := storageTestGrant(1), storageTestGrant(2)
	for _, grant := range []grantRecord{pending, approved} {
		if _, err := pool.Raw().Exec(ctx, quorumMigrationLegacyInsertSQL, grantInsertArgs(grant)...); err != nil {
			t.Fatal("seed a pre-v10 pending request with the legacy writer", err)
		}
	}
	if tag, err := pool.Raw().Exec(ctx, quorumMigrationLegacyApproveSQL, grantApprovalArgs(approved, storageTestApproval(approved))...); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("seed a pre-v10 approved request with the legacy writer", err)
	}
	assertStorageState(t, ctx, pool, pending, "pending_approval", 1, 0)
	assertStorageState(t, ctx, pool, approved, "approved", 2, 1)
	before := quorumMigrationLegacyRows(t, ctx, pool)

	history, err := (ConfigurableQuorumMigrationSource{}).Load(ctx)
	if err != nil || len(history) != 10 {
		t.Fatal("load configurable quorum suffix", err)
	}
	for i := range legacy {
		if history[i] != legacy[i] {
			t.Fatal("configurable quorum changed the populated predecessor history", i+1)
		}
	}
	applyRevocationMigration(t, ctx, pool, history[9].UpSQL())
	if after := quorumMigrationLegacyRows(t, ctx, pool); !reflect.DeepEqual(before, after) {
		t.Fatal("quorum upgrade changed existing row bytes beyond its new constant defaults")
	}
	var grants, approvals int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity_impersonation.grants WHERE required_approvals=1),
 (SELECT count(*) FROM identity_impersonation.approvals WHERE request_version=1)`).Scan(&grants, &approvals); err != nil || grants != 2 || approvals != 1 {
		t.Fatal("retained single-profile rows did not acquire the default-one metadata", grants, approvals, err)
	}

	if tag, err := pool.Raw().Exec(ctx, quorumMigrationLegacyApproveSQL, grantApprovalArgs(pending, storageTestApproval(pending))...); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("unchanged legacy SQL could not finish the retained pending request after v10", err)
	}
	assertStorageState(t, ctx, pool, pending, "approved", 2, 1)
	assertStorageState(t, ctx, pool, approved, "approved", 2, 1)
	if err := pool.Raw().QueryRow(ctx, `SELECT request_version FROM identity_impersonation.approvals WHERE tenant_id=$1 AND grant_id=$2`, string(pending.tenant), string(pending.id)).Scan(&approvals); err != nil || approvals != 1 {
		t.Fatal("legacy approval omitted its compatible request-version default", approvals, err)
	}

	positive := storageTestGrant(3)
	const positiveInsert = `INSERT INTO identity_impersonation.grants
 (tenant_id,grant_id,requester_id,target_id,request_digest,encrypted_payload,requested_at,expires_at,state,version,required_approvals)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,'pending_approval',1,2)`
	selfRequest := positive
	selfRequest.target = selfRequest.requester
	_, err = pool.Raw().Exec(ctx, positiveInsert, grantInsertArgs(selfRequest)...)
	assertRevocationSQLState(t, err, "23514")
	extended := positive
	extended.expiresAt = extended.expiresAt.Add(time.Minute)
	_, err = pool.Raw().Exec(ctx, positiveInsert, grantInsertArgs(extended)...)
	assertRevocationSQLState(t, err, "23514")
	if _, err := pool.Raw().Exec(ctx, positiveInsert, grantInsertArgs(positive)...); err != nil {
		t.Fatal("seed a positive-quorum request in the actual upgraded schema", err)
	}
	beforeRejectedWrite := quorumMigrationLegacyRows(t, ctx, pool)
	_, err = pool.Raw().Exec(ctx, quorumMigrationLegacyApproveSQL, grantApprovalArgs(positive, storageTestApproval(positive))...)
	assertRevocationSQLState(t, err, "23514")
	assertStorageState(t, ctx, pool, positive, "pending_approval", 1, 0)
	if after := quorumMigrationLegacyRows(t, ctx, pool); !reflect.DeepEqual(beforeRejectedWrite, after) {
		t.Fatal("rejected legacy final transition changed a request or inserted an approval")
	}
	var required int
	if err := pool.Raw().QueryRow(ctx, `SELECT required_approvals FROM identity_impersonation.grants WHERE tenant_id=$1 AND grant_id=$2`, string(positive.tenant), string(positive.id)).Scan(&required); err != nil || required != 2 {
		t.Fatal("rejected legacy transition changed the immutable positive threshold", required, err)
	}

}

// Remove only the two additive default columns from canonical row snapshots.
// JSONB subtraction also works before the columns exist, so the same queries
// compare every original field, including encrypted bytea custody, both times.
func quorumMigrationLegacyRows(t *testing.T, ctx context.Context, pool *database.Pool) []string {
	t.Helper()
	queries := []string{
		`SELECT coalesce(jsonb_agg(to_jsonb(r)-'required_approvals' ORDER BY tenant_id,grant_id),'[]'::jsonb)::text FROM identity_impersonation.grants r`,
		`SELECT coalesce(jsonb_agg(to_jsonb(r)-'request_version' ORDER BY tenant_id,grant_id,command_id),'[]'::jsonb)::text FROM identity_impersonation.approvals r`,
	}
	snapshot := make([]string, len(queries))
	for i, query := range queries {
		if err := pool.Raw().QueryRow(ctx, query).Scan(&snapshot[i]); err != nil {
			t.Fatal("snapshot actual retained grants and approval custody", err)
		}
	}
	return snapshot
}

// These are the unchanged single-profile writer statements from storage.go at
// ef91dd429d81c79897977f5082a7444fbb58de2c. Keep them independent of the evolving
// selected quorum writer so this test continues to exercise the old binary.
const quorumMigrationLegacyInsertSQL = `INSERT INTO identity_impersonation.grants
 (tenant_id,grant_id,requester_id,target_id,request_digest,encrypted_payload,requested_at,expires_at,state,version)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,'pending_approval',1)`

const quorumMigrationLegacyApproveSQL = `WITH accepted AS (
 UPDATE identity_impersonation.grants SET state='approved',version=2
 WHERE tenant_id=$1 AND grant_id=$2 AND requester_id=$3 AND target_id=$4
  AND request_digest=$5 AND requested_at=$6 AND expires_at=$7
  AND state='pending_approval' AND version=1 AND requested_at<=$8 AND expires_at>$8
  AND $9<>requester_id AND $9<>target_id
  AND $11<>grant_id
 RETURNING tenant_id,grant_id,requester_id,target_id,request_digest
)
INSERT INTO identity_impersonation.approvals
 (tenant_id,grant_id,requester_id,target_id,request_digest,approver_id,encrypted_payload,decided_at,command_id)
 SELECT tenant_id,grant_id,requester_id,target_id,request_digest,$9,$10,$8,$11 FROM accepted`
