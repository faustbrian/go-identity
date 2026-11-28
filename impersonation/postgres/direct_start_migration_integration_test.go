//go:build integration

package impersonationpostgres

import (
	"context"
	"reflect"
	"testing"
	"time"

	database "github.com/faustbrian/go-postgres"
)

func TestImpersonationDirectStartMigrationPreservesPopulatedPositiveHistoryPostgres(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	history, err := (DirectStartMigrationSource{}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history[:11] {
		applyRevocationMigration(t, ctx, pool, migration.UpSQL())
	}
	pending, approved := storageTestGrant(1), storageTestGrant(2)
	for _, grant := range []grantRecord{pending, approved} {
		if _, err := pool.Raw().Exec(ctx, quorumMigrationLegacyInsertSQL, grantInsertArgs(grant)...); err != nil {
			t.Fatal("seed unchanged legacy request writer", err)
		}
	}
	approval := storageTestApproval(approved)
	if _, err := pool.Raw().Exec(ctx, quorumMigrationLegacyApproveSQL, grantApprovalArgs(approved, approval)...); err != nil {
		t.Fatal("seed unchanged legacy approval writer", err)
	}
	active := activationStorageTestRow(t, approved, approval)
	if _, err := pool.Raw().Exec(ctx, activationInsertSQL, activationInsertArgs(active)...); err != nil {
		t.Fatal("seed unchanged legacy activation writer", err)
	}
	before := directStartMigrationRows(t, ctx, pool)
	applyRevocationMigration(t, ctx, pool, history[11].UpSQL())
	if after := directStartMigrationRows(t, ctx, pool); !reflect.DeepEqual(before, after) {
		t.Fatal("v12 rewrote populated positive intent, approval or activation custody")
	}
	if _, err := pool.Raw().Exec(ctx, quorumMigrationLegacyApproveSQL, grantApprovalArgs(pending, storageTestApproval(pending))...); err != nil {
		t.Fatal("v12 rejected unchanged legacy approval writer", err)
	}
	assertStorageState(t, ctx, pool, pending, "approved", 2, 1)
	legacyActive := activationStorageTestRow(t, pending, storageTestApproval(pending))
	legacyActive.commandID = storageTestApproval(storageTestGrant(99)).commandID
	legacyActive.derivedDigest.Sum[0] = 99
	if _, err := pool.Raw().Exec(ctx, activationInsertSQL, activationInsertArgs(legacyActive)...); err != nil {
		t.Fatal("v12 rejected unchanged legacy activation writer", err)
	}
	for _, version := range []int{3, 34} {
		args := directStartMigrationActiveArgs(t, storageTestGrant(uint64(20+version)))
		args[3], args[6], args[13], args[14] = string(storageTestApproval(pending).commandID), "reviewer", "1", "1"
		args[2] = string(storageTestGrant(uint64(100 + version)).id)
		args[21] = append([]byte{byte(version)}, make([]byte, 31)...)
		args[25] = version
		if _, err := pool.Raw().Exec(ctx, directStartMigrationActiveInsertSQL, args...); err != nil {
			t.Fatal("positive activation lost v11 version bound", version, err)
		}
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity_impersonation.active_grants SET state='stopped',version=version+1 WHERE tenant_id=$1 AND grant_id=$2`, args[0], args[1]); err != nil {
			t.Fatal("positive terminal transition lost exact advance", err)
		}
	}
	shortPositive := grantInsertArgs(storageTestGrant(90))
	shortPositive[7] = pending.requestedAt.Add(10 * time.Minute)
	_, err = pool.Raw().Exec(ctx, quorumMigrationLegacyInsertSQL, shortPositive...)
	assertRevocationSQLState(t, err, "23514")
}

func TestImpersonationDirectStartMigrationAllowsOnlyExactDirectLineagePostgres(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	installDirectStartMigration(t, ctx, pool)
	grant := storageTestGrant(1)
	grant.expiresAt = grant.requestedAt.Add(10 * time.Minute)
	anchor := append(grantInsertArgs(grant), "requested", 1, 0)
	for _, invalid := range []struct {
		name  string
		index int
		value any
	}{
		{"zero-pending", 8, "pending_approval"}, {"zero-approved", 8, "approved"},
		{"zero-version-two", 9, 2}, {"negative-threshold", 10, -1},
		{"direct-zero-lifetime", 7, grant.requestedAt}, {"direct-overlong-lifetime", 7, grant.requestedAt.Add(15*time.Minute + time.Microsecond)},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			args := append([]any(nil), anchor...)
			args[invalid.index] = invalid.value
			_, err := pool.Raw().Exec(ctx, directStartMigrationAnchorInsertSQL, args...)
			assertRevocationSQLState(t, err, "23514")
		})
	}
	active := directStartMigrationActiveArgs(t, grant)
	_, err := pool.Raw().Exec(ctx, directStartMigrationActiveInsertSQL, active...)
	assertRevocationSQLState(t, err, "23514")
	positive := storageTestGrant(2)
	if _, err := pool.Raw().Exec(ctx, quorumMigrationLegacyInsertSQL, grantInsertArgs(positive)...); err != nil {
		t.Fatal(err)
	}
	_, err = pool.Raw().Exec(ctx, directStartMigrationActiveInsertSQL, directStartMigrationActiveArgs(t, positive)...)
	assertRevocationSQLState(t, err, "23514")
	if _, err := pool.Raw().Exec(ctx, directStartMigrationAnchorInsertSQL, anchor...); err != nil {
		t.Fatal("valid direct original intent rejected", err)
	}
	for _, invalid := range []struct {
		name  string
		index int
		value any
	}{
		{"wrong-tenant", 0, "tenant-b"}, {"wrong-grant", 1, string(storageTestGrant(2).id)},
		{"wrong-actor", 4, "another-actor"}, {"wrong-target", 5, "another-target"},
		{"wrong-digest", 7, make([]byte, 32)}, {"wrong-start", 22, grant.requestedAt.Add(time.Second)},
		{"wrong-expiry", 23, grant.expiresAt.Add(time.Second)},
		{"partial-command", 3, string(storageTestApproval(grant).commandID)}, {"partial-reviewer", 6, "reviewer"},
		{"partial-reviewer-version", 13, "1"}, {"partial-authority-version", 14, "1"},
		{"wrong-direct-version", 25, 3}, {"terminal-insert", 24, "stopped"},
		{"missing-namespace", 15, nil}, {"activation-as-grant", 2, string(grant.id)},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			args := append([]any(nil), active...)
			args[invalid.index] = invalid.value
			_, err := pool.Raw().Exec(ctx, directStartMigrationActiveInsertSQL, args...)
			if err == nil {
				t.Fatal("invalid direct custody or original anchor accepted")
			}
		})
	}
	synthetic := append([]any(nil), active...)
	synthetic[3], synthetic[6], synthetic[13], synthetic[14] = string(storageTestApproval(grant).commandID), "reviewer", "1", "1"
	_, err = pool.Raw().Exec(ctx, directStartMigrationActiveInsertSQL, synthetic...)
	assertRevocationSQLState(t, err, "23514")
	synthetic[25] = 3
	_, err = pool.Raw().Exec(ctx, directStartMigrationActiveInsertSQL, synthetic...)
	assertRevocationSQLState(t, err, "23514")
	_, err = pool.Raw().Exec(ctx, directStartMigrationForgedApprovalSQL, string(grant.tenant), string(grant.id), string(storageTestApproval(grant).commandID))
	assertRevocationSQLState(t, err, "23514")
	_, err = pool.Raw().Exec(ctx, `UPDATE identity_impersonation.grants SET state='approved',version=2 WHERE tenant_id=$1 AND grant_id=$2`, string(grant.tenant), string(grant.id))
	assertRevocationSQLState(t, err, "23514")
	_, err = pool.Raw().Exec(ctx, `DELETE FROM identity_impersonation.grants WHERE tenant_id=$1 AND grant_id=$2`, string(grant.tenant), string(grant.id))
	assertRevocationSQLState(t, err, "23514")
	if _, err := pool.Raw().Exec(ctx, directStartMigrationActiveInsertSQL, active...); err != nil {
		t.Fatal("valid reviewer-free direct activation rejected", err)
	}
	assertStorageState(t, ctx, pool, grant, "requested", 1, 0)
}

func TestImpersonationDirectStartMigrationRetainsDirectTerminalCustodyPostgres(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	installDirectStartMigration(t, ctx, pool)
	for index, terminal := range []string{"stopped", "revoked", "expired"} {
		grant := storageTestGrant(uint64(index + 1))
		active := directStartMigrationActiveArgs(t, grant)
		active[2] = string(storageTestGrant(uint64(index + 100)).id)
		active[21] = append([]byte{byte(index + 1)}, make([]byte, 31)...)
		if _, err := pool.Raw().Exec(ctx, directStartMigrationAnchorInsertSQL, append(grantInsertArgs(grant), "requested", 1, 0)...); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, directStartMigrationActiveInsertSQL, active...); err != nil {
			t.Fatal(err)
		}
		for _, statement := range []string{
			`UPDATE identity_impersonation.active_grants SET version=3 WHERE tenant_id=$1 AND grant_id=$2`,
			`UPDATE identity_impersonation.active_grants SET state='stopped',version=3 WHERE tenant_id=$1 AND grant_id=$2`,
			`UPDATE identity_impersonation.active_grants SET state='stopped',version=2,authority_namespace='replacement' WHERE tenant_id=$1 AND grant_id=$2`,
			`DELETE FROM identity_impersonation.active_grants WHERE tenant_id=$1 AND grant_id=$2`,
		} {
			_, err := pool.Raw().Exec(ctx, statement, active[0], active[1])
			assertRevocationSQLState(t, err, "23514")
		}
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity_impersonation.active_grants SET state=$3,version=2 WHERE tenant_id=$1 AND grant_id=$2`, active[0], active[1], terminal); err != nil {
			t.Fatal("direct terminal transition rejected", terminal, err)
		}
		var state string
		var version int
		var reviewerFree bool
		if err := pool.Raw().QueryRow(ctx, `SELECT state,version,
 approval_command_id IS NULL AND approver_id IS NULL AND approver_version IS NULL AND approver_authority_version IS NULL
 FROM identity_impersonation.active_grants WHERE tenant_id=$1 AND grant_id=$2`, active[0], active[1]).Scan(&state, &version, &reviewerFree); err != nil || state != terminal || version != 2 || !reviewerFree {
			t.Fatal("direct terminal custody was not exact", state, version, reviewerFree, err)
		}
		_, err := pool.Raw().Exec(ctx, `UPDATE identity_impersonation.active_grants SET state='active',version=1 WHERE tenant_id=$1 AND grant_id=$2`, active[0], active[1])
		assertRevocationSQLState(t, err, "23514")
	}
}

func installDirectStartMigration(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	history, err := (DirectStartMigrationSource{}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		applyRevocationMigration(t, ctx, pool, migration.UpSQL())
	}
}

func directStartMigrationRows(t *testing.T, ctx context.Context, pool *database.Pool) []string {
	t.Helper()
	var snapshot []string
	for _, table := range []string{"grants", "approvals", "active_grants"} {
		var rows string
		if err := pool.Raw().QueryRow(ctx, `SELECT coalesce(jsonb_agg(to_jsonb(r) ORDER BY tenant_id,grant_id),'[]'::jsonb)::text FROM identity_impersonation.`+table+` r`).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		snapshot = append(snapshot, rows)
	}
	return snapshot
}

func directStartMigrationActiveArgs(t *testing.T, grant grantRecord) []any {
	t.Helper()
	row := activationStorageTestRow(t, grant, storageTestApproval(grant))
	row.startedAt, row.expiresAt = grant.requestedAt, grant.expiresAt
	args := activationInsertArgs(row)
	args[3], args[6], args[13], args[14] = nil, nil, nil, nil
	return append(args, "active", 1)
}

const directStartMigrationAnchorInsertSQL = `INSERT INTO identity_impersonation.grants
 (tenant_id,grant_id,requester_id,target_id,request_digest,encrypted_payload,requested_at,expires_at,state,version,required_approvals)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`

const directStartMigrationActiveInsertSQL = `INSERT INTO identity_impersonation.active_grants
 (tenant_id,grant_id,activation_command_id,approval_command_id,actor_id,target_id,approver_id,
 request_digest,scope,policy_id,policy_version,actor_version,target_version,approver_version,
 approver_authority_version,authority_namespace,parent_id,parent_version,parent_digest_key,
 parent_digest,derived_digest_key,derived_digest,started_at,expires_at,state,version)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,convert_from($9,'UTF8')::jsonb,$10,$11::text::numeric,$12::text::numeric,
 $13::text::numeric,$14::text::numeric,$15::text::numeric,$16,$17,$18::text::numeric,
 $19::text::bigint,$20,$21::text::bigint,$22,$23,$24,$25,$26)`

const directStartMigrationForgedApprovalSQL = `INSERT INTO identity_impersonation.approvals
 (tenant_id,grant_id,command_id,requester_id,target_id,request_digest,approver_id,encrypted_payload,decided_at)
 SELECT tenant_id,grant_id,$3,requester_id,target_id,request_digest,'reviewer',encrypted_payload,requested_at
 FROM identity_impersonation.grants WHERE tenant_id=$1 AND grant_id=$2`
