//go:build integration

package impersonationpostgres

import (
	"encoding/json"
	"fmt"
	"testing"
)

// TestImpersonationNarrowProfilesUpgradeToReasonRetention proves that a
// deployment populated on a narrower profile prefix (self-stop v6, denial v9
// or quorum lifecycle v11) upgrades in place to the reason-retention v13
// schema without changing any retained row, and keeps accepting writes.
func TestImpersonationNarrowProfilesUpgradeToReasonRetention(t *testing.T) {
	for _, prefix := range []int{6, 9, 11} {
		t.Run(fmt.Sprintf("v%d", prefix), func(t *testing.T) {
			ctx, pool := newImpersonationStorageDatabase(t)
			history, err := (ReasonRetentionMigrationSource{}).Load(ctx)
			if err != nil || len(history) != 13 {
				t.Fatal("complete reason-retention history required", err)
			}
			for _, migration := range history[:prefix] {
				applyRevocationMigration(t, ctx, pool, migration.UpSQL())
			}
			pending, approved := storageTestGrant(1), storageTestGrant(2)
			active, revoked := storageTestGrant(3), storageTestGrant(4)
			for _, grant := range []grantRecord{pending, approved, active, revoked} {
				if _, err := pool.Raw().Exec(ctx, grantInsertSQL, grantInsertArgs(grant)...); err != nil {
					t.Fatal("populate", err)
				}
			}
			for _, grant := range []grantRecord{approved, active} {
				if _, err := pool.Raw().Exec(ctx, grantApproveSQL, grantApprovalArgs(grant, storageTestApproval(grant))...); err != nil {
					t.Fatal("populate approval", err)
				}
			}
			activation := activationStorageTestRow(t, active, storageTestApproval(active))
			if _, err := pool.Raw().Exec(ctx, activationInsertSQL, activationInsertArgs(activation)...); err != nil {
				t.Fatal("populate activation", err)
			}
			if _, err := pool.Raw().Exec(ctx, revocationTestInsertSQL, revocationTestArgs(revoked, 1)...); err != nil {
				t.Fatal("populate revocation", err)
			}
			before := denialMigrationHistorySnapshot(t, ctx, pool)
			for _, migration := range history[prefix:] {
				applyRevocationMigration(t, ctx, pool, migration.UpSQL())
			}
			after := denialMigrationHistorySnapshot(t, ctx, pool)
			for index := range before {
				var was, is []map[string]any
				if json.Unmarshal([]byte(before[index]), &was) != nil || json.Unmarshal([]byte(after[index]), &is) != nil || len(was) != len(is) {
					t.Fatal("upgrade changed the retained row set", index)
				}
				for row := range was {
					for key, value := range was[row] {
						if fmt.Sprint(is[row][key]) != fmt.Sprint(value) {
							t.Fatal("upgrade changed a retained value", index, key)
						}
					}
				}
			}
			// The live pending grant still accepts its approval after upgrade.
			if _, err := pool.Raw().Exec(ctx, grantApproveSQL, grantApprovalArgs(pending, storageTestApproval(pending))...); err != nil {
				t.Fatal("upgraded schema refused a live pending approval", err)
			}
		})
	}
}
