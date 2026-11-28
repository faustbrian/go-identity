//go:build integration

package impersonationpostgres

import (
	"context"
	"reflect"
	"testing"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

func TestGrantInventorySearchMigrationConcurrentPreservesPriorHistoryAndWritersPostgres(t *testing.T) {
	for _, profile := range []struct {
		name   string
		source migrations.Source
	}{
		{"fixed", DenialMigrationSource{}},
		{"mixed", DirectStartMigrationSource{}},
	} {
		t.Run(profile.name, func(t *testing.T) {
			ctx, pool := newImpersonationStorageDatabase(t)
			history := m24Must(profile.source.Load(ctx))
			for _, step := range history {
				applyRevocationMigration(t, ctx, pool, step.UpSQL())
			}
			pending, approved := storageTestGrant(1), storageTestGrant(2)
			for _, grant := range []grantRecord{pending, approved} {
				m24Exec(t, ctx, pool, quorumMigrationLegacyInsertSQL, grantInsertArgs(grant)...)
			}
			approval := storageTestApproval(approved)
			m24Exec(t, ctx, pool, quorumMigrationLegacyApproveSQL, grantApprovalArgs(approved, approval)...)
			active := activationStorageTestRow(t, approved, approval)
			m24Exec(t, ctx, pool, activationInsertSQL, activationInsertArgs(active)...)
			before := directStartMigrationRows(t, ctx, pool)

			search := m24Must((GrantInventorySearchMigrationSource{}).Load(ctx))
			for i, step := range search {
				applyInventoryIndexAlongsideWriter(t, ctx, pool, step, storageTestGrant(uint64(100+i)))
				assertInventorySearchIndex(t, ctx, pool, step.Name())
			}
			if !reflect.DeepEqual(before, directStartMigrationRows(t, ctx, pool)) {
				t.Fatal("search installation rewrote retained grant, approval, or activation custody")
			}
			if again := m24Must(profile.source.Load(ctx)); !reflect.DeepEqual(history, again) {
				t.Fatal("search installation changed the selected lifecycle history")
			}
			m24Exec(t, ctx, pool, quorumMigrationLegacyApproveSQL, grantApprovalArgs(pending, storageTestApproval(pending))...)
			assertStorageState(t, ctx, pool, pending, "approved", 2, 1)
			legacyActive := activationStorageTestRow(t, pending, storageTestApproval(pending))
			legacyActive.commandID = storageTestApproval(storageTestGrant(99)).commandID
			legacyActive.derivedDigest.Sum[0] = 99
			m24Exec(t, ctx, pool, activationInsertSQL, activationInsertArgs(legacyActive)...)
			fresh := storageTestGrant(200)
			m24Exec(t, ctx, pool, quorumMigrationLegacyInsertSQL, grantInsertArgs(fresh)...)
			assertStorageState(t, ctx, pool, fresh, "pending_approval", 1, 0)
			_, err := pool.Raw().Exec(ctx, search[0].UpSQL())
			assertRevocationSQLState(t, err, "42P07")
		})
	}
}

// An existing write transaction forces CREATE INDEX CONCURRENTLY to wait for
// its virtual transaction ID. Observing that exact wait, then completing another
// legacy write on the held transaction, distinguishes a concurrent build from
// ordinary CREATE INDEX, which would instead wait for a relation lock.
func applyInventoryIndexAlongsideWriter(t *testing.T, ctx context.Context, pool *database.Pool, step migrations.Migration, grant grantRecord) {
	t.Helper()
	writer := m24Must(pool.Raw().Begin(ctx))
	defer func() { _ = writer.Rollback(ctx) }()
	if _, err := writer.Exec(ctx, quorumMigrationLegacyInsertSQL, grantInsertArgs(grant)...); err != nil {
		t.Fatal("begin preexisting legacy writer", err)
	}
	builder := m24Must(pool.Raw().Acquire(ctx))
	builderPID := int32(builder.Conn().PgConn().PID())
	buildCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() {
		_, err := builder.Exec(buildCtx, step.UpSQL())
		done <- err
	}()
	joined := false
	defer func() {
		cancel()
		if !joined {
			<-done
		}
		builder.Release()
	}()
	waitCtx, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		err := pool.Raw().QueryRow(waitCtx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND query=$2 AND state='active' AND wait_event_type='Lock' AND wait_event='virtualxid')`, builderPID, step.UpSQL()).Scan(&waiting)
		if err != nil {
			t.Fatal("observe actual concurrent index waiting on prior writer", err)
		}
		if waiting {
			break
		}
		select {
		case err := <-done:
			joined = true
			t.Fatal("index did not wait for the existing writer as a concurrent build", err)
		case <-waitCtx.Done():
			t.Fatal("concurrent build did not expose the expected virtual-transaction wait", waitCtx.Err())
		case <-ticker.C:
		}
	}
	writeCtx, stopWrite := context.WithTimeout(ctx, 2*time.Second)
	defer stopWrite()
	if tag, err := writer.Exec(writeCtx, quorumMigrationLegacyApproveSQL, grantApprovalArgs(grant, storageTestApproval(grant))...); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("concurrent index blocked the existing legacy writer", err)
	}
	if err := writer.Rollback(ctx); err != nil {
		t.Fatal("release preexisting writer after proving progress", err)
	}
	if err := <-done; err != nil {
		joined = true
		t.Fatal("complete real concurrent index outside a transaction", err)
	}
	joined = true
}

func assertInventorySearchIndex(t *testing.T, ctx context.Context, pool *database.Pool, name string) {
	t.Helper()
	var valid, ready, nonunique, plain, cOrder bool
	var columns int
	err := pool.Raw().QueryRow(ctx, `SELECT i.indisvalid,i.indisready,NOT i.indisunique,
 i.indexprs IS NULL AND i.indpred IS NULL,i.indnkeyatts,
 (SELECT bool_and(c.collname='C') FROM unnest(i.indcollation) x(oid) JOIN pg_collation c ON c.oid=x.oid)
 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid
 JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='identity_impersonation' AND c.relname=$1
 AND i.indrelid='identity_impersonation.grants'::regclass`, name).Scan(&valid, &ready, &nonunique, &plain, &columns, &cOrder)
	if err != nil || !valid || !ready || !nonunique || !plain || columns != 3 || !cOrder {
		t.Fatal("search index is invalid, partial, unique, or lost the existing C ordering", name, err)
	}
}

func TestGrantInventorySearchMigrationOfflineRollsBackAtomicallyPostgres(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	installImpersonationStorage(t, ctx, pool)
	grant := storageTestGrant(1)
	m24Exec(t, ctx, pool, grantInsertSQL, grantInsertArgs(grant)...)
	history := m24Must((GrantInventorySearchMigrationSource{}).LoadOffline(ctx))
	tx := m24Must(pool.Raw().Begin(ctx))
	defer func() { _ = tx.Rollback(ctx) }()
	for _, step := range history {
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("offline history must run inside one atomic transaction", err)
		}
	}
	var lockTimeout string
	if err := tx.QueryRow(ctx, `SHOW lock_timeout`).Scan(&lockTimeout); err != nil || lockTimeout != "5s" {
		t.Fatal("offline index acquisition is not bounded locally", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal("rollback offline installation", err)
	}
	var indexes int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM pg_indexes WHERE schemaname='identity_impersonation' AND indexname IN ('grant_inventory_by_actor','grant_inventory_by_target')`).Scan(&indexes); err != nil || indexes != 0 {
		t.Fatal("rolled back offline installation retained partial indexes", err)
	}
	tx = m24Must(pool.Raw().Begin(ctx))
	defer func() { _ = tx.Rollback(ctx) }()
	for _, step := range history {
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("retry offline installation after atomic rollback", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit explicit offline installation", err)
	}
	for _, step := range history {
		assertInventorySearchIndex(t, ctx, pool, step.Name())
	}
	assertStorageState(t, ctx, pool, grant, "pending_approval", 1, 0)
}
