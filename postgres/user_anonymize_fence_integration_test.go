//go:build integration

package postgres

import (
	"errors"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestUserAnonymizeFenceIntegration(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	db := stdlib.OpenDBFromPool(pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal("create migration backend", err)
	}
	install := func(source migrations.Source) {
		t.Helper()
		runner, err := migrations.NewRunner(source, backend)
		if err != nil {
			t.Fatal("create migration runner", err)
		}
		if _, err := runner.Up(ctx); err != nil {
			t.Fatal("apply user anonymization fence history", err)
		}
	}
	base := PrivacyExportMigrationSource{
		Base:    StatusMigrationSource{Base: MigrationSource{}, Version: 10},
		Version: 11,
	}
	install(base)
	const tenant, user, otherUser = "anonymize-fence", "pending-user", "ordinary-user"
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users
 (tenant_id,user_id,status,version,authority_version,privacy_epoch,privacy_disposition)
 VALUES($1,$2,'active',7,3,2,'idle'),($1,$3,'active',9,4,5,'idle')`, tenant, user, otherUser); err != nil {
		t.Fatal("create ordinary idle users", err)
	}
	readRow := func(id string) string {
		t.Helper()
		var row string
		if err := pool.Raw().QueryRow(ctx, `SELECT row_to_json(u)::text FROM identity.users u
 WHERE tenant_id=$1 AND user_id=$2`, tenant, id).Scan(&row); err != nil {
			t.Fatal("read exact user row", err)
		}
		return row
	}
	assertState := func(id, wantStatus, wantDisposition string) {
		t.Helper()
		var status, disposition string
		if err := pool.Raw().QueryRow(ctx, `SELECT status,privacy_disposition FROM identity.users
 WHERE tenant_id=$1 AND user_id=$2`, tenant, id).Scan(&status, &disposition); err != nil {
			t.Fatal("read user authentication and privacy state", err)
		}
		if status != wantStatus || disposition != wantDisposition {
			t.Fatalf("user state is %q/%q; want %q/%q", status, disposition, wantStatus, wantDisposition)
		}
	}
	before, otherBefore := readRow(user), readRow(otherUser)
	install(UserAnonymizeFenceMigrationSource{Base: base, Version: 12, ValidationVersion: 13})
	if readRow(user) != before || readRow(otherUser) != otherBefore {
		t.Fatal("installing and validating the fence changed an existing idle user")
	}
	assertState(user, "active", "idle")
	assertState(otherUser, "active", "idle")

	for _, status := range []string{"suspended", "active"} {
		tag, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET status=$3
 WHERE tenant_id=$1 AND user_id=$2`, tenant, user, status)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("ordinary idle status transition was rejected", err)
		}
		assertState(user, status, "idle")
	}
	if tag, err := pool.Raw().Exec(ctx, `UPDATE identity.users
 SET status='suspended',privacy_disposition='anonymization-pending'
 WHERE tenant_id=$1 AND user_id=$2`, tenant, user); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("atomic pending anonymization state was rejected", err)
	}
	assertState(user, "suspended", "anonymization-pending")
	pending := readRow(user)

	_, err = pool.Raw().Exec(ctx, `UPDATE identity.users SET status='active'
 WHERE tenant_id=$1 AND user_id=$2`, tenant, user)
	constraint, ok := errors.AsType[*pgconn.PgError](err)
	if !ok || constraint.Code != "23514" || constraint.ConstraintName != "identity_users_privacy_active_requires_idle" {
		t.Fatal("pending anonymization was not protected by the named check constraint", err)
	}
	if readRow(user) != pending {
		t.Fatal("rejected status-only restore changed the pending user")
	}
	assertState(user, "suspended", "anonymization-pending")

	// This is schema compatibility, not a cascade terminalization command.
	if tag, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET status='anonymized'
 WHERE tenant_id=$1 AND user_id=$2`, tenant, user); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("existing non-active anonymized status was rejected", err)
	}
	assertState(user, "anonymized", "anonymization-pending")
	if readRow(otherUser) != otherBefore {
		t.Fatal("single-user transitions changed another ordinary idle user")
	}
}
