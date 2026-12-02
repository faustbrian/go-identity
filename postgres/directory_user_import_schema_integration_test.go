//go:build integration

package postgres

import (
	"errors"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestDirectoryUserImportMigrationPreservesPopulatedCanonicalUsers(t *testing.T) {
	ctx, pool, _ := newAccountAuthorityStore(t)
	const userID = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a',$1,'active',3)`, userID); err != nil {
		t.Fatal("populate pre-existing canonical user", err)
	}
	var relationExists bool
	if err := pool.Raw().QueryRow(ctx, `SELECT to_regclass('identity.directory_user_imports') IS NOT NULL`).Scan(&relationExists); err != nil || relationExists {
		t.Fatal("existing migration history changed without opt-in", err)
	}
	base := AccountMigrationSource{Base: CredentialMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}, Version: 12}
	const importVersion migrations.Version = 13
	history, err := (DirectoryUserImportMigrationSource{Base: base, Version: importVersion}).Load(ctx)
	if err != nil || len(history) == 0 || history[len(history)-1].Version() != importVersion {
		t.Fatal("load the optional forward migration", err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal("begin migration", err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, history[len(history)-1].UpSQL()); err != nil {
		t.Fatal("install opt-in mapping on a populated database", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit opt-in mapping", err)
	}
	var canonical, status, version string
	if err := pool.Raw().QueryRow(ctx, `SELECT user_id,status,version::text FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, "tenant-a", userID).Scan(&canonical, &status, &version); err != nil || canonical != userID || status != "active" || version != "3" {
		t.Fatal("opt-in migration rewrote canonical user or lifecycle version", err)
	}

	// This verifies database integrity for the new relation; these direct
	// writes do not exercise or authorize the consumer import command.
	insert := func(tenant, source, external, user, sourceVersion string, state int16) error {
		_, err := pool.Raw().Exec(ctx, `INSERT INTO identity.directory_user_imports(tenant_id,source_id,external_id,user_id,source_version,source_state)
VALUES($1,$2,$3,$4,$5::text::numeric,$6)`, tenant, source, external, user, sourceVersion, state)
		return err
	}
	if err := insert("tenant-a", "test-directory", "alice-key", userID, "18446744073709551615", 1); err != nil {
		t.Fatal("rejects a bounded source version or exact canonical ULID", err)
	}
	if err := insert("tenant-b", "test-directory", "alice-key", "owner", "8", 2); err != nil {
		t.Fatal("second tenant or terminal source state was rejected", err)
	}
	for _, tc := range []struct {
		name, tenant, source, external, user, version, want string
		state                                               int16
	}{
		{"same source key cannot change user", "tenant-a", "test-directory", "alice-key", "owner", "55", "23505", 1},
		{"another source cannot bind this user", "tenant-a", "second-directory", "different-key", userID, "6", "23505", 1},
		{"foreign tenant cannot own the user", "tenant-b", "test-directory", "foreign-key", userID, "1", "23503", 1},
		{"invalid state", "tenant-a", "test-directory", "unknown-state", "owner", "1", "23514", 3},
		{"out of range version", "tenant-a", "test-directory", "unknown-version", "owner", "18446744073709551616", "23514", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var invalid *pgconn.PgError
			err := insert(tc.tenant, tc.source, tc.external, tc.user, tc.version, tc.state)
			if !errors.As(err, &invalid) || invalid.Code != tc.want {
				t.Fatal("mapping invariant not enforced by the owning schema", err)
			}
		})
	}
	var sourceVersion string
	if err := pool.Raw().QueryRow(ctx, `SELECT user_id,source_version::text FROM identity.directory_user_imports WHERE tenant_id=$1 AND source_id=$2 AND external_id=$3`, "tenant-a", "test-directory", "alice-key").Scan(&canonical, &sourceVersion); err != nil || canonical != userID || sourceVersion != "18446744073709551615" {
		t.Fatal("denied writes changed retained source binding", err)
	}
}
