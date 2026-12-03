//go:build integration

package postgres

import (
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestLifecyclePositionPopulatedAccessPath(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	for _, statement := range []string{userSchemaSQL, lifecyclePositionSchemaSQL, `
INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT 'tenant-'||(n % 8)::text,'user-'||n::text,'active',1 FROM generate_series(1,32000) n;
INSERT INTO identity.lifecycle_positions(tenant_id,user_id,position)
 SELECT tenant_id,user_id,1 FROM identity.users WHERE tenant_id NOT IN ('tenant-6','tenant-7');
ANALYZE identity.users; ANALYZE identity.lifecycle_positions;`} {
		if _, err := pool.Raw().Exec(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct{ name, tenant, user string }{
		{"existing position", "tenant-0", "user-32000"},
		{"first committed event", "tenant-7", "user-31999"},
		{"missing native user", "tenant-7", "user-absent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for range 3 {
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				rows, err := tx.Query(ctx, "EXPLAIN (ANALYZE, BUFFERS) "+advanceLifecyclePositionSQL, tc.tenant, tc.user, int32(1))
				if err != nil {
					_ = tx.Rollback(ctx)
					t.Fatal(err)
				}
				var plan strings.Builder
				for rows.Next() {
					var line string
					if err := rows.Scan(&line); err != nil {
						rows.Close()
						_ = tx.Rollback(ctx)
						t.Fatal(err)
					}
					plan.WriteString(line + "\n")
				}
				queryErr := rows.Err()
				rows.Close()
				if err := tx.Rollback(ctx); err != nil || queryErr != nil {
					t.Fatal("position plan execution or rollback failed", err, queryErr)
				}
				got := plan.String()
				if !strings.Contains(got, "users_pkey") || !strings.Contains(got, "lifecycle_positions_pkey") || strings.Contains(got, "Seq Scan") {
					t.Fatal("position mutation lost its point-index access", got)
				}
				t.Log(got)
			}
		})
	}
	for _, tc := range []struct {
		name, tenant, user string
		present            bool
	}{
		{"privacy read existing", "tenant-0", "user-32000", true},
		{"privacy read untracked", "tenant-7", "user-31999", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var position string
			err := pool.Raw().QueryRow(ctx, privacyLifecycleSequenceSQL, tc.tenant, tc.user).Scan(&position)
			if tc.present && (err != nil || position != "1") || !tc.present && !errors.Is(err, pgx.ErrNoRows) {
				t.Fatal("privacy read selected a different subject frontier", err)
			}
			for range 3 {
				rows, err := pool.Raw().Query(ctx, "EXPLAIN (ANALYZE, BUFFERS) "+privacyLifecycleSequenceSQL, tc.tenant, tc.user)
				if err != nil {
					t.Fatal(err)
				}
				lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
				if err != nil {
					t.Fatal(err)
				}
				plan := strings.Join(lines, "\n")
				if !strings.Contains(plan, "Index Scan using lifecycle_positions_pkey") || strings.Contains(plan, "Seq Scan") {
					t.Fatal("privacy position lookup lost its exact point index", plan)
				}
				t.Log(plan)
			}
		})
	}
	// The native numeric domain must retain the full unsigned range without
	// passing through signed casts or wrapping at exhaustion.
	const tenant, user = "tenant-0", "user-32000"
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.lifecycle_positions SET position=18446744073709551614 WHERE tenant_id=$1 AND user_id=$2`, tenant, user); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, advanceLifecyclePositionSQL, tenant, user, int32(1)); err != nil {
		t.Fatal("maximum unsigned position could not commit", err)
	}
	_, err := pool.Raw().Exec(ctx, advanceLifecyclePositionSQL, tenant, user, int32(1))
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatal("position overflow was not rejected by the native domain", err)
	}
	var position string
	if err := pool.Raw().QueryRow(ctx, `SELECT position::text FROM identity.lifecycle_positions WHERE tenant_id=$1 AND user_id=$2`, tenant, user).Scan(&position); err != nil || position != "18446744073709551615" {
		t.Fatal("rejected overflow changed the persisted position", position, err)
	}
}
