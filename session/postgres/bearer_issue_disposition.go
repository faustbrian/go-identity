package postgres

import (
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// Installation is atomic. A partial optional projection is unavailable, never
// interpreted as an old installation with no alias payloads to dispose.
// #nosec G101 -- migration or guard SQL, not a credential.
const bearerAliasInstalledSQL = `SELECT CASE
 WHEN pg_catalog.to_regclass($1::text) IS NULL AND pg_catalog.to_regclass($2::text) IS NULL THEN false
 WHEN pg_catalog.to_regclass($1::text) IS NOT NULL AND pg_catalog.to_regclass($2::text) IS NOT NULL THEN true
 END`

func bearerAliasInstalled(ctx context.Context, reader snapshotSweepStorageReader, schema string) (bool, error) {
	var installed bool
	if err := reader.QueryRow(ctx, bearerAliasInstalledSQL, schema+".bearer_aliases", schema+".bearer_alias_payloads").Scan(&installed); err != nil || ctx.Err() != nil {
		return false, readError(ctx, err)
	}
	return installed, nil
}

func hasBearerAliasPayloads(ctx context.Context, reader snapshotSweepStorageReader, schema, tenant, user string) (bool, error) {
	var remaining bool
	err := reader.QueryRow(ctx, bearerAliasPayloadRemainingSQL(schema), tenant, user).Scan(&remaining)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil || ctx.Err() != nil {
		return false, readError(ctx, err)
	}
	return remaining, nil
}

func bearerAliasPayloadRemainingSQL(schema string) string {
	return `SELECT true FROM ` + schema + `.bearer_alias_payloads WHERE tenant_id=$1 AND user_id=$2 ORDER BY expires_at,command_id LIMIT 1`
}

func bearerAliasExpiryRemainingSQL(schema string) string {
	return `SELECT expires_at FROM ` + schema + `.bearer_alias_payloads WHERE tenant_id=$1 AND user_id=$2 AND expires_at<=$3 ORDER BY expires_at,command_id LIMIT 1`
}

func bearerAliasExpiryDisposeSQL(schema string) string {
	return `WITH candidates AS MATERIALIZED (
 SELECT command_id FROM ` + schema + `.bearer_alias_payloads
 WHERE tenant_id=$1 AND user_id=$2 AND expires_at<=$3
 ORDER BY expires_at,command_id LIMIT $4
), locked AS MATERIALIZED (
 SELECT p.command_id FROM ` + schema + `.bearer_alias_payloads p JOIN candidates c USING(command_id)
 WHERE p.tenant_id=$1 AND p.user_id=$2 AND p.expires_at<=$3
 ORDER BY p.command_id FOR UPDATE OF p SKIP LOCKED
), deleted AS (
 DELETE FROM ` + schema + `.bearer_alias_payloads p USING locked l
 WHERE p.tenant_id=$1 AND p.user_id=$2 AND p.command_id=l.command_id AND p.expires_at<=$3 RETURNING p.command_id
) SELECT (SELECT count(*) FROM candidates),(SELECT count(*) FROM deleted)`
}

func bearerAliasAnonymizeDisposeSQL(schema string) string {
	return `WITH candidates AS MATERIALIZED (
 SELECT command_id FROM ` + schema + `.bearer_alias_payloads
 WHERE tenant_id=$1 AND user_id=$2 ORDER BY expires_at,command_id LIMIT $3::integer
 FOR UPDATE
), deleted AS (
 DELETE FROM ` + schema + `.bearer_alias_payloads p USING candidates c
 WHERE p.tenant_id=$1 AND p.user_id=$2 AND p.command_id=c.command_id RETURNING p.command_id
) SELECT count(*) FROM deleted`
}

// The existing cleanup command owns this mutation and its work quota. Retained
// command/digest commitments are not lookup payloads and are never deleted here.
func (r *Repository) disposeExpiredBearerAliases(ctx context.Context, w kernel.Work, b identity.CommandBinding, now time.Time, limit uint32) (considered uint32, lag time.Duration, err error) {
	// Work intentionally permits only DML, not LOCK TABLE. A constant-false
	// UPDATE acquires the same ROW EXCLUSIVE installation fence without
	// touching a session or running a row trigger. Migration takes a conflicting
	// short SHARE ROW EXCLUSIVE lock before exposing the optional projections.
	if _, err = w.Exec(ctx, bearerAliasInstallationFenceSQL(r.schema)); err != nil {
		return 0, 0, err
	}
	rows, err := w.Query(ctx, bearerAliasInstalledSQL, r.schema+".bearer_aliases", r.schema+".bearer_alias_payloads")
	if err != nil {
		return 0, 0, err
	}
	var installed bool
	err = readSessionAdmission(rows, &installed)
	rows.Close()
	if err != nil {
		return 0, 0, err
	}
	if !installed {
		return 0, 0, nil
	}
	rows, err = w.Query(ctx, bearerAliasExpiryDisposeSQL(r.schema), string(b.TenantID), string(b.UserID), now, int64(limit))
	if err != nil {
		return 0, 0, err
	}
	var candidates, deleted int64
	if !rows.Next() {
		rows.Close()
		return 0, 0, identity.UnavailableError{}
	}
	err = rows.Scan(&candidates, &deleted)
	if rows.Next() || rows.Err() != nil {
		err = identity.UnavailableError{}
	}
	rows.Close()
	if err != nil || candidates < 0 || candidates > int64(limit) || deleted < 0 || deleted > candidates {
		return 0, 0, identity.UnavailableError{}
	}
	rows, err = w.Query(ctx, bearerAliasExpiryRemainingSQL(r.schema), string(b.TenantID), string(b.UserID), now)
	if err != nil {
		return 0, 0, err
	}
	var oldest time.Time
	if rows.Next() {
		err = rows.Scan(&oldest)
		if rows.Next() {
			err = identity.UnavailableError{}
		}
	}
	if rows.Err() != nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return 0, 0, err
	}
	if !oldest.IsZero() {
		if oldest.After(now) {
			return 0, 0, identity.UnavailableError{}
		}
		lag = min(now.Sub(oldest), maximumCleanupLag)
	}
	return uint32(candidates), lag, nil
}
