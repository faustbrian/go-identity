package postgres

import (
	"context"
	"errors"
	"math"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// The caller owns the admitted, unheld anonymization Work and must roll it
// back on error. This phase removes only live payloads and their native FK
// dependants; families and retained command/digest evidence are not payloads.
func (r *Repository) pruneAnonymizedSessionPayloads(ctx context.Context, tx pgx.Tx, tenant identity.TenantID, subject identity.UserID, limit int) (removed int, remaining bool, err error) {
	if ctx == nil || tx == nil || r == nil || r.schema == "" || !scopeID(string(tenant)) || !scopeID(string(subject)) || limit < 1 || limit > math.MaxInt32 {
		return 0, false, identity.InvalidInputError{Field: "user_anonymize_session_payload"}
	}
	// TransferMigrationSource installs its optional session FKs under a
	// conflicting table lock. Lock before probing so an absent suffix cannot
	// be installed between this observation and payload deletion.
	if _, err := tx.Exec(ctx, anonymizedSessionPayloadLockSQL(r.schema)); err != nil {
		return 0, false, readError(ctx, err)
	}
	var transferInstalled bool
	if err := tx.QueryRow(ctx, anonymizedSessionPayloadTransferInstalledSQL, r.schema+".session_transfer_links").Scan(&transferInstalled); err != nil {
		return 0, false, readError(ctx, err)
	}
	aliasesInstalled, err := bearerAliasInstalled(ctx, tx, r.schema)
	if err != nil {
		return 0, false, err
	}
	aliasRemoved := 0
	if aliasesInstalled {
		if err := tx.QueryRow(ctx, bearerAliasAnonymizeDisposeSQL(r.schema), string(tenant), string(subject), int32(limit)).Scan(&aliasRemoved); err != nil || aliasRemoved < 0 || aliasRemoved > limit {
			return 0, false, readError(ctx, err)
		}
		if aliasRemoved == limit {
			var next string
			err := tx.QueryRow(ctx, anonymizedSessionPayloadRemainingSQL(r.schema), string(tenant), string(subject)).Scan(&next)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return 0, false, readError(ctx, err)
			}
			aliasesRemain, aliasErr := hasBearerAliasPayloads(ctx, tx, r.schema, string(tenant), string(subject))
			if aliasErr != nil {
				return 0, false, aliasErr
			}
			return aliasRemoved, err == nil || aliasesRemain, nil
		}
		limit -= aliasRemoved
	}
	rows, err := tx.Query(ctx, anonymizedSessionPayloadCandidatesSQL(r.schema), string(tenant), string(subject), int32(limit))
	if err != nil {
		return 0, false, readError(ctx, err)
	}
	candidates, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, false, readError(ctx, err)
	}
	if len(candidates) > limit {
		return 0, false, identity.UnavailableError{}
	}
	if transferInstalled && len(candidates) != 0 {
		// TransferMigrationSource permits unbounded source fan-out. Drain a
		// shared bounded link batch before deleting any anchor, whose FOR UPDATE
		// lock prevents later FK-backed link insertions in this transaction.
		deleted, err := tx.Exec(ctx, anonymizedSessionPayloadTransferDeleteSQL(r.schema), string(tenant), candidates, int32(limit))
		if err != nil {
			return 0, false, readError(ctx, err)
		}
		if deleted.RowsAffected() > int64(limit) {
			return 0, false, identity.UnavailableError{}
		}
	}
	rows, err = tx.Query(ctx, anonymizedSessionPayloadDeleteSQL(r.schema, transferInstalled), string(tenant), string(subject), candidates)
	if err != nil {
		return 0, false, readError(ctx, err)
	}
	var ids []string
	var versions []int64
	var digests [][]byte
	for rows.Next() {
		var id string
		var version int64
		var digest []byte
		if err := rows.Scan(&id, &version, &digest); err != nil {
			rows.Close()
			return 0, false, readError(ctx, err)
		}
		if len(ids) == limit {
			rows.Close()
			return 0, false, identity.UnavailableError{}
		}
		ids, versions, digests = append(ids, id), append(versions, version), append(digests, digest)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return 0, false, readError(ctx, err)
	}
	if len(ids) != 0 {
		// RotationMigrationSource's BEFORE DELETE trigger retires each original
		// digest. A separate statement observes those writes and rejects missing,
		// foreign or nonterminal claims instead of treating deletion as proof.
		var retired int64
		err := tx.QueryRow(ctx, anonymizedSessionPayloadClaimsSQL(r.schema), string(tenant), ids, versions, digests).Scan(&retired)
		if err != nil {
			return 0, false, readError(ctx, err)
		}
		if retired != int64(len(ids)) {
			return 0, false, identity.UnavailableError{}
		}
	}
	var next string
	err = tx.QueryRow(ctx, anonymizedSessionPayloadRemainingSQL(r.schema), string(tenant), string(subject)).Scan(&next)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return 0, false, readError(ctx, err)
	}
	aliasesRemain := false
	if aliasesInstalled {
		aliasesRemain, err = hasBearerAliasPayloads(ctx, tx, r.schema, string(tenant), string(subject))
		if err != nil {
			return 0, false, err
		}
	}
	return aliasRemoved + len(ids), next != "" || aliasesRemain, nil
}

func anonymizedSessionPayloadLockSQL(schema string) string {
	return `LOCK TABLE ` + schema + `.sessions IN ROW EXCLUSIVE MODE`
}

const anonymizedSessionPayloadTransferInstalledSQL = `SELECT to_regclass($1::text) IS NOT NULL`

func anonymizedSessionPayloadCandidatesSQL(schema string) string {
	return `SELECT session_id FROM ` + schema + `.sessions
 WHERE tenant_id=$1 AND user_id=$2
 ORDER BY session_id LIMIT $3::integer FOR UPDATE`
}

// TestAnonymizedSessionPayloadQueriesAtScale found broad equality-only probes.
// Land in source-index order before limiting; only then filter exact sources.
// Following-source rows may be inspected, but are never locked or deleted.
func anonymizedSessionPayloadTransferDeleteSQL(schema string) string {
	return `WITH selected AS MATERIALIZED (
 SELECT l.child_session_id,l.source_session_id FROM unnest($2::text[]) AS s(source_session_id)
 CROSS JOIN LATERAL (
  SELECT child_session_id,source_session_id FROM ` + schema + `.session_transfer_links
  WHERE tenant_id=$1 AND source_session_id>=s.source_session_id
  ORDER BY source_session_id LIMIT $3::integer
 ) l
 WHERE l.source_session_id=s.source_session_id
 LIMIT $3::integer
)
DELETE FROM ` + schema + `.session_transfer_links l USING selected p
 WHERE l.tenant_id=$1 AND l.child_session_id=p.child_session_id
 AND l.source_session_id=p.source_session_id`
}

func anonymizedSessionPayloadDeleteSQL(schema string, transferInstalled bool) string {
	transferGuard := ""
	if transferInstalled {
		transferGuard = `
 AND NOT EXISTS(SELECT 1 FROM (
  SELECT l.source_session_id FROM ` + schema + `.session_transfer_links l
  WHERE l.tenant_id=s.tenant_id AND l.source_session_id>=s.session_id
  ORDER BY l.source_session_id LIMIT 1
 ) outgoing WHERE outgoing.source_session_id=s.session_id)`
	}
	return `DELETE FROM ` + schema + `.sessions s USING unnest($3::text[]) AS p(session_id)
 WHERE s.tenant_id=$1 AND s.user_id=$2 AND s.session_id=p.session_id
 ` + transferGuard + `
 RETURNING s.session_id,s.digest_version,s.digest`
}

func anonymizedSessionPayloadClaimsSQL(schema string) string {
	return `SELECT count(*)
 FROM unnest($2::text[],$3::bigint[],$4::bytea[]) AS d(session_id,digest_version,digest)
 JOIN ` + schema + `.token_claims t
 ON t.tenant_id=$1 AND t.digest_version=d.digest_version AND t.digest=d.digest
 AND t.session_id=d.session_id AND t.retired`
}

func anonymizedSessionPayloadRemainingSQL(schema string) string {
	// An ordered projection preserves the owner-index landing; EXISTS could
	// discard that order and chose a dense-partition scan in the scale fixture.
	return `SELECT session_id FROM ` + schema + `.sessions
 WHERE tenant_id=$1 AND user_id=$2 ORDER BY session_id LIMIT 1`
}
