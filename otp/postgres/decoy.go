package postgres

import (
	"context"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// decoyGuardBody is guard_otp_decoy's exact installed body, which readiness
// compares so a changed or replaced guard fails closed.
func decoyGuardBody() string {
	const marker = "$guard$"
	start := strings.Index(decoySchemaSQL, marker) + len(marker)
	end := strings.Index(decoySchemaSQL[start:], marker)
	return decoySchemaSQL[start : start+end]
}

// RequireDecoyStorage verifies DecoyMigrationSource in schema: the decoy
// column, guard_otp_decoy's exact body, the decoy guard trigger, the challenge
// guard split into INSERT/UPDATE and a conditional DELETE trigger, and the
// valid purge index. Anything else is ErrUnavailable; the pool is borrowed.
func RequireDecoyStorage(ctx context.Context, pool *database.Pool, schema string) error {
	if ctx == nil || pool == nil || pool.Raw() == nil || !validSchema(schema) {
		return identity.InvalidInputError{Field: "otp_decoy_storage"}
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	quoted := pgx.Identifier{schema}.Sanitize()
	var ok bool
	err := pool.Raw().QueryRow(call, `SELECT
 EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid=pg_catalog.to_regclass($1||'.challenges') AND a.attname='decoy'
  AND a.atttypid='boolean'::pg_catalog.regtype AND a.attnotnull AND NOT a.attisdropped)
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_proc p WHERE p.oid=pg_catalog.to_regprocedure($1||'.guard_otp_decoy()') AND p.prosrc=$2)
 AND (SELECT count(*) FROM (VALUES
  ('otp_challenge_decoy_guard','guard_otp_decoy',23,false),
  ('otp_challenge_guard','guard_challenge',23,false),
  ('otp_challenge_delete_guard','guard_challenge',11,true)
 ) required(name,fn,kind,conditional) WHERE EXISTS(SELECT 1 FROM pg_catalog.pg_trigger t
  WHERE t.tgrelid=pg_catalog.to_regclass($1||'.challenges') AND t.tgname=required.name
  AND t.tgfoid=pg_catalog.to_regprocedure($1||'.'||required.fn||'()') AND NOT t.tgisinternal AND t.tgenabled IN('O','A')
  AND t.tgtype=required.kind AND (t.tgqual IS NOT NULL)=required.conditional))=3
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_index i WHERE i.indexrelid=pg_catalog.to_regclass($1||'.otp_decoy_expiry') AND i.indisvalid AND i.indisready)`,
		quoted, decoyGuardBody()).Scan(&ok)
	if err != nil {
		return challengeFailure(call)
	}
	if !ok {
		return ErrUnavailable
	}
	return nil
}

// PurgeExpiredOTPDecoys deletes at most limit (1..256) decoy challenges whose
// expiry is past the retention grace, oldest first, skipping rows another
// purge holds. It never touches a real challenge: the database refuses that
// DELETE. Worker-only; the pool is borrowed and one bounded statement runs.
func PurgeExpiredOTPDecoys(ctx context.Context, pool *database.Pool, schema string, limit int) (int, error) {
	if ctx == nil || pool == nil || pool.Raw() == nil || !validSchema(schema) || limit < 1 || limit > 256 {
		return 0, identity.InvalidInputError{Field: "otp_decoy_purge"}
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	quoted := pgx.Identifier{schema}.Sanitize()
	tag, err := pool.Raw().Exec(call, `DELETE FROM `+quoted+`.challenges c USING (
 SELECT tenant_id,challenge_id FROM `+quoted+`.challenges
 WHERE decoy AND expires_at < pg_catalog.clock_timestamp() - `+decoyGraceSQL+`
 ORDER BY expires_at,tenant_id,challenge_id LIMIT $1 FOR UPDATE SKIP LOCKED) expired
 WHERE (c.tenant_id,c.challenge_id)=(expired.tenant_id,expired.challenge_id)`, limit)
	if err != nil {
		return 0, challengeFailure(call)
	}
	return int(tag.RowsAffected()), nil
}
