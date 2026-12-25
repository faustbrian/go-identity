package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// DecoyChallengeMigrationSource adds never-delivered decoy challenges for
// suppressed sends in one transactional step, and is the decoy storage every
// public send service requires. It supersedes DecoyMigrationSource, whose
// concurrent purge index made it unfit for automatic composition; install
// this one instead, never both. A decoy row lives in the ordinary challenges
// table, so signin charges it through the same counted comparison as a real
// challenge, but guard_otp_decoy_challenge refuses any reservation, consumer
// custody or metered check on a decoy, and the marker cannot change. Challenge
// DELETE stays refused by the unchanged guard_challenge except for a decoy
// past its expiry and grace, which PurgeExpiredOTPDecoys removes through the
// existing issued-expiry and terminal-retention indexes from a persisted
// watermark, so a page never rereads the permanent real challenges an
// earlier page passed. Install after
// MigrationSource with one permanently allocated version. Load is pure,
// forward-only and bounded.
type DecoyChallengeMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = DecoyChallengeMigrationSource{}

// Load returns the single transactional decoy step.
func (s DecoyChallengeMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "otp_decoy_challenge_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m, err := migrations.NewMigration(s.Version, "identity_otp_decoy_challenge_storage", migrations.TransactionModeDefault, strings.ReplaceAll(decoyChallengeSchemaSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize()), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{m}, nil
}

const decoyChallengeSchemaSQL = `SET LOCAL lock_timeout='5s';
SET LOCAL statement_timeout='30s';
ALTER TABLE @schema@.challenges ADD COLUMN decoy boolean NOT NULL DEFAULT false;

CREATE FUNCTION @schema@.guard_otp_decoy_challenge() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='INSERT' THEN
  IF NEW.decoy AND (NEW.state<>'issued' OR NEW.checks<>0 OR NEW.consumer_command_id IS NOT NULL) THEN
   RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OTP decoy custody conflict';
  END IF;
  RETURN NEW;
 END IF;
 IF NEW.decoy IS DISTINCT FROM OLD.decoy THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OTP decoy marker immutable';
 END IF;
 IF NEW.decoy AND (NEW.state NOT IN('issued','exhausted','expired','revoked') OR NEW.checks<>0 OR NEW.consumer_command_id IS NOT NULL) THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OTP decoy cannot verify';
 END IF;
 RETURN NEW;
END
$guard$;
CREATE TRIGGER otp_challenge_decoy_challenge_guard BEFORE INSERT OR UPDATE ON @schema@.challenges FOR EACH ROW EXECUTE FUNCTION @schema@.guard_otp_decoy_challenge();

-- guard_challenge keeps its body: the same function now guards INSERT and
-- UPDATE, and DELETE through a second trigger that only an expired decoy
-- past its grace skips.
DROP TRIGGER otp_challenge_guard ON @schema@.challenges;
CREATE TRIGGER otp_challenge_guard BEFORE INSERT OR UPDATE ON @schema@.challenges FOR EACH ROW EXECUTE FUNCTION @schema@.guard_challenge();
CREATE TRIGGER otp_challenge_delete_guard BEFORE DELETE ON @schema@.challenges FOR EACH ROW
 WHEN (NOT (OLD.decoy AND OLD.expires_at < pg_catalog.clock_timestamp() - ` + decoyGraceSQL + `))
 EXECUTE FUNCTION @schema@.guard_challenge();

-- One watermark per purge branch (1 issued by expires_at, 2 terminal by
-- terminal_at). Real challenges are never deleted, so each purge page starts
-- after the last row any earlier page read instead of rescanning them.
CREATE TABLE @schema@.otp_decoy_purge_cursors (
 branch smallint PRIMARY KEY CHECK (branch IN (1,2)),
 position_at timestamptz NOT NULL,
 tenant_id text COLLATE "C" NOT NULL CHECK (octet_length(tenant_id)<=256),
 challenge_id text COLLATE "C" NOT NULL CHECK (octet_length(challenge_id)<=256)
);
-- No decoy can expire or turn terminal before this step adds the column, so
-- both watermarks start now and skip the real history.
INSERT INTO @schema@.otp_decoy_purge_cursors(branch,position_at,tenant_id,challenge_id) VALUES (1,pg_catalog.clock_timestamp(),'',''),(2,pg_catalog.clock_timestamp(),'','');`
