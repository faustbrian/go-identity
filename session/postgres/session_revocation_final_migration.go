package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// SessionRevocationFinalMigrationSource makes revocation final: a trigger
// refuses any update that moves a session from revoked back to active, so a
// revocation proof (RequireSessionRevoked) cannot be undone. No writer does
// that today; the trigger enforces it. Apply after the base history. It
// creates a function and a trigger under a 5s lock_timeout, rewrites no rows,
// and has no destructive downgrade; reverting code leaves it in place.
type SessionRevocationFinalMigrationSource struct {
	Schema  string
	Version migrations.Version
}

// Load returns one forward migration without IO.
func (s SessionRevocationFinalMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_revocation_final_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sql := strings.ReplaceAll(sessionRevocationFinalSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	m, err := migrations.NewMigration(s.Version, "identity_session_revocation_final", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{m}, nil
}

const sessionRevocationFinalSQL = `SET LOCAL lock_timeout='5s';
CREATE FUNCTION @schema@.keep_session_revocation_final() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
 IF OLD.state='revoked' AND NEW.state<>'revoked' THEN
  RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='session revocation is final';
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER keep_session_revocation_final BEFORE UPDATE OF state ON @schema@.sessions
 FOR EACH ROW EXECUTE FUNCTION @schema@.keep_session_revocation_final();`
