package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeOriginErasureMigrationSource extends the identity/otp
// anonymization erasure to delivery origins. An origin names the user a send
// was delivered to while its challenge has no subject, as in anonymous email
// sign-in, so subject-scoped erasure alone would leave that challenge live
// and the origin row naming the user forever. After this step a challenge an
// origin links to an erased user may be anonymized like the user's own, and
// that origin row may be deleted once its challenge is anonymized; every
// other origin change stays refused.
//
// Allocate Version after both UserAnonymizeDeliveryOriginsMigrationSource and
// UserAnonymizeErasureMigrationSource. Install it wherever the origins
// migration is installed: VerifyUserAnonymizeErasureSchema then refuses a
// schema without it. The step refuses to run unless guard_challenge holds
// exactly the erasure migration's definition and guard_delivery_origin its
// original one, so a different history fails instead of being overwritten.
//
// The change replaces two trigger functions under a 2s lock_timeout and
// scans no rows. Older binaries never take the new transitions and keep
// working. Reverting the code leaves the replaced guards, which admit only
// these erasure transitions; restoring the earlier bodies loses nothing.
type UserAnonymizeOriginErasureMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = UserAnonymizeOriginErasureMigrationSource{}

// Load constructs one transactional, forward-only migration without I/O.
func (s UserAnonymizeOriginErasureMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "otp_user_anonymize_origin_erasure_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sql, err := userAnonymizeOriginErasureSQL(pgx.Identifier{s.Schema}.Sanitize())
	if err != nil {
		return nil, err
	}
	m, err := migrations.NewMigration(s.Version, "identity_otp_user_anonymize_origin_erasure", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{m}, nil
}

// originGuardDefinitions holds the bodies this step expects and installs.
type originGuardDefinitions struct {
	challenge, origin       string
	newChallenge, newOrigin string
}

func userAnonymizeOriginErasureGuards() (originGuardDefinitions, error) {
	var d originGuardDefinitions
	erasure, err := userAnonymizeErasureGuards()
	if err != nil {
		return d, err
	}
	d.challenge = erasure.newChallenge
	if d.origin, err = guardBody(userAnonymizeDeliveryOriginsSQL, "guard_delivery_origin"); err != nil {
		return d, err
	}
	subjectOnly := "\n   OR NOT EXISTS(SELECT 1 FROM @schema@.user_anonymize_erasures e WHERE e.tenant_id=NEW.tenant_id AND e.subject_id=NEW.subject_id) THEN\n"
	if strings.Count(d.challenge, subjectOnly) != 1 {
		return d, identity.UnavailableError{}
	}
	d.newChallenge = strings.Replace(d.challenge, subjectOnly, userAnonymizeOriginChallengeSQL, 1)
	d.newOrigin = userAnonymizeOriginGuardSQL
	return d, nil
}

// The challenge's own subject is erased, or the challenge has no subject and
// an origin links it to an erased user.
const userAnonymizeOriginChallengeSQL = `
   OR NOT (EXISTS(SELECT 1 FROM @schema@.user_anonymize_erasures e WHERE e.tenant_id=NEW.tenant_id AND e.subject_id=NEW.subject_id)
    OR EXISTS(SELECT 1 FROM @schema@.user_anonymize_delivery_origins o JOIN @schema@.user_anonymize_erasures e ON (e.tenant_id,e.subject_id)=(o.tenant_id,o.user_id)
     WHERE NEW.subject_id='' AND o.tenant_id=NEW.tenant_id AND o.challenge_id=NEW.challenge_id)) THEN
`

// Only the erasure DELETE: the origin's user is in the erasure ledger and its
// challenge is already anonymized. UPDATE and TRUNCATE stay refused.
const userAnonymizeOriginGuardSQL = `
BEGIN
 IF TG_OP='DELETE' THEN
  IF EXISTS(SELECT 1 FROM @schema@.user_anonymize_erasures e WHERE e.tenant_id=OLD.tenant_id AND e.subject_id=OLD.user_id)
   AND EXISTS(SELECT 1 FROM @schema@.challenges c WHERE c.tenant_id=OLD.tenant_id AND c.challenge_id=OLD.challenge_id AND c.anonymized_at IS NOT NULL) THEN
   RETURN OLD;
  END IF;
 END IF;
 RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OTP delivery origin is immutable';
END
`

func userAnonymizeOriginErasureSQL(quoted string) (string, error) {
	d, err := userAnonymizeOriginErasureGuards()
	if err != nil {
		return "", err
	}
	q := func(s string) string { return strings.ReplaceAll(s, "@schema@", quoted) }
	literal := strings.ReplaceAll(quoted, "'", "''")
	var b strings.Builder
	b.WriteString("SET LOCAL lock_timeout='2s';\n")
	b.WriteString("LOCK TABLE " + quoted + ".challenges, " + quoted + ".user_anonymize_delivery_origins IN SHARE ROW EXCLUSIVE MODE;\n")
	b.WriteString("DO $check$ BEGIN\n IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_proc p WHERE p.oid=pg_catalog.to_regprocedure('" + literal + ".guard_challenge()') AND p.prosrc=$body$" + q(d.challenge) + "$body$)\n")
	b.WriteString(" OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_proc p WHERE p.oid=pg_catalog.to_regprocedure('" + literal + ".guard_delivery_origin()') AND p.prosrc=$body$" + q(d.origin) + "$body$) THEN\n")
	b.WriteString("  RAISE EXCEPTION 'otp guards are not the expected definitions' USING ERRCODE='55000';\n END IF;\nEND $check$;\n")
	for _, f := range []struct{ name, body string }{{"guard_challenge", d.newChallenge}, {"guard_delivery_origin", d.newOrigin}} {
		b.WriteString("CREATE OR REPLACE FUNCTION " + quoted + "." + f.name + "() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$" + q(f.body) + "$guard$;\n")
	}
	return b.String(), nil
}
