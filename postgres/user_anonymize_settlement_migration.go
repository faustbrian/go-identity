package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeSettlementMigrationSource lets an admitted anonymization cascade
// reach its terminal state. It replaces the pending-only state check with
// pending, anonymized and anonymized-held, and adds the settlement instant and
// settling command, present exactly when the state is terminal. Apply it after
// UserAnonymizeCascadeMigrationSource and before enabling settlement. Existing
// pending cascades stay pending; the history is forward only.
type UserAnonymizeSettlementMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

// Load supplies a metadata-only expansion and an independently transactional
// validation. Both bound their lock wait to two seconds. The expansion is the
// step that introduces the new columns and constraints, so it checks that the
// original pending-only state check is still the one installed.
func (s UserAnonymizeSettlementMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_settlement_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_user_anonymize_settlement", migrations.TransactionModeDefault, userAnonymizeSettlementExpandSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_user_anonymize_settlement_validate", migrations.TransactionModeDefault, userAnonymizeSettlementValidateSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expand, validate}, nil
}

const userAnonymizeSettlementExpandSQL = `SET LOCAL lock_timeout='2s';
LOCK TABLE identity.user_anonymize_cascades IN ACCESS EXCLUSIVE MODE;
DO $identity_user_anonymize_settlement$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
  WHERE conrelid='identity.user_anonymize_cascades'::pg_catalog.regclass AND conname='user_anonymize_cascades_state_check'
  AND contype='c' AND convalidated AND pg_catalog.pg_get_constraintdef(oid)='CHECK ((state = ''pending''::text))') THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='user anonymization cascade state check is not the original pending-only check';
 END IF;
END
$identity_user_anonymize_settlement$;
ALTER TABLE identity.user_anonymize_cascades
 ADD COLUMN settled_at timestamptz CHECK (settled_at IS NULL OR isfinite(settled_at)),
 ADD COLUMN settled_command_key bytea CHECK (settled_command_key IS NULL OR octet_length(settled_command_key)=16),
 ADD CONSTRAINT user_anonymize_cascades_terminal_state CHECK (state IN ('pending','anonymized','anonymized-held')) NOT VALID,
 ADD CONSTRAINT user_anonymize_cascades_settlement CHECK (((state='pending') = (settled_at IS NULL AND settled_command_key IS NULL)) IS TRUE
  AND ((settled_at IS NULL) = (settled_command_key IS NULL)) IS TRUE) NOT VALID,
 DROP CONSTRAINT user_anonymize_cascades_state_check;
`

const userAnonymizeSettlementValidateSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE identity.user_anonymize_cascades VALIDATE CONSTRAINT user_anonymize_cascades_terminal_state;
ALTER TABLE identity.user_anonymize_cascades VALIDATE CONSTRAINT user_anonymize_cascades_settlement;
`
