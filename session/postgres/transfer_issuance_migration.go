package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// TransferIssuanceMigrationSource admits only session transfer consumption in
// an explicitly selected, validated session-purpose CHECK. Install both steps
// before enabling the transfer writer, using permanent versions after installed
// history. The expansion preserves the installed predicate and retained rows;
// ValidationVersion scans those rows in its separate runner transaction.
// This optional source does not apply migrations or enable a flow. On code
// rollback, disable the writer and retain this forward-only issuance history.
type TransferIssuanceMigrationSource struct {
	Schema                     string
	Version, ValidationVersion migrations.Version
	PreviousConstraint         string
}

var _ migrations.Source = TransferIssuanceMigrationSource{}

// Load returns two transactional steps without IO. The existing runner owns
// transactions, cancellation and namespace serialization. Both steps bound lock
// acquisition to five seconds. Expansion takes a short exclusive metadata lock
// without scanning retained rows; separate validation permits ordinary reads
// and writes. Missing, unvalidated or non-purpose predecessors fail at apply;
// an existing successor is not replaced or adopted. Invalid configuration
// returns no partial history, and context cancellation is preserved.
func (s TransferIssuanceMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) || !transferIssuancePredecessor(s.PreviousConstraint) {
		return nil, identity.InvalidInputError{Field: "session_transfer_issuance_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	schema := pgx.Identifier{s.Schema}.Sanitize()
	expansionSQL := strings.NewReplacer("@schema@", schema, "@schema_name@", s.Schema, "@previous@", s.PreviousConstraint).Replace(transferIssuanceExpansionSQL)
	expansion, err := migrations.NewMigration(s.Version, "identity_session_transfer_issuance_expand", migrations.TransactionModeDefault, expansionSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validationSQL := `SET LOCAL lock_timeout = '5s';
ALTER TABLE ` + schema + `.session_issuances VALIDATE CONSTRAINT session_issuances_purpose_session_transfer_v1;`
	validation, err := migrations.NewMigration(s.ValidationVersion, "identity_session_transfer_issuance_validate", migrations.TransactionModeDefault, validationSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expansion, validation}, nil
}

func transferIssuancePredecessor(name string) bool {
	return oneTapCallbackSessionPredecessor(name) || name == "session_issuances_purpose_onetap_v1"
}

// Retaining PostgreSQL's expression preserves optional predecessor profiles
// instead of guessing their purpose lists. The exact selected CHECK must cover
// purpose alone on this table. NOT VALID still enforces every newly written row.
const transferIssuanceExpansionSQL = `SET LOCAL lock_timeout = '5s';
LOCK TABLE @schema@.session_issuances IN ACCESS EXCLUSIVE MODE;
DO $identity_session_transfer_issuance$
DECLARE previous_predicate text;
BEGIN
 SELECT pg_catalog.pg_get_expr(c.conbin,c.conrelid) INTO previous_predicate
 FROM pg_catalog.pg_constraint c
 JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attname='purpose' AND NOT a.attisdropped
 WHERE c.conrelid='@schema@.session_issuances'::pg_catalog.regclass
 AND c.conname='@previous@' AND c.contype='c' AND c.convalidated
 AND c.conkey=ARRAY[a.attnum];
 IF previous_predicate IS NULL THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session transfer issuance predecessor constraint mismatch';
 END IF;
 EXECUTE pg_catalog.format('ALTER TABLE %I.session_issuances ADD CONSTRAINT session_issuances_purpose_session_transfer_v1 CHECK ((%s) OR purpose=%L) NOT VALID','@schema_name@',previous_predicate,'identity.session.transfer-consume');
 EXECUTE pg_catalog.format('ALTER TABLE %I.session_issuances DROP CONSTRAINT %I','@schema_name@','@previous@');
END
$identity_session_transfer_issuance$;
`
