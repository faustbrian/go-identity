package postgres

import (
	"context"
	"math"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// IssuedEvidenceSuppressionMigrationSource lets issued_evidence hold
// subjectless phone reset initiation evidence (user_id ”), for a suppressed
// request whose account is absent, unverified or ineligible. Base must contain
// the original identity_risk_issued_evidence install for Schema, byte-exact;
// Version < ValidationVersion follow every base step.
//
// The expansion replaces the user_id pattern check with an equivalent one that
// also admits ”, and adds the rule that only phone-password-reset-initiate
// evidence may be subjectless, both NOT VALID under a two-second lock timeout.
// New rows are checked at once; the validation step scans existing rows under
// SHARE UPDATE EXCLUSIVE. Ship binaries with Config.SuppressedInitiation off
// first; enable it only after CheckIssuedEvidenceSuppressionStorage passes.
// Forward-only: there is no down migration.
type IssuedEvidenceSuppressionMigrationSource struct {
	Base              migrations.Source
	Schema            string
	Version           migrations.Version
	ValidationVersion migrations.Version
}

const (
	issuedEvidenceSuppressionMigrationName           = "identity_risk_issued_evidence_suppression"
	issuedEvidenceSuppressionValidationMigrationName = "identity_risk_issued_evidence_suppression_validate"
)

var _ migrations.Source = IssuedEvidenceSuppressionMigrationSource{}

// Load appends the two steps without database access or changing prior bytes.
func (s IssuedEvidenceSuppressionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "risk_migration"}
	if ctx == nil || s.Base == nil || !validSchema(s.Schema) || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, invalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(history)+2 > migrations.MaxMigrationFiles {
		return nil, invalid
	}
	installed := false
	var previous migrations.Version
	for _, step := range history {
		if step.Version() <= previous || step.Version() >= s.Version {
			return nil, invalid
		}
		previous = step.Version()
		switch step.Name() {
		case issuedEvidenceSuppressionMigrationName, issuedEvidenceSuppressionValidationMigrationName:
			return nil, invalid
		case "identity_risk_issued_evidence":
			original, err := (MigrationSource{Schema: s.Schema, Version: step.Version()}).Load(ctx)
			if err != nil || len(original) != 1 || step != original[0] || installed {
				return nil, invalid
			}
			installed = true
		}
	}
	if !installed {
		return nil, invalid
	}
	schema := pgx.Identifier{s.Schema}.Sanitize()
	expand, err := migrations.NewMigration(s.Version, issuedEvidenceSuppressionMigrationName, migrations.TransactionModeDefault, strings.ReplaceAll(issuedEvidenceSuppressionSQL, "@schema@", schema), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, issuedEvidenceSuppressionValidationMigrationName, migrations.TransactionModeDefault, strings.ReplaceAll(issuedEvidenceSuppressionValidateSQL, "@schema@", schema), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), expand, validate), nil
}

const issuedEvidenceSuppressionSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE @schema@.issued_evidence
 DROP CONSTRAINT issued_evidence_user_id_check,
 ADD CONSTRAINT risk_issued_user_identity CHECK(user_id ~ '^[!-~]{1,128}$' OR user_id = '') NOT VALID,
 ADD CONSTRAINT risk_issued_suppressed_initiation CHECK(user_id <> '' OR purpose = 'phone-password-reset-initiate') NOT VALID;`

const issuedEvidenceSuppressionValidateSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE @schema@.issued_evidence VALIDATE CONSTRAINT risk_issued_user_identity;
ALTER TABLE @schema@.issued_evidence VALIDATE CONSTRAINT risk_issued_suppressed_initiation;`

// The deparsed definitions the expansion installs; the startup check compares
// them exactly, not merely by name.
const (
	issuedEvidenceUserIdentityDefinition         = `CHECK (((user_id ~ '^[!-~]{1,128}$'::text) OR (user_id = ''::text)))`
	issuedEvidenceSuppressedInitiationDefinition = `CHECK (((user_id <> ''::text) OR (purpose = 'phone-password-reset-initiate'::text)))`
)

const issuedEvidenceSuppressionStorageSQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_constraint k
 WHERE k.conrelid=pg_catalog.to_regclass($1) AND k.conname='risk_issued_user_identity' AND k.contype='c' AND k.convalidated
 AND pg_catalog.pg_get_constraintdef(k.oid)=$2
) AND EXISTS (
 SELECT 1 FROM pg_catalog.pg_constraint k
 WHERE k.conrelid=pg_catalog.to_regclass($1) AND k.conname='risk_issued_suppressed_initiation' AND k.contype='c' AND k.convalidated
 AND pg_catalog.pg_get_constraintdef(k.oid)=$3
) AND NOT EXISTS (
 SELECT 1 FROM pg_catalog.pg_constraint k
 WHERE k.conrelid=pg_catalog.to_regclass($1) AND k.conname='issued_evidence_user_id_check'
)`

// CheckIssuedEvidenceSuppressionStorage verifies, read-only, that schema's
// issued_evidence admits subjectless initiation evidence exactly as
// IssuedEvidenceSuppressionMigrationSource installs it, with both constraints
// validated. Call it at startup before selecting Config.SuppressedInitiation,
// so a binary deployed before the migration refuses to start.
func CheckIssuedEvidenceSuppressionStorage(ctx context.Context, pool *database.Pool, schema string, timeout time.Duration) error {
	if ctx == nil || pool == nil || pool.Raw() == nil || !validSchema(schema) || timeout <= 0 || timeout > time.Minute {
		return identity.InvalidInputError{Field: "risk_suppression_storage"}
	}
	w, stop := context.WithTimeout(ctx, timeout)
	defer stop()
	var ready bool
	if err := pool.Raw().QueryRow(w, issuedEvidenceSuppressionStorageSQL, pgx.Identifier{schema, "issued_evidence"}.Sanitize(),
		issuedEvidenceUserIdentityDefinition, issuedEvidenceSuppressedInitiationDefinition).Scan(&ready); err != nil || w.Err() != nil || !ready {
		return identity.UnavailableError{}
	}
	return nil
}
