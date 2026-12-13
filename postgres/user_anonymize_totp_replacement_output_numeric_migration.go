package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeTOTPReplacementOutputNumericMigrationSource installs the native
// TOTP replacement output marker without rewriting populated commands. Select
// this source instead of UserAnonymizeTOTPReplacementOutputMigrationSource only
// when neither step of that original source has been applied. Both sources own
// the same columns and triggers and are mutually exclusive in the caller's
// existing migration ledger; do not install both or create a separate ledger.
// Allocate unoccupied, monotonically increasing Version and ValidationVersion
// values after counter preparation, native TOTP replacement/proof/recovery and
// anonymization cascade histories. Select preceding optional preparation-trigger
// replacements first so their installed predicates are preserved.
//
// Already or partially applied original histories must retain their original
// source, versions, names and SQL bytes, including its pending validation. This
// source is not a conversion and must not replace an applied ledger entry.
// Upgrade replay readers before enabling disposition and retain this schema
// when disabling the caller; neither source supplies a destructive downgrade.
type UserAnonymizeTOTPReplacementOutputNumericMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

// Load supplies a metadata-only expansion with a short DDL lock timeout and
// separately committed constraint validation. It performs no IO, erasure or
// backfill. Budget validation's commands scan before enabling the caller.
func (s UserAnonymizeTOTPReplacementOutputNumericMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_totp_replacement_output_numeric_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_totp_replacement_output_numeric_disposition", migrations.TransactionModeDefault, totpReplacementOutputNumericDispositionSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_totp_replacement_output_numeric_disposition_validate", migrations.TransactionModeDefault,
		`SET LOCAL lock_timeout='2s';
ALTER TABLE identity.commands VALIDATE CONSTRAINT identity_totp_replacement_output_disposition_shape;`, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expand, validate}, nil
}

// PostgreSQL rewrites populated tables when adding a CHECK-constrained domain.
// A nullable base numeric avoids that rewrite; the separately validated shape
// retains identity.version's exact range and scale checks (migrations.go).
const totpReplacementOutputNumericDispositionSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
ALTER TABLE identity.commands
 ADD COLUMN totp_replacement_output_erased_cascade_id text COLLATE "C",
 ADD COLUMN totp_replacement_output_erased_generation numeric,
 ADD CONSTRAINT identity_totp_replacement_output_disposition_shape CHECK (
  num_nonnulls(totp_replacement_output_erased_cascade_id,totp_replacement_output_erased_generation)=0
  OR (num_nonnulls(totp_replacement_output_erased_cascade_id,totp_replacement_output_erased_generation)=2
   AND totp_replacement_output_erased_generation>=1 AND totp_replacement_output_erased_generation<=18446744073709551615
   AND scale(totp_replacement_output_erased_generation)=0
   AND purpose='` + totpReplacementOutputPurpose + `' AND state IS NOT NULL AND state='committed'
   AND terminal_class IS NOT NULL AND terminal_class='committed'
   AND preparation_ciphertext IS NULL AND preparation_ciphertext_generation IS NULL
   AND preparation_started_generation IS NOT NULL AND command_plan IS NOT NULL
   AND preparation_profile IS NOT NULL AND preparation_profile=4 AND preparation_declaration IS NOT NULL)) NOT VALID;
` + totpReplacementOutputGuardSQL + totpReplacementOutputPreparationTriggerSQL
