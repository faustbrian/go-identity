package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// PhoneSignupIssuanceMigrationSource admits only identity.phone.verify session
// issuance for the closed signup profile. The exact already-installed validated
// purpose predicate is retained, including all optional older login methods.
// Install both steps with permanent versions after that history and before
// enabling signup. Code rollback disables signup but retains this forward schema.
type PhoneSignupIssuanceMigrationSource struct {
	Schema                     string
	Version, ValidationVersion migrations.Version
	PreviousConstraint         string
}

// Load returns a metadata-only expansion and separate validation without IO.
// Each runner transaction bounds lock acquisition to five seconds; retained
// rows are scanned only by the later validation step. The selected predecessor
// must be a known validated purpose-only CHECK on the exact native table.
// Missing or changed history denies instead of guessing or adopting a successor.
func (s PhoneSignupIssuanceMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	known := transferIssuancePredecessor(s.PreviousConstraint) || s.PreviousConstraint == "session_issuances_purpose_session_transfer_v1" || s.PreviousConstraint == "session_issuances_purpose_device_use_v1"
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) || !known {
		return nil, identity.InvalidInputError{Field: "session_phone_signup_issuance_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	schema := pgx.Identifier{s.Schema}.Sanitize()
	const next = "session_issuances_purpose_phone_signup_v1"
	// This is the existing additive purpose expansion, with fixed owned tokens.
	// Keeping its catalog predicate preserves all actually installed purposes.
	expansionSQL := strings.NewReplacer(
		"@schema@", schema, "@schema_name@", s.Schema, "@previous@", s.PreviousConstraint,
		"session_issuances_purpose_session_transfer_v1", next,
		"identity.session.transfer-consume", "identity.phone.verify",
		"identity_session_transfer_issuance", "identity_session_phone_signup_issuance",
		"session transfer issuance", "session phone signup issuance",
	).Replace(transferIssuanceExpansionSQL)
	expansion, err := migrations.NewMigration(s.Version, "identity_session_phone_signup_issuance_expand", migrations.TransactionModeDefault, expansionSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validation, err := migrations.NewMigration(s.ValidationVersion, "identity_session_phone_signup_issuance_validate", migrations.TransactionModeDefault, `SET LOCAL lock_timeout = '5s';
ALTER TABLE `+schema+`.session_issuances VALIDATE CONSTRAINT `+next+`;`, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expansion, validation}, nil
}
