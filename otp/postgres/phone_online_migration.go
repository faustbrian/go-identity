package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// PhonePurposeOnlineMigrationSource admits phone-verification over populated
// OTP storage without scanning historical rows under the replacement lock.
// Choose this source or PhonePurposeMigrationSource before first install,
// after MigrationSource. Allocate both versions permanently and apply both
// steps before enabling phone issuance. Existing challenge data is unchanged;
// older interpreters still deny unknown purposes. No down migration exists.
type PhonePurposeOnlineMigrationSource struct {
	Schema                     string
	Version, ValidationVersion migrations.Version
}

// Load returns a lock-bounded constraint replacement and a separately committed
// validation that permits ordinary challenge writers. Replacement immediately
// enforces the published phone purpose predicate on new writes. Load performs
// no IO, supports concurrent calls, and preserves cancellation without a partial
// history; invalid namespace/version configuration is redacted.
func (s PhonePurposeOnlineMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "otp_phone_online_migration"}
	}
	legacy, err := (PhonePurposeMigrationSource{Schema: s.Schema, Version: s.Version}).Load(ctx)
	if err != nil {
		return nil, err
	}
	// Retain the published predecessor and purpose predicate, changing only
	// validation timing. Refuse an ambiguous or changed final CHECK boundary
	// rather than accidentally keeping a scan under the replacement lock.
	const constraintEnd = "));\n"
	legacySQL := legacy[0].UpSQL()
	if strings.Count(legacySQL, constraintEnd) != 1 || !strings.HasSuffix(legacySQL, constraintEnd) {
		return nil, identity.UnavailableError{}
	}
	expandSQL := strings.TrimSuffix(legacySQL, ";\n") + " NOT VALID;\n"
	expand, err := migrations.NewMigration(s.Version, "identity_otp_phone_purpose_expand", migrations.TransactionModeDefault, expandSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validateSQL := "SET LOCAL lock_timeout='5s';\nALTER TABLE " + pgx.Identifier{s.Schema}.Sanitize() + ".challenges VALIDATE CONSTRAINT challenges_purpose_v2;\n"
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_otp_phone_purpose_validate", migrations.TransactionModeDefault, validateSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expand, validate}, nil
}

var _ migrations.Source = PhonePurposeOnlineMigrationSource{}
