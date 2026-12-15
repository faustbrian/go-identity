package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// ConsumingOnlineMigrationSource installs original consuming custody over
// populated OTP storage without scanning historical rows under the expansion
// lock. Choose this source or ConsumingMigrationSource before first install;
// it is not an upgrade for an already installed consuming migration. Allocate
// both versions permanently and apply both steps before enabling consuming
// features. Historical rows retain nullable, fail-closed original custody.
type ConsumingOnlineMigrationSource struct {
	Schema                     string
	Version, ValidationVersion migrations.Version
}

// Load returns a lock-bounded metadata expansion followed by a separately
// committed validation that permits ordinary challenge writers. The expansion
// immediately enforces the unchanged custody check and trigger on new writes.
// Load is pure, forward-only, bounded and safe for concurrent calls; invalid
// configuration is redacted and cancellation is preserved.
func (s ConsumingOnlineMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "otp_consuming_online_migration"}
	}
	legacy, err := (ConsumingMigrationSource{Schema: s.Schema, Version: s.Version}).Load(ctx)
	if err != nil {
		return nil, err
	}
	// Reuse the published nullable columns, predicate and trigger verbatim.
	// Refuse a changed boundary instead of silently validating under the
	// expansion lock or adding NOT VALID to an unrelated statement.
	quoted := pgx.Identifier{s.Schema}.Sanitize()
	constraintEnd := ";\nCREATE FUNCTION " + quoted + ".guard_original_custody()"
	if strings.Count(legacy[0].UpSQL(), constraintEnd) != 1 {
		return nil, identity.UnavailableError{}
	}
	expandSQL := strings.Replace(legacy[0].UpSQL(), constraintEnd, " NOT VALID"+constraintEnd, 1)
	expand, err := migrations.NewMigration(s.Version, "identity_otp_original_consuming_custody_expand", migrations.TransactionModeDefault, expandSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validateSQL := "SET LOCAL lock_timeout='5s';\nALTER TABLE " + quoted + ".challenges VALIDATE CONSTRAINT otp_original_custody;\n"
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_otp_original_consuming_custody_validate", migrations.TransactionModeDefault, validateSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expand, validate}, nil
}

var _ migrations.Source = ConsumingOnlineMigrationSource{}
