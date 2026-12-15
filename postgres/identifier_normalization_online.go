package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// IdentifierNormalizationOnlineMigrationSource adds comparison-policy binding
// to populated identifier storage without scanning historical rows under the
// expansion lock. Base must include identifier history. Choose this source or
// IdentifierNormalizationMigrationSource before first install; retain already
// installed legacy history unchanged. Allocate both versions after Base and
// apply both steps before enabling features that need normalization binding.
// Constant defaults leave historical identifiers explicitly unbound; no data
// backfill, canonicalization, verification change or down migration is provided.
type IdentifierNormalizationOnlineMigrationSource struct {
	Base                       migrations.Source
	Version, ValidationVersion migrations.Version
}

// Load appends a lock-bounded metadata expansion and a separately committed
// validation that permits ordinary identifier writers. The expansion immediately
// enforces the published binding check on new writes. Load performs no IO,
// copies Base history, supports concurrent calls and preserves cancellation and
// base errors without returning partial history.
func (s IdentifierNormalizationOnlineMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "identifier_normalization_online_migration"}
	}
	history, err := (IdentifierNormalizationMigrationSource{Base: s.Base, Version: s.Version}).Load(ctx)
	if err != nil {
		return nil, err
	}
	// Reuse the published constant defaults and exact normalization predicate.
	// Refuse a changed or ambiguous final CHECK boundary rather than silently
	// keeping its scan under the expansion lock.
	legacySQL := history[len(history)-1].UpSQL()
	const constraintEnd = "));\n"
	if strings.Count(legacySQL, constraintEnd) != 1 || !strings.HasSuffix(legacySQL, constraintEnd) {
		return nil, identity.UnavailableError{}
	}
	expandSQL := "SET LOCAL lock_timeout='5s';\n" + strings.TrimSuffix(legacySQL, ";\n") + " NOT VALID;\n"
	expand, err := migrations.NewMigration(s.Version, "identity_identifier_normalization_expand", migrations.TransactionModeDefault, expandSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	const validateSQL = "SET LOCAL lock_timeout='5s';\nALTER TABLE identity.identifiers VALIDATE CONSTRAINT identity_identifier_normalization_binding;\n"
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_identifier_normalization_validate", migrations.TransactionModeDefault, validateSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	history[len(history)-1] = expand
	return append(history, validate), nil
}

var _ migrations.Source = IdentifierNormalizationOnlineMigrationSource{}
