package postgres

import (
	"context"
	"encoding/hex"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizePhoneResetRequestHistoricalInputSelectionMigrationSource adds
// the bounded historical request-key range after the exact native cutoff and
// admission histories. Apply the forward-only step with the native runner
// outside a transaction before selecting observation. No input is attributed,
// backfilled or retired during index creation.
type UserAnonymizePhoneResetRequestHistoricalInputSelectionMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

// Load appends one concurrent index without changing the prior history. The
// runner owns the finite execution budget and handling of an interrupted build.
func (s UserAnonymizePhoneResetRequestHistoricalInputSelectionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || nilStatusSource(s.Base) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, invalidRequestKey()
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
	if len(history) >= migrations.MaxMigrationFiles {
		return nil, invalidRequestKey()
	}
	if err := validateHistoricalPhoneInputSelectionBase(history, s.Version); err != nil {
		return nil, err
	}
	index, err := migrations.NewMigration(s.Version, historicalPhoneResetInputSelectionMigrationName,
		migrations.TransactionModeNone, historicalPhoneResetInputSelectionIndexSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), index), nil
}

func validateHistoricalPhoneInputSelectionBase(history []migrations.Migration, indexVersion migrations.Version) error {
	required := historicalPhoneRetirementPrerequisites()
	seen := make([]bool, len(required))
	var previous migrations.Version
	for _, step := range history {
		if step.Version() <= previous || step.Version() >= indexVersion || step.Name() == historicalPhoneResetInputSelectionMigrationName {
			return invalidRequestKey()
		}
		previous = step.Version()
		for i, predecessor := range required {
			predecessor = acceptedPhonePrerequisite(predecessor, step)
			if step.Name() != predecessor.name {
				continue
			}
			exact, err := migrations.NewMigration(step.Version(), predecessor.name, migrations.TransactionModeDefault, predecessor.sql, "")
			if err != nil || seen[i] || step != exact {
				return invalidRequestKey()
			}
			seen[i] = true
		}
	}
	for _, found := range seen {
		if !found {
			return invalidRequestKey()
		}
	}
	return nil
}

const historicalPhoneResetInputSelectionMigrationName = "identity_phone_reset_historical_input_range_index"

var historicalPhoneResetInputSelectionPredicate = `actor_kind='service-account' AND method='POST'
 AND route_id='` + phoneResetRequestOutputPurpose + `'
 AND phone_reset_request_preparation_subject_id IS NULL
 AND request_preparation_identity=decode('` + hex.EncodeToString(phoneResetRequestInputIdentity[:]) + `','hex')
 AND request_preparation_ciphertext IS NOT NULL AND request_preparation_erased_by IS NULL`

var historicalPhoneResetInputSelectionIndexSQL = `CREATE INDEX CONCURRENTLY request_key_mappings_phone_reset_historical_input
 ON identity.request_key_mappings(namespace,tenant_id,command_id)
 WHERE ` + historicalPhoneResetInputSelectionPredicate + `;`
