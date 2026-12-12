package postgres

import (
	"context"
	"encoding/hex"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizePhoneResetRequestModernInputSelectionMigrationSource appends
// one forward-only recipient range index. Base must contain the exact native
// provenance expansion and validation. Apply with the native runner outside a
// transaction; no existing custody or execution claim is changed.
type UserAnonymizePhoneResetRequestModernInputSelectionMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

func (s UserAnonymizePhoneResetRequestModernInputSelectionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || nilStatusSource(s.Base) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, invalidRequestKey()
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
	phases := [...]struct{ name, sql string }{
		{"identity_phone_reset_request_preparation_provenance", phoneResetRequestPreparationProvenanceSQL},
		{"identity_phone_reset_request_preparation_provenance_validate", phoneResetRequestPreparationProvenanceValidateSQL},
	}
	matched := 0
	var previous migrations.Version
	for _, step := range history {
		if step.Version() <= previous || step.Version() >= s.Version || step.Name() == modernPhoneResetInputSelectionMigrationName {
			return nil, invalidRequestKey()
		}
		previous = step.Version()
		for i, phase := range phases {
			if step.Name() == phase.name {
				want, err := migrations.NewMigration(step.Version(), phase.name, migrations.TransactionModeDefault, phase.sql, "")
				if err != nil || step != want || matched != i {
					return nil, invalidRequestKey()
				}
				matched++
			}
		}
	}
	if matched != len(phases) {
		return nil, invalidRequestKey()
	}
	index, err := migrations.NewMigration(s.Version, modernPhoneResetInputSelectionMigrationName,
		migrations.TransactionModeNone, modernPhoneResetInputSelectionIndexSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), index), nil
}

const modernPhoneResetInputSelectionMigrationName = "identity_phone_reset_modern_input_recipient_index"

var modernPhoneResetInputSelectionPredicate = `actor_kind='service-account' AND method='POST'
 AND route_id='` + phoneResetRequestOutputPurpose + `'
 AND phone_reset_request_preparation_subject_id IS NOT NULL
 AND request_preparation_identity=decode('` + hex.EncodeToString(phoneResetRequestInputIdentity[:]) + `','hex')
 AND request_preparation_ciphertext IS NOT NULL AND request_preparation_erased_by IS NULL`

var modernPhoneResetInputSelectionIndexSQL = `CREATE INDEX CONCURRENTLY request_key_mappings_phone_reset_modern_input
 ON identity.request_key_mappings(namespace,tenant_id,phone_reset_request_preparation_subject_id,command_id)
 WHERE ` + modernPhoneResetInputSelectionPredicate + `;`
