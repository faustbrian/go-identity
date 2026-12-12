package postgres

import (
	"context"
	"encoding/hex"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizePasswordChangeInputObservationMigrationSource first fences new
// native keyed password-change inputs at the root user, then separately builds
// a live-input index concurrently. Install these optional phases before using
// the observer; all application versions then share the database writer fence.
// Base must retain the exact published input disposition phases. Versions are
// permanent, increasing allocations. Existing mappings and migration bytes are
// unchanged; code rollback retains both additive phases.
//
// The first phase has a short lock timeout. The second runs outside a
// transaction and consumes I/O, storage and WAL while allowing ordinary writes;
// the migration caller owns its finite scheduling budget. Interrupted builds
// can leave an invalid index: inspect and explicitly drop it concurrently before
// retrying. No IF NOT EXISTS adopts partial state. Disable observation before
// uncoordinated DDL or removal; catalog readiness is not a DDL synchronization
// mechanism. No destructive downgrade or application backfill is provided.
type UserAnonymizePasswordChangeInputObservationMigrationSource struct {
	Base         migrations.Source
	Version      migrations.Version
	IndexVersion migrations.Version
}

// Load appends two forward-only phases without I/O or changing prior history.
func (s UserAnonymizePasswordChangeInputObservationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "user_anonymize_password_change_input_observation_migration"}
	if ctx == nil || nilStatusSource(s.Base) || s.Version == 0 || s.IndexVersion <= s.Version || s.IndexVersion > migrations.Version(math.MaxInt64) {
		return nil, invalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	if len(history) > migrations.MaxMigrationFiles-2 {
		return nil, invalid
	}
	phases := []struct{ name, sql string }{
		{"identity_scim_standalone_preparation_disposition", scimStandalonePreparationDispositionSQL},
		{"identity_scim_standalone_preparation_validate", scimStandalonePreparationValidationSQL},
		{"identity_password_change_input_disposition", passwordChangeInputDispositionSQL},
	}
	matched := 0
	var previous migrations.Version
	for _, step := range history {
		if step.Version() <= previous || step.Version() >= s.Version {
			return nil, invalid
		}
		previous = step.Version()
		for i, phase := range phases {
			if step.Name() != phase.name {
				continue
			}
			expected, err := migrations.NewMigration(step.Version(), phase.name, migrations.TransactionModeDefault, phase.sql, "")
			if err != nil || step != expected || matched != i {
				return nil, invalid
			}
			matched++
		}
	}
	if matched != len(phases) {
		return nil, invalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	guard, err := migrations.NewMigration(s.Version, "identity_password_change_input_creation_fence", migrations.TransactionModeDefault, passwordChangeInputCreationGuardSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	index, err := migrations.NewMigration(s.IndexVersion, "identity_password_change_live_input_index", migrations.TransactionModeNone, passwordChangeInputObservationIndexSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), guard, index), nil
}

// Native preparation happens outside a transaction. Taking the root user's
// share lock here, before the mapping row/index/FK effects, serializes late
// prepared insertion with anonymization's root-user update lock. The eraser
// uses the same user-before-mapping order. Retained-key replay never inserts.
var passwordChangeInputCreationGuardBodySQL = `
BEGIN
 IF NEW.actor_kind='user' AND NEW.method='POST' AND NEW.route_id='` + passwordChangeOutputPurpose + `'
  AND NEW.request_preparation_identity=decode('` + hex.EncodeToString(passwordChangeInputPreparationIdentity[:]) + `','hex') THEN
  PERFORM 1 FROM identity.users u WHERE u.tenant_id=NEW.tenant_id AND u.user_id=NEW.actor_id
   AND u.status='active' AND u.privacy_disposition='idle' FOR SHARE OF u;
  IF NOT FOUND THEN
   RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='password input requires active identity';
  END IF;
 END IF;
 RETURN NEW;
END;
`

var passwordChangeInputCreationGuardSQL = `SET LOCAL lock_timeout='2s';
CREATE FUNCTION identity.guard_password_change_input_creation() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$` + passwordChangeInputCreationGuardBodySQL + `$$;
CREATE TRIGGER request_key_mapping_password_change_input_admission BEFORE INSERT ON identity.request_key_mappings
 FOR EACH ROW EXECUTE FUNCTION identity.guard_password_change_input_creation();`

const passwordChangeInputObservationIndexSQL = `CREATE INDEX CONCURRENTLY request_key_mappings_password_change_live_input
 ON identity.request_key_mappings(tenant_id,actor_id,command_id)
 WHERE actor_kind='user' AND method='POST' AND route_id='identity.password.change' AND request_preparation_ciphertext IS NOT NULL;`
