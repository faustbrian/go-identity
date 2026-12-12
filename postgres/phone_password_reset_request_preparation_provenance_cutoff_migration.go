package postgres

import (
	"context"
	"encoding/hex"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// PhonePasswordResetRequestPreparationProvenanceCutoffMigrationSource explicitly
// ends new native phone reset-request preparation without immutable subject
// provenance. Base must include both exact provenance expansion and validation
// phases, in order; Version follows every base step. Apply only after every
// active writer selects RequestKeyConfig's phone provenance writer. Unselected
// binaries can still replay existing mappings but can no longer allocate these
// prepared mappings after cutover, including candidates prepared before it.
//
// This optional, forward-only metadata change leaves every historical row and
// authenticated ciphertext unchanged. It neither attributes nor erases legacy
// input, retires requests, acknowledges Password cleanup, or clears a privacy
// family. Unrelated keyed paths retain their existing behavior. Code rollback
// retains the cutoff and requires provenance-capable writers for new allocation;
// there is no destructive down migration or default activation.
type PhonePasswordResetRequestPreparationProvenanceCutoffMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

// Load appends one transactional allocation cutoff without database access or
// changing prior migration bytes. The existing runner owns application and
// retry. Its short table-lock acquisition may fail under active writes; callers
// own a finite execution budget and may retry the unapplied migration.
func (s PhonePasswordResetRequestPreparationProvenanceCutoffMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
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
	if len(history) >= migrations.MaxMigrationFiles {
		return nil, invalidRequestKey()
	}
	phases := []struct{ name, sql string }{
		{"identity_phone_reset_request_preparation_provenance", phoneResetRequestPreparationProvenanceSQL},
		{"identity_phone_reset_request_preparation_provenance_validate", phoneResetRequestPreparationProvenanceValidateSQL},
	}
	matched := 0
	var previous migrations.Version
	for _, step := range history {
		if step.Version() <= previous || step.Version() >= s.Version {
			return nil, invalidRequestKey()
		}
		previous = step.Version()
		for i, phase := range phases {
			if step.Name() != phase.name {
				continue
			}
			expected, err := migrations.NewMigration(step.Version(), phase.name, migrations.TransactionModeDefault, phase.sql, "")
			if err != nil || step != expected || matched != i {
				return nil, invalidRequestKey()
			}
			matched++
		}
	}
	if matched != len(phases) {
		return nil, invalidRequestKey()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cutoff, err := migrations.NewMigration(s.Version, "identity_phone_reset_request_preparation_provenance_cutoff", migrations.TransactionModeDefault, phoneResetRequestPreparationProvenanceCutoffSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), cutoff), nil
}

// AFTER INSERT distinguishes a new allocation from ON CONFLICT DO NOTHING:
// PostgreSQL runs BEFORE INSERT even for discarded candidates. The existing
// provenance trigger still owns subject immutability and root-user admission.
// The table lock waits for prior mapping writes before publishing the cutoff,
// while allowing reads; no historical scan, update, or new custody is needed.
var phoneResetRequestPreparationProvenanceCutoffSQL = `SET LOCAL lock_timeout='2s';
LOCK TABLE identity.request_key_mappings IN SHARE ROW EXCLUSIVE MODE;
CREATE FUNCTION identity.guard_phone_reset_request_preparation_provenance_cutoff() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
 RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_phone_reset_request_preparation_provenance_cutoff',
  MESSAGE='new phone request preparation requires subject provenance';
END;
$$;
CREATE TRIGGER request_key_mapping_phone_reset_preparation_cutoff
 AFTER INSERT ON identity.request_key_mappings
 FOR EACH ROW WHEN (NEW.method='POST' AND NEW.route_id='` + phoneResetRequestOutputPurpose + `'
  AND NEW.request_preparation_identity=decode('` + hex.EncodeToString(phoneResetRequestInputIdentity[:]) + `','hex')
  AND NEW.phone_reset_request_preparation_subject_id IS NULL)
 EXECUTE FUNCTION identity.guard_phone_reset_request_preparation_provenance_cutoff();`
