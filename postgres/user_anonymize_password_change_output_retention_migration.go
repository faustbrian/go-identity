package postgres

import (
	"context"
	"encoding/hex"
	"math"
	"slices"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizePasswordChangeOutputRetentionMigrationSource adds an optional
// database barrier against new keyed password-change output after the native
// subject is suspended. Base must retain the exact published preparation,
// request-key, user fence and output-disposition histories. Version is a new
// permanent allocation after every selected phase; no installed bytes change.
//
// Install before relying on a stable generated-output inventory. Current native
// writers retain their claim, root-user, journal lock order. The trigger takes
// the same user share lock NOWAIT, so a command-first older writer fails closed
// on contention rather than introducing a journal-to-user lock wait. Existing
// preparation errors and unknown-output recovery remain authoritative; a
// refusal never authorizes fresh generation. The barrier requires the native
// immutable keyed mapping, not a caller-selected subject or a future replacement.
//
// This metadata-only phase takes a bounded, non-waiting writer-excluding lock
// on identity.commands. It scans no application rows, rewrites no output and
// changes no grants, existing guards, selected profiles, observers or cursors.
// It uses SECURITY INVOKER and the native writer's existing mapping/claim read
// and user row-lock rights. Schedule through the existing migration runner;
// uncoordinated schema changes are outside its concurrency guarantee. Retain
// the additive barrier after code rollback. No destructive downgrade, backfill,
// acknowledgement or default activation is supplied.
type UserAnonymizePasswordChangeOutputRetentionMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

// Load appends one forward-only transaction without database access.
func (s UserAnonymizePasswordChangeOutputRetentionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "user_anonymize_password_change_output_retention_migration"}
	if ctx == nil || nilStatusSource(s.Base) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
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
	if len(history) >= migrations.MaxMigrationFiles {
		return nil, invalid
	}
	required := []struct{ name, sql string }{
		{"identity_command_preparation", preparationSchemaSQL},
		{"identity_command_preparation_admission", admissionPreparationSchemaSQL},
		{"identity_request_keys", requestKeySQL},
		{"identity_request_key_preparation", requestKeyPreparationSQL},
		{"identity_user_anonymize_fence", userAnonymizeFenceSQL},
		{"identity_user_anonymize_fence_validate", userAnonymizeFenceValidateSQL},
		{"identity_signup_output_disposition", signupOutputDispositionSQL},
		{"identity_signup_output_disposition_validate", `SET LOCAL lock_timeout='2s';
ALTER TABLE identity.commands VALIDATE CONSTRAINT identity_signup_output_disposition_shape;`},
		{"identity_password_change_output_disposition", passwordChangeOutputDispositionSQL},
		{"identity_password_change_output_disposition_validate", passwordChangeOutputDispositionValidateSQL},
	}
	seen := make([]bool, len(required))
	var previous migrations.Version
	for _, step := range history {
		if step.Version() <= previous || step.Version() >= s.Version || step.Name() == "identity_password_change_output_retention" {
			return nil, invalid
		}
		previous = step.Version()
		for i, want := range required {
			if step.Name() != want.name {
				composing, ok := composingPreparationStep(want.name)
				if !ok || step.Name() != composing.name {
					continue
				}
				want = composing
			}
			expected, err := migrations.NewMigration(step.Version(), want.name, migrations.TransactionModeDefault, want.sql, "")
			if err != nil || seen[i] || step != expected {
				return nil, invalid
			}
			seen[i] = true
		}
	}
	for _, found := range seen {
		if !found {
			return nil, invalid
		}
	}
	step, err := migrations.NewMigration(s.Version, "identity_password_change_output_retention", migrations.TransactionModeDefault, passwordChangeOutputRetentionSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(slices.Clone(history), step), nil
}

// The native keyed preparation authenticates actor==session subject before
// retaining its immutable mapping (password/postgres/change_keyed_phase.go).
// The native replacement record does not exist until after output retention.
// Only the root row is locked here: the supported writer already holds its
// claim and root before the journal; a blocking root acquisition inside an
// UPDATE trigger would invert erasure's user-before-journal order.
var passwordChangeOutputRetentionRootSQL = `SELECT 1
 FROM identity.request_key_mappings r
 JOIN identity.identity_command_id_claims k ON k.command_id=r.command_id
  AND (k.tenant_id,k.purpose)=(r.tenant_id,r.route_id) AND NOT k.retired
 JOIN identity.users u ON (u.tenant_id,u.user_id)=(r.tenant_id,r.actor_id)
 WHERE r.command_id=NEW.command_id AND r.tenant_id=NEW.tenant_id
 AND r.actor_kind='user' AND r.method='POST' AND r.route_id='` + passwordChangeOutputPurpose + `'
 AND r.request_preparation_identity=decode('` + hex.EncodeToString(passwordChangeInputPreparationIdentity[:]) + `','hex')
 AND u.status='active' AND u.privacy_disposition='idle'
 FOR SHARE OF u NOWAIT`

var passwordChangeOutputRetentionSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
LOCK TABLE identity.commands IN SHARE ROW EXCLUSIVE MODE NOWAIT;
CREATE FUNCTION identity.guard_password_change_output_retention() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
 PERFORM ` + passwordChangeOutputRetentionRootSQL[len("SELECT "):] + `;
 IF NOT FOUND THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_password_change_output_retention_guard',MESSAGE='password change output requires active native subject';
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER identity_password_change_output_retention_insert BEFORE INSERT ON identity.commands
 FOR EACH ROW WHEN (NEW.purpose='` + passwordChangeOutputPurpose + `' AND NEW.preparation_ciphertext IS NOT NULL)
 EXECUTE FUNCTION identity.guard_password_change_output_retention();
CREATE TRIGGER identity_password_change_output_retention_update BEFORE UPDATE OF preparation_ciphertext ON identity.commands
 FOR EACH ROW WHEN (NEW.purpose='` + passwordChangeOutputPurpose + `' AND OLD.preparation_ciphertext IS NULL AND NEW.preparation_ciphertext IS NOT NULL)
 EXECUTE FUNCTION identity.guard_password_change_output_retention();`
