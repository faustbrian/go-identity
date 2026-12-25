package passwordpostgres

import (
	"context"
	"math"
	"reflect"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeMaterialMigrationSource adds an explicit generation-bound erased
// state to current material without deleting its structural signup custody.
// Base must retain authentic native password history. Allocate three permanent
// ordered versions after Base and install all phases before enabling erasure.
// Add retains the old verifier guard; Validate scans separately; Cutover only
// relaxes the old guard after validation. Exclusive lock waits are bounded.
// Disable erasure on code rollback and retain this forward-only schema.
type UserAnonymizeMaterialMigrationSource struct {
	Base                                        migrations.Source
	AddVersion, ValidateVersion, CutoverVersion migrations.Version
}

var _ migrations.Source = UserAnonymizeMaterialMigrationSource{}

// Load supplies immutable forward-only SQL without IO or migration execution.
// Missing, changed, unordered or unknown native predecessors return no history.
func (s UserAnonymizeMaterialMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Base == nil || s.AddVersion == 0 || s.ValidateVersion <= s.AddVersion || s.CutoverVersion <= s.ValidateVersion || s.CutoverVersion > migrations.Version(math.MaxInt64) {
		return nil, password.ErrPasswordWork
	}
	base := reflect.ValueOf(s.Base)
	switch base.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		if base.IsNil() {
			return nil, password.ErrPasswordWork
		}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	valid := validUserAnonymizeMaterialPredecessors(ctx, history, s.AddVersion)
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	if !valid {
		return nil, password.ErrPasswordWork
	}
	result := append([]migrations.Migration(nil), history...)
	for _, step := range []struct {
		version migrations.Version
		name    string
		sql     string
	}{
		{s.AddVersion, "identity_password_user_anonymize_material_add", userAnonymizeMaterialAddSQL},
		{s.ValidateVersion, "identity_password_user_anonymize_material_validate", userAnonymizeMaterialValidateSQL},
		{s.CutoverVersion, "identity_password_user_anonymize_material_cutover", userAnonymizeMaterialCutoverSQL},
	} {
		migration, err := migrations.NewMigration(step.version, step.name, migrations.TransactionModeDefault, step.sql, "")
		if err != nil {
			return nil, password.ErrPasswordWork
		}
		result = append(result, migration)
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	return result, nil
}

type userAnonymizeMaterialHistory []migrations.Migration

func (h userAnonymizeMaterialHistory) Load(context.Context) ([]migrations.Migration, error) {
	return append([]migrations.Migration(nil), h...), nil
}

func validUserAnonymizeMaterialPredecessors(ctx context.Context, history []migrations.Migration, before migrations.Version) bool {
	canonical, err := (MigrationSource{}).Load(ctx)
	if err != nil || len(history) < len(canonical) || len(history) > migrations.MaxMigrationFiles-3 {
		return false
	}
	seen := make(map[string]bool, len(history))
	var previous migrations.Version
	deletionVerified := -1
	for i, step := range history {
		if step.Version() <= previous || step.Version() >= before || seen[step.Name()] {
			return false
		}
		previous, seen[step.Name()] = step.Version(), true
		if i < len(canonical) {
			if step != canonical[i] {
				return false
			}
			continue
		}
		if sql, _ := userAnonymizeKnownPredecessorSQL(ctx, step); sql != "" {
			expected, err := migrations.NewMigration(step.Version(), step.Name(), migrations.TransactionModeDefault, sql, "")
			if err != nil || step != expected {
				return false
			}
			continue
		}
		// The organization deletion purpose suffix is authenticated by its own
		// owner: its add step regenerates and compares the whole three-step
		// suffix, and its later steps are accepted only after that.
		if deletion, offset := organizationDeletionSuffixOffset(step.Name()); deletion {
			if offset != 0 {
				if deletionVerified != i-offset {
					return false
				}
				continue
			}
			if i+2 >= len(history) {
				return false
			}
			owned, err := (OrganizationDeletionReauthenticationMigrationSource{
				Base: userAnonymizeMaterialHistory(history[:i]), AddVersion: step.Version(),
				ValidateVersion: history[i+1].Version(), CutoverVersion: history[i+2].Version(),
			}).Load(ctx)
			if err != nil || len(owned) != i+3 {
				return false
			}
			for j := range 3 {
				if history[i+j] != owned[i+j] {
					return false
				}
			}
			deletionVerified = i
			continue
		}
		// Reuse the consumption owner's complete native predecessor validation
		// and exact generated suffix, including intentionally different profiles.
		start := i
		switch step.Name() {
		case "identity_password_user_anonymize_consumption_validate":
			start--
		case "identity_password_user_anonymize_consumption_cutover":
			start -= 2
		case "identity_password_user_anonymize_consumption_add":
		default:
			return false
		}
		if start < len(canonical) || start+2 >= len(history) {
			return false
		}
		owned, err := (UserAnonymizeConsumptionMigrationSource{
			Base: userAnonymizeMaterialHistory(history[:start]), AddVersion: history[start].Version(),
			ValidateVersion: history[start+1].Version(), CutoverVersion: history[start+2].Version(),
		}).Load(ctx)
		if err != nil || len(owned) != start+3 || step != owned[i] {
			return false
		}
	}
	return identity.CallerCause(ctx) == nil
}

// Nullable metadata does not rewrite active rows. The new guard is enforced
// immediately for writes while the original NOT NULL/length guard stays live.
// An ordinary replacement changes only hash/version; it cannot clear the
// generation tuple and therefore cannot revive an erased credential.
const userAnonymizeMaterialAddSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE identity_password.credentials
 ADD COLUMN erased_cascade_id text COLLATE "C",
 ADD COLUMN erased_generation identity.version,
 ADD COLUMN erased_contract_version bigint,
 ADD COLUMN erased_contract_fingerprint bytea,
 ADD COLUMN erased_retention_policy_version identity.version,
 ADD CONSTRAINT credentials_user_anonymize_material CHECK (
  (encoded_hash IS NOT NULL AND octet_length(encoded_hash) BETWEEN 1 AND 16384
   AND num_nonnulls(erased_cascade_id,erased_generation,erased_contract_version,erased_contract_fingerprint,erased_retention_policy_version)=0)
  OR (encoded_hash IS NULL
   AND num_nonnulls(erased_cascade_id,erased_generation,erased_contract_version,erased_contract_fingerprint,erased_retention_policy_version)=5
   AND erased_cascade_id ~ '^[A-Za-z0-9_-]{22}$'
   AND erased_contract_version BETWEEN 1 AND 4294967295
   AND octet_length(erased_contract_fingerprint)=32
   AND erased_contract_fingerprint<>decode(repeat('00',32),'hex'))
 ) NOT VALID;`

const userAnonymizeMaterialValidateSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE identity_password.credentials VALIDATE CONSTRAINT credentials_user_anonymize_material;`

// Refuse a missing or unvalidated guard rather than enabling nullable material
// when a partially installed deployment has not completed validation.
const userAnonymizeMaterialCutoverSQL = `SET LOCAL lock_timeout='2s';
LOCK TABLE identity_password.credentials IN ACCESS EXCLUSIVE MODE;
DO $identity_password_material_cutover$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
  WHERE conrelid='identity_password.credentials'::pg_catalog.regclass
  AND conname='credentials_user_anonymize_material' AND contype='c' AND convalidated)
 THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='password material erasure guard is not validated';
 END IF;
END
$identity_password_material_cutover$;
ALTER TABLE identity_password.credentials
 ALTER COLUMN encoded_hash DROP NOT NULL,
 DROP CONSTRAINT credentials_encoded_hash_check;`

// organizationDeletionSuffixOffset reports whether name is a step of the
// organization deletion consumption suffix and its offset from the add step.
func organizationDeletionSuffixOffset(name string) (bool, int) {
	for offset, suffix := range []string{organizationDeletionConsumptionAdd, "identity_password_organization_deletion_consumption_validate", "identity_password_organization_deletion_consumption_cutover"} {
		if name == suffix {
			return true, offset
		}
	}
	return false, 0
}
