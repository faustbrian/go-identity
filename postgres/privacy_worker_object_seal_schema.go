package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// PrivacyExportObjectSealMigrationSource adds the immutable manifest,
// ciphertext receipt and primary seal time to private object custody.
// Existing staging rows need no backfill and do not become sealed or ready.
type PrivacyExportObjectSealMigrationSource struct {
	Base              migrations.Source
	Version           migrations.Version
	ValidationVersion migrations.Version
}

var _ migrations.Source = PrivacyExportObjectSealMigrationSource{}

// Load appends separate expansion and validation transactions. No existing
// object or job rows are rewritten, and no store is contacted.
func (s PrivacyExportObjectSealMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "privacy_export_object_seal_migration"}
	if ctx == nil || nilStatusSource(s.Base) || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, invalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	var found bool
	for _, migration := range history {
		if migration.Version() >= s.Version {
			return nil, invalid
		}
		found = found || migration.Name() == "identity_privacy_export_objects" && migration.UpSQL() == privacyExportObjectSQL
	}
	if !found {
		return nil, invalid
	}
	expand, err := migrations.NewMigration(s.Version, "identity_privacy_export_object_seal", migrations.TransactionModeDefault, privacyExportObjectSealSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_privacy_export_object_seal_validate", migrations.TransactionModeDefault, privacyExportObjectSealValidateSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), expand, validate), nil
}

// Destructive states may follow a staging-only failure or a completed seal;
// keep the receipt, if present, whole. Validation does not take the relation
// lock across the initial expansion or touch any job readiness fields.
const privacyExportObjectSealSQL = `SET LOCAL lock_timeout = '2s';
ALTER TABLE identity.privacy_export_objects
 ADD COLUMN manifest_record bytea,
 ADD COLUMN manifest_digest bytea,
 ADD COLUMN ciphertext_bytes bigint,
 ADD COLUMN ciphertext_digest bytea,
 ADD COLUMN sealed_at timestamptz,
 ADD CONSTRAINT identity_privacy_export_object_seal_shape CHECK (
  (num_nonnulls(manifest_record,manifest_digest,ciphertext_bytes,ciphertext_digest,sealed_at)=0 AND status NOT IN ('sealed','published')) OR
  (num_nonnulls(manifest_record,manifest_digest,ciphertext_bytes,ciphertext_digest,sealed_at)=5 AND status<>'staging'
   AND octet_length(manifest_record) BETWEEN 1 AND 65536 AND octet_length(manifest_digest)=32
   AND ciphertext_bytes BETWEEN 1 AND 1073741824 AND octet_length(ciphertext_digest)=32
   AND isfinite(sealed_at) AND sealed_at>=created_at AND sealed_at<timestamptz '10000-01-01 00:00:00+00')) NOT VALID;`

const privacyExportObjectSealValidateSQL = `SET LOCAL lock_timeout = '2s';
ALTER TABLE identity.privacy_export_objects VALIDATE CONSTRAINT identity_privacy_export_object_seal_shape;`
