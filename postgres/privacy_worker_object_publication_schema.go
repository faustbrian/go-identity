package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// PrivacyExportObjectPublicationMigrationSource installs the optional primary
// publication and erasure-request metadata after the private seal migration.
// Existing staging or sealed objects need no backfill and remain private.
type PrivacyExportObjectPublicationMigrationSource struct {
	Base              migrations.Source
	Version           migrations.Version
	ValidationVersion migrations.Version
}

// Load appends separate expansion and validation without rewriting rows.
func (s PrivacyExportObjectPublicationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "privacy_export_object_publication_migration"}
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
	var expanded, validated bool
	for _, migration := range history {
		if migration.Version() >= s.Version {
			return nil, invalid
		}
		expanded = expanded || migration.Name() == "identity_privacy_export_object_seal" && migration.UpSQL() == privacyExportObjectSealSQL
		validated = validated || expanded && migration.Name() == "identity_privacy_export_object_seal_validate" && migration.UpSQL() == privacyExportObjectSealValidateSQL
	}
	if !validated {
		return nil, invalid
	}
	expand, err := migrations.NewMigration(s.Version, "identity_privacy_export_object_publication", migrations.TransactionModeDefault, privacyExportObjectPublicationSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_privacy_export_object_publication_validate", migrations.TransactionModeDefault, privacyExportObjectPublicationValidateSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), expand, validate), nil
}

const privacyExportObjectPublicationSQL = `SET LOCAL lock_timeout = '2s';
ALTER TABLE identity.privacy_export_objects
 ADD COLUMN published_at timestamptz,
 ADD COLUMN erasure_operation_id text COLLATE "C",
 ADD COLUMN erasure_generation numeric,
 ADD COLUMN erasure_reason text COLLATE "C",
 ADD COLUMN erasure_requested_at timestamptz,
 ADD COLUMN erasure_deadline timestamptz,
 ADD COLUMN erasure_legal_hold_version numeric,
 ADD CONSTRAINT identity_privacy_export_object_publication_shape CHECK (
  (published_at IS NULL OR (sealed_at IS NOT NULL AND isfinite(published_at)
    AND published_at>=sealed_at AND published_at<timestamptz '10000-01-01 00:00:00+00'))
  AND (status<>'published' OR published_at IS NOT NULL)
  AND (status NOT IN ('staging','sealed') OR published_at IS NULL)
  AND ((status IN ('staging','sealed','published')
    AND num_nonnulls(erasure_operation_id,erasure_generation,erasure_reason,erasure_requested_at,erasure_deadline,erasure_legal_hold_version)=0)
   OR (status IN ('erasure-pending','erasure-outcome-unknown','erased','retained-encrypted-under-hold')
    AND num_nonnulls(erasure_operation_id,erasure_generation,erasure_reason,erasure_requested_at,erasure_deadline,erasure_legal_hold_version)=6
    AND erasure_operation_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND erasure_operation_id<>'AAAAAAAAAAAAAAAAAAAAAA'
    AND erasure_generation BETWEEN 1 AND 18446744073709551615 AND scale(erasure_generation)=0
    AND erasure_legal_hold_version BETWEEN 1 AND 18446744073709551615 AND scale(erasure_legal_hold_version)=0
    AND erasure_reason IN ('authority-changed','lifetime-expired','job-terminated','losing-generation','legal-hold')
    AND isfinite(erasure_requested_at) AND erasure_requested_at>=COALESCE(published_at,sealed_at,created_at)
    AND erasure_requested_at<erasure_deadline AND erasure_deadline<timestamptz '10000-01-01 00:00:00+00'))
 ) NOT VALID;`

const privacyExportObjectPublicationValidateSQL = `SET LOCAL lock_timeout = '2s';
ALTER TABLE identity.privacy_export_objects VALIDATE CONSTRAINT identity_privacy_export_object_publication_shape;`
