package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// PhoneSignupCreationMigrationSource extends existing original-command
// registration evidence for verified phone creation. Base must install the
// registration and acceptance histories, identifier normalization and retirement
// storage; install selected magic-link/username/passkey suffixes before this
// successor. All prior disposition arms remain intact. Storage alone enables
// neither signup nor OTP/session authority. Version follows every Base version.
// For an online upgrade of populated history, use the separate
// PhoneSignupCreationOnlineMigrationSource before installing either successor.
type PhoneSignupCreationMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

// Load appends copied forward-only history without IO or inferred prior signup.
func (s PhoneSignupCreationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	history, err := phoneSignupCreationBase(ctx, s.Base, s.Version)
	if err != nil {
		return nil, err
	}
	forward, err := migrations.NewMigration(s.Version, "identity_phone_signup_creation_bindings", migrations.TransactionModeDefault, phoneSignupCreationSchemaSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), forward), nil
}

func phoneSignupCreationBase(ctx context.Context, base migrations.Source, version migrations.Version) ([]migrations.Migration, error) {
	if ctx == nil || nilStatusSource(base) || version == 0 || version > migrations.Version(math.MaxInt64) {
		return nil, invalidPhoneSignupCreation()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, err := base.Load(ctx)
	if err != nil {
		return nil, err
	}
	if len(history) == 0 {
		return nil, invalidPhoneSignupCreation()
	}
	for _, old := range history {
		if old.Version() >= version {
			return nil, invalidPhoneSignupCreation()
		}
	}
	return history, nil
}

const phoneSignupCreationLegacyDropsSQL = `ALTER TABLE identity.registration_bindings
 DROP CONSTRAINT IF EXISTS registration_bindings_purpose_check,
 DROP CONSTRAINT IF EXISTS identity_registration_purpose_v2,
 DROP CONSTRAINT IF EXISTS identity_registration_purpose_v3,
 DROP CONSTRAINT IF EXISTS identity_registration_purpose_v4,
 DROP CONSTRAINT IF EXISTS identity_registration_disposition,
 DROP CONSTRAINT IF EXISTS identity_registration_disposition_v2,
 DROP CONSTRAINT IF EXISTS identity_registration_disposition_v3,
 DROP CONSTRAINT IF EXISTS identity_registration_disposition_v4,`

const phoneSignupCreationPurposeSQL = `
 ADD CONSTRAINT identity_registration_purpose_v5 CHECK (
  purpose IN ('identity.password.signup','identity.username.signup','identity.magic-link.consume','identity.passkey.register-verify','identity.phone.verify')
 )`

const phoneSignupCreationDispositionSQL = `
 ADD CONSTRAINT identity_registration_disposition_v5 CHECK (
  (purpose IN ('identity.password.signup','identity.username.signup') AND (
   (accepted_only AND user_id IS NULL AND identifier_id IS NULL AND credential_id IS NULL)
   OR (NOT accepted_only AND user_id IS NOT NULL AND identifier_id IS NOT NULL AND credential_id IS NOT NULL)
  ))
  OR (purpose IN ('identity.magic-link.consume','identity.phone.verify') AND NOT accepted_only
   AND user_id IS NOT NULL AND identifier_id IS NOT NULL AND credential_id IS NULL)
  OR (purpose='identity.passkey.register-verify' AND NOT accepted_only
   AND user_id IS NOT NULL AND identifier_id IS NULL AND credential_id IS NOT NULL)
 )`

const phoneSignupCreationSchemaSQL = phoneSignupCreationLegacyDropsSQL +
	phoneSignupCreationPurposeSQL + "," + phoneSignupCreationDispositionSQL + ";\n"

var _ migrations.Source = PhoneSignupCreationMigrationSource{}
