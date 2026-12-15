package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// PhoneSignupCreationOnlineMigrationSource expands populated registration
// history without scanning it under the replacement lock. Base is the same
// installed predecessor as the legacy source. Choose this history before
// installing either successor; an already applied legacy migration must keep
// its original history. Apply both steps before enabling phone signup.
type PhoneSignupCreationOnlineMigrationSource struct {
	Base                       migrations.Source
	Version, ValidationVersion migrations.Version
}

// Load appends a lock-bounded metadata replacement and a separately committed
// validation. The replacement always enforces the new checks on writes;
// validation reads retained rows without excluding ordinary registration writes.
func (s PhoneSignupCreationOnlineMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, invalidPhoneSignupCreation()
	}
	history, err := phoneSignupCreationBase(ctx, s.Base, s.Version)
	if err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_phone_signup_creation_expand", migrations.TransactionModeDefault, phoneSignupCreationExpansionSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_phone_signup_creation_validate", migrations.TransactionModeDefault, phoneSignupCreationValidationSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), expand, validate), nil
}

const phoneSignupCreationExpansionSQL = "SET LOCAL lock_timeout = '5s';\n" +
	phoneSignupCreationLegacyDropsSQL +
	phoneSignupCreationPurposeSQL + " NOT VALID," + phoneSignupCreationDispositionSQL + " NOT VALID;\n"

const phoneSignupCreationValidationSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE identity.registration_bindings
 VALIDATE CONSTRAINT identity_registration_purpose_v5,
 VALIDATE CONSTRAINT identity_registration_disposition_v5;
`

var _ migrations.Source = PhoneSignupCreationOnlineMigrationSource{}
