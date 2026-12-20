package mfapostgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// OneTapSignupMigrationSource is an opt-in forward-only successor after all
// selected signup MFA history, including OAuthSignupMigrationSource. It retains
// existing initialization purposes and adds only explicit One Tap creation.
// Install expansion then validation before activating new code; do not install
// earlier narrower signup suffixes afterward. No existing factors are backfilled.
type OneTapSignupMigrationSource struct {
	Base                       migrations.Source
	Version, ValidationVersion migrations.Version
}

// Load preserves Base byte-for-byte and appends bounded expansion and separate
// validation without I/O. Invalid composition returns no partial history.
func (s OneTapSignupMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, invalidAuthority()
	}
	history, err := (MagicLinkSignupMigrationSource{Base: s.Base, Version: s.Version}).Load(ctx)
	if err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_mfa_onetap_signup_expand", migrations.TransactionModeDefault, oneTapSignupExpansionSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_mfa_onetap_signup_validate", migrations.TransactionModeDefault, oneTapSignupValidationSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	history[len(history)-1] = expand
	return append(history, validate), nil
}

const oneTapSignupExpansionSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE identity_mfa.factor_authorities
 DROP CONSTRAINT IF EXISTS factor_authorities_initialized_purpose_check,
 DROP CONSTRAINT IF EXISTS factor_authorities_initialized_purpose_v2,
 DROP CONSTRAINT IF EXISTS factor_authorities_initialized_purpose_v3,
 DROP CONSTRAINT IF EXISTS factor_authorities_initialized_purpose_v4,
 DROP CONSTRAINT IF EXISTS factor_authorities_initialized_purpose_oauth_v1,
 ADD CONSTRAINT factor_authorities_initialized_purpose_onetap_v1 CHECK (
  initialized_purpose IN ('identity.password.signup','identity.magic-link.consume','identity.username.signup','identity.passkey.register-verify','identity.oauth.callback','identity.oauth.onetap-callback')
 ) NOT VALID;
`
const oneTapSignupValidationSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE identity_mfa.factor_authorities VALIDATE CONSTRAINT factor_authorities_initialized_purpose_onetap_v1;
`
