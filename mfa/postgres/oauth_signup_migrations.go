package mfapostgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// OAuthSignupMigrationSource expands existing factor-initialization provenance
// for explicit generic OIDC first-account signup. Base installs the existing
// MFA factor-authority prefix. Install this successor after every selected
// password/magic-link/username/passkey signup suffix, before enabling OAuth
// signup; those earlier immutable suffixes must not
// be installed afterward because they deliberately restore narrower CHECKs.
// Expansion is metadata-only under a bounded lock; separate validation permits
// ordinary writes. Existing factor generations and SSO provenance are unchanged.
// There is no downgrade or inference that an existing user has no factors.
type OAuthSignupMigrationSource struct {
	Base                       migrations.Source
	Version, ValidationVersion migrations.Version
}

// Load returns copied forward-only history without IO. The caller owns bounded
// migration execution; new code remains opt-in until both steps have applied.
func (s OAuthSignupMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, invalidAuthority()
	}
	history, err := (MagicLinkSignupMigrationSource{Base: s.Base, Version: s.Version}).Load(ctx)
	if err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_mfa_oauth_signup_expand", migrations.TransactionModeDefault, oauthSignupExpansionSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_mfa_oauth_signup_validate", migrations.TransactionModeDefault, oauthSignupValidationSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	history[len(history)-1] = expand
	return append(history, validate), nil
}

const oauthSignupExpansionSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE identity_mfa.factor_authorities
 DROP CONSTRAINT IF EXISTS factor_authorities_initialized_purpose_check,
 DROP CONSTRAINT IF EXISTS factor_authorities_initialized_purpose_v2,
 DROP CONSTRAINT IF EXISTS factor_authorities_initialized_purpose_v3,
 DROP CONSTRAINT IF EXISTS factor_authorities_initialized_purpose_v4,
 ADD CONSTRAINT factor_authorities_initialized_purpose_oauth_v1 CHECK (
  initialized_purpose IN ('identity.password.signup','identity.magic-link.consume','identity.username.signup','identity.passkey.register-verify','identity.oauth.callback')
 ) NOT VALID;
`
const oauthSignupValidationSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE identity_mfa.factor_authorities VALIDATE CONSTRAINT factor_authorities_initialized_purpose_oauth_v1;
`
