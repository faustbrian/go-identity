package mfapostgres

import (
	"context"
	"encoding/base64"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// InitializeOAuthSignup establishes known-empty factor authority only for the
// exact new identity created by this callback's protected Work. Missing factor
// rows for existing accounts never grant this permission. It inserts, never
// upserts or resets, using the existing MFA owner and command foreign key.
// Call after OAuthSignupDomain.Apply and before session creation. Any failure
// must abort the original coordinator Work. Install OAuthSignupMigrationSource.
func InitializeOAuthSignup(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command) error {
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return err
	}
	user, err := w.OAuthSignupUser(ctx, owner, command)
	if err != nil {
		return err
	}
	binding, err := w.Scope()
	if err != nil {
		return err
	}
	if binding.OperationID != "identity.oauth.callback" || user.Validate(binding.TenantID) != nil || user.Status != identity.StatusActive || user.Version != 1 {
		return invalidAuthority()
	}
	commandID, err := base64.RawURLEncoding.Strict().DecodeString(string(binding.CommandID))
	if err != nil || len(commandID) != 16 {
		return invalidAuthority()
	}
	defer clear(commandID)
	inserted, err := w.Exec(ctx, `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose) VALUES($1,$2,1,0,$3,$4)`, string(user.TenantID), string(user.ID), commandID, binding.OperationID)
	if err != nil {
		return identity.UnavailableError{}
	}
	if inserted != 1 {
		return identity.ForbiddenError{}
	}
	return nil
}
