package mfapostgres

import (
	"context"
	"encoding/base64"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// InitializeOneTapSignup inserts known-empty MFA only for the exact initial
// user just created by OAuthSignupDomain.ApplyOneTap in this protected Work.
// It never repairs missing authority for an existing user, resets a factor
// generation, or reuses ordinary OAuth callback authority. Install the separate
// OneTapSignupMigrationSource expansion and validation before activation.
func InitializeOneTapSignup(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command) error {
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return err
	}
	user, err := w.OneTapSignupUser(ctx, owner, command)
	if err != nil {
		return err
	}
	binding, err := w.Scope()
	if err != nil {
		return err
	}
	if binding.OperationID != "identity.oauth.onetap-callback" || user.Validate(binding.TenantID) != nil || user.Status != identity.StatusActive || user.Version != 1 {
		return invalidAuthority()
	}
	commandID, err := base64.RawURLEncoding.Strict().DecodeString(string(binding.CommandID))
	if err != nil || len(commandID) != 16 {
		return invalidAuthority()
	}
	defer clear(commandID)
	n, err := w.Exec(ctx, `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose) VALUES($1,$2,1,0,$3,$4)`, string(user.TenantID), string(user.ID), commandID, binding.OperationID)
	if err != nil {
		return identity.UnavailableError{}
	}
	if n != 1 {
		return identity.ForbiddenError{}
	}
	return nil
}
