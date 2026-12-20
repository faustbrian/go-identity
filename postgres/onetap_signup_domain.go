package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
)

// ApplyOneTap creates the exact prospective identity under the original direct
// assertion One Tap callback. It is not an ordinary OAuth callback alias. The
// native owner must prove signed verified email and bind the complete intent;
// the existing domain rechecks subject and mailbox occupancy in this Work.
func (d *OAuthSignupDomain) ApplyOneTap(ctx context.Context, w Work, owner FeatureExecutionContributor, command identity.Command, intent OAuthSignupIntent) (identity.User, error) {
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return identity.User{}, err
	}
	fail := func(err error) (identity.User, error) { return identity.User{}, w.fail(ctx, err) }
	if d == nil || d.repository == nil || w.state.oauthSignupCreation != nil || intent.ComparisonProfile != d.comparison {
		return fail(invalidOAuthSignup())
	}
	consumed, err := w.OneTapCallbackConsumption(owner)
	if err != nil {
		return fail(err)
	}
	_, feature, lifecycle, err := w.FeatureScope(owner)
	if err != nil || feature.Operation != OneTapCallbackOperation() || feature.Contributor != (ContributorDescriptor{Owner: "identity/oauth/postgres", ContractID: "identity.oauth.onetap-completion", Version: 1}) || lifecycle != (LifecyclePlan{EventType: "session.created.v1", BeforeVersion: 1, AfterVersion: 2}) {
		return fail(invalidOAuthSignup())
	}
	account, err := OneTapAssertionAccount(command, intent.Account.Account.Provider, intent.Account.Account.Issuer)
	if err != nil || account != intent.Account {
		return fail(invalidOAuthSignup())
	}
	if err := validateOAuthSignupIntentField(command, intent); err != nil {
		return fail(err)
	}
	if !d.enlisted(w.state.execution.reservation.plan) || intent.ValidUntil.After(consumed.Plan.ExpiresAt) {
		return fail(invalidOAuthSignup())
	}
	return d.create(ctx, w, owner, command, intent, consumed.Command.TenantID, OneTapCallbackOperation())
}

// OneTapSignupUser returns only the initial identity this exact One Tap Work
// created. Existing users and ordinary callback creations confer no authority.
func (w Work) OneTapSignupUser(ctx context.Context, owner FeatureExecutionContributor, command identity.Command) (identity.User, error) {
	return w.signupUser(ctx, owner, command, OneTapCallbackOperation())
}
