package postgres

import (
	"context"
	identity "github.com/faustbrian/go-identity"
)

// OAuthSignupPreparationRefusalContributor authenticates the explicit native
// signup owner's definitive unverified-email refusal. Restore binds the exact
// original callback and generation without exchange or authority renewal.
// Cleanup borrows fenced Work only to erase that callback's spent RP custody;
// the existing coordinator owns denial audit, state release and terminalization.
type OAuthSignupPreparationRefusalContributor interface {
	FeatureAdmissionPreparationContributor
	RestoreOAuthSignupPreparationRefusal(context.Context, identity.Command, uint64, []byte) (bool, error)
	CleanupOAuthSignupPreparationRefusal(context.Context, Work) error
}

// OAuthSigninMFARefusalContributor additionally reports that an authenticated
// OAuth signin refusal is the sealed mfa-required output of a verified user
// with enrolled factors. The terminal stays the existing denied refusal, but
// its audit carries reason step_up_required instead of not_authorized, so it is
// not read as an attack. It charges no counter or risk signal either way.
// The report binds the exact original command and generation, without IO.
type OAuthSigninMFARefusalContributor interface {
	OAuthSignupPreparationRefusalContributor
	OAuthSigninMFARequired(context.Context, identity.Command, uint64, []byte) (bool, error)
}

func oauthSignupCallbackClaim(q claimRequest) bool {
	return q.feature != nil && *q.feature == oauthSigninAccountOperation()
}
