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

func oauthSignupCallbackClaim(q claimRequest) bool {
	return q.feature != nil && *q.feature == oauthSigninAccountOperation()
}
