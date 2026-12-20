package oauthserverhttp

import (
	"context"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// NewFeatureWithPairwiseAccountSelection adds explicit native account choice to
// the existing confidential Basic browser profile. It does not enable public
// clients, reauthentication, max_age, or another route. The native issuer owns
// exact pairwise registration, both member cookies/CSRF and one-use continuation.
func NewFeatureWithPairwiseAccountSelection(ctx context.Context, c FeatureConfig, browser HumanAuthorizationConfig, selection AccountSelectionAuthorizationConfig) (identityhttp.Feature, error) {
	profile, err := newAccountSelectionHTTPProfile(&selection)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	feature, err := NewFeatureWithConfidentialCode(ctx, c)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	return newHumanAuthorizationFeature(ctx, c, browser, feature, humanAuthorizationProfile{selection: profile})
}
