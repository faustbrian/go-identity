package reference

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestOAuthDynamicRegistrationAdministrationUnavailable(t *testing.T) {
	for _, features := range []FeatureSet{
		{},
		{state: &storeState{}},
		{state: &storeState{features: &featureState{}}},
		{state: &storeState{features: &featureState{oauthConfidentialOIDC: &oauthConfidentialOIDCState{public: true}}}},
	} {
		admin, err := features.OAuthDynamicRegistrationAdministration()
		var unavailable identity.UnavailableError
		if admin != nil || !errors.As(err, &unavailable) {
			t.Fatal("unselected registration must not grant administration")
		}
	}
}

func TestOAuthDynamicRegistrationAdminZeroUnavailable(t *testing.T) {
	for _, admin := range []*OAuthDynamicRegistrationAdmin{nil, {}} {
		err := admin.BootstrapInitialAccessToken(context.Background(), time.Now().Add(time.Minute))
		var unavailable identity.UnavailableError
		if !errors.As(err, &unavailable) {
			t.Fatal("zero administration must not grant provisioning")
		}
	}
}
