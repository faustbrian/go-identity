package anonymoushttp_test

import (
	"errors"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	anonymoushttp "github.com/faustbrian/go-identity/http/anonymous"
)

func TestAnonymousFeatureRefusesEachIncompleteRoute(t *testing.T) {
	signin, _, _ := signinFixture(t)
	deletion, _, _, _ := deletionFixture(t)
	upgrade, _, _, _ := upgradeFixture(t)
	deletion.Service, upgrade.Service = nil, nil
	for name, config := range map[string]anonymoushttp.FeatureConfig{
		"deletion": {Signin: &signin, Deletion: &deletion},
		"upgrade":  {Signin: &signin, Upgrade: &upgrade},
	} {
		if feature, err := anonymoushttp.NewFeature(config); !errors.Is(err, identityhttp.ErrInvalidInput) || len(feature.Operations()) != 0 {
			t.Fatal("an incomplete route selected the feature", name, err)
		}
	}
}

func TestAnonymousFeatureRefusesInvalidMiddleware(t *testing.T) {
	signin, _, _ := signinFixture(t)
	feature, err := anonymoushttp.NewFeatureWithMiddleware(anonymoushttp.FeatureConfig{Signin: &signin}, []identityhttp.MiddlewareDescriptor{{}})
	if !errors.Is(err, identityhttp.ErrInvalidInput) || len(feature.Operations()) != 0 {
		t.Fatal("an invalid middleware descriptor selected the feature", err)
	}
}
