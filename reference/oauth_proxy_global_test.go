package reference_test

import (
	"testing"

	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	"github.com/faustbrian/go-identity/reference"
)

func TestOAuthProxyGlobalConsumerRequiresActualSelectedOwners(t *testing.T) {
	var features reference.FeatureSet
	if consumer, err := features.OAuthProxyGlobalCompromise(nil, nil); err == nil || consumer != nil {
		t.Fatal("unselected graph exposed a global proxy consumer")
	}
	if consumer, err := oauthpg.NewProxyGlobalCompromisePair(nil, nil, nil); err == nil || consumer != nil {
		t.Fatal("absent native owners exposed a global proxy consumer")
	}
}
