package reference_test

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	"github.com/faustbrian/go-identity/reference"
	outbox "github.com/faustbrian/go-transactional-outbox/v2"
)

func TestOAuthProxyUnlinkRetirementRejectsAbsentGraph(t *testing.T) {
	var features reference.FeatureSet
	result, err := features.RetireUnlinkedOAuthProxyPreviewOrigin(t.Context(), outbox.Envelope{}, oauthpg.ProxyPreviewUnlinkRetirementRequest{})
	var forbidden identity.ForbiddenError
	if !errors.As(err, &forbidden) || result != (identity.CommandResult{}) {
		t.Fatal("an absent graph exposed proxy unlink retirement")
	}
}
