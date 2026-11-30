//go:build oauthbase

package routerconsumer_test

import (
	"context"
	"errors"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	oauthbase "github.com/faustbrian/go-identity/http/oauthserver/base"
)

// This file is copied to the external router consumer only for its selected
// OAuth build. It intentionally does not import the full or device adapter.
func TestSelectedOAuthBaseRequiresNativeIssuer(t *testing.T) {
	for _, tc := range []struct {
		name string
		ctor func(context.Context, oauthbase.FeatureConfig) (identityhttp.Feature, error)
	}{
		{"client credentials", oauthbase.NewFeature},
		{"restricted workload exchange", oauthbase.NewFeatureWithWorkloadExchange},
	} {
		t.Run(tc.name, func(t *testing.T) {
			feature, err := tc.ctor(t.Context(), oauthbase.FeatureConfig{Token: true})
			if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" || len(feature.Operations()) != 0 {
				t.Fatal("missing native issuer did not fail closed", err)
			}
		})
	}
}
