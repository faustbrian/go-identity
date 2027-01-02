package oauthhttp

import (
	"testing"

	"github.com/faustbrian/go-identity/session"
)

// The account-level operations compose into one identity/oauth feature, and
// an invalid sub-configuration fails the whole composition.
func TestFeatureComposesAccountOperations(t *testing.T) {
	info, _, _ := providerInfoFixture(t)
	refresh, _, _ := providerRefreshFixture(t)
	access := providerAccessTokenHandlerFixture(t).config
	feature, err := NewFeature(FeatureConfig{ProviderInfo: &info, Refresh: &refresh, AccessToken: &access})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, op := range feature.Operations() {
		seen[op.Record.OperationID] = op.Wire != nil
	}
	if !seen[providerInfoOperation] || !seen[providerRefreshOperation] || !seen[providerAccessTokenOperation] || len(seen) != 3 {
		t.Fatal("the account operations did not compose with their wires", seen)
	}
	for name, config := range map[string]func() FeatureConfig{
		"invalid info": func() FeatureConfig {
			bad := info
			bad.Service = nil
			return FeatureConfig{ProviderInfo: &bad}
		},
		"invalid refresh": func() FeatureConfig {
			bad := refresh
			bad.Service = nil
			return FeatureConfig{Refresh: &bad}
		},
		"invalid access token": func() FeatureConfig {
			bad := access
			bad.Service = nil
			return FeatureConfig{AccessToken: &bad}
		},
		"unnamed access-token cookie": func() FeatureConfig {
			bad := access
			bad.Cookie = session.CookiePolicy{}
			return FeatureConfig{AccessToken: &bad}
		},
		"invalid link start": func() FeatureConfig {
			bad, _, _ := linkStartFixture(t, "query")
			bad.Start = nil
			return FeatureConfig{LinkStart: &bad}
		},
		"nothing selected": func() FeatureConfig { return FeatureConfig{} },
	} {
		if _, err := NewFeature(config()); err == nil {
			t.Fatal(name, "composed")
		}
	}
}
