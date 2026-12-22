package reference

import (
	"testing"

	oauth "github.com/faustbrian/go-oauth-server"
)

// The resource route is mounted only when the two well-known documents name
// each other; any mismatch refuses it.
func TestReferenceResourceMetadataMustNameAuthorizationServer(t *testing.T) {
	authorization := oauth.DiscoveryOauthMetadata{Issuer: "https://issuer.example", ProtectedResources: []string{"https://issuer.example"}}
	resource := oauth.ProtectedResourceMetadata{Resource: "https://issuer.example", AuthorizationServers: []string{"https://issuer.example"}}
	if !referenceMetadataNameEachOther(authorization, resource) {
		t.Fatal("matching documents rejected")
	}
	for name, pair := range map[string]struct {
		authorization oauth.DiscoveryOauthMetadata
		resource      oauth.ProtectedResourceMetadata
	}{
		"resource not in protected_resources": {
			oauth.DiscoveryOauthMetadata{Issuer: "https://issuer.example", ProtectedResources: []string{"https://other.example"}}, resource},
		"issuer not in authorization_servers": {
			authorization, oauth.ProtectedResourceMetadata{Resource: "https://issuer.example", AuthorizationServers: []string{"https://other.example"}}},
		"both mismatched": {
			oauth.DiscoveryOauthMetadata{Issuer: "https://issuer.example", ProtectedResources: []string{"https://other.example"}},
			oauth.ProtectedResourceMetadata{Resource: "https://issuer.example", AuthorizationServers: []string{"https://other.example"}}},
		"empty documents": {oauth.DiscoveryOauthMetadata{}, oauth.ProtectedResourceMetadata{}},
		"empty values that name each other": {
			oauth.DiscoveryOauthMetadata{Issuer: "", ProtectedResources: []string{""}},
			oauth.ProtectedResourceMetadata{Resource: "", AuthorizationServers: []string{""}}},
	} {
		if referenceMetadataNameEachOther(pair.authorization, pair.resource) {
			t.Fatal("mismatched documents accepted", name)
		}
	}
}
