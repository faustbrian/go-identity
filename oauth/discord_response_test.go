package oauth

import "testing"

func TestDiscordTokenResponseRetainsOrdinaryExpiryAndScopeBoundaries(t *testing.T) {
	config := OIDCConfig{Scopes: []string{"identify"}, MaxResponseBytes: 4096, MaxTokenBytes: 256}
	for _, test := range []struct{ name, body string }{
		{"missing expiry", `{"access_token":"test-only-access","token_type":"Bearer","scope":"identify"}`},
		{"scope expansion", `{"access_token":"test-only-access","token_type":"Bearer","expires_in":604800,"scope":"identify email"}`},
		{"ID token", `{"access_token":"test-only-access","token_type":"Bearer","expires_in":604800,"scope":"identify","id_token":"not-an-OIDC-profile"}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			result, kind := parseTokenResponseWithPolicy(200, "application/json", []byte(test.body), config, false, false, OAuth2DiscordOAuthAppPolicy)
			defer result.clear()
			if kind != Unknown || len(result.access) != 0 {
				t.Fatal("Discord selected an unsupported token response")
			}
		})
	}
}
