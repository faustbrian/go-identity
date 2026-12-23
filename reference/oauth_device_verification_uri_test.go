package reference

import (
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	oauth "github.com/faustbrian/go-oauth-server"
)

func TestReferenceOAuthDeviceRejectsUnregisteredVerificationURI(t *testing.T) {
	issuer, err := oauth.NewIssuer("https://issuer.example")
	if err != nil {
		t.Fatal(err)
	}
	owner, err := oauth.NewPlatformOwner("platform")
	if err != nil {
		t.Fatal(err)
	}
	scopes, err := oauth.NewScopeCatalog([]string{"identity:read"})
	if err != nil {
		t.Fatal(err)
	}
	protocol, err := (oauth.Config{AccessFormat: oauth.AccessFormatOpaque, 
		Issuer: issuer, Environment: "reference-device", Resource: "https://resource.example", Scopes: scopes,
		Clients: []oauth.Client{{ID: "screen", Owner: owner, Version: 1, Public: true, AuthenticationMethod: "none", DeviceAuthorization: true,
			Redirects: []string{"https://client.example/callback"}, Scopes: scopes.Scopes(), Resource: "https://resource.example"}},
		Clock: clock.System{}, MaximumDuration: time.Second, CodeTTL: time.Minute,
		ContinuationTTL: time.Minute, AccessTTL: time.Minute, RefreshTTL: time.Hour,
	}).Validated()
	if err != nil {
		t.Fatal("invalid original OAuth device fixture", err)
	}
	policy := oauth.DevicePolicy{Enabled: true, TenantID: "tenant", VerificationURI: issuer.String() + "/v1/oauth-server/device-inspect",
		AuthorizationEndpoint: issuer.String() + "/oauth2/device_authorization", TokenEndpoint: issuer.String() + "/oauth2/token",
		TTL: time.Minute, PollInterval: 5 * time.Second, VerificationURICompleteBytes: 512, LookupLimit: 32}
	if !validReferenceDeviceProtocol(protocol, policy, time.Second) {
		t.Fatal("canonical registered verification endpoint was rejected")
	}
	for name, uri := range map[string]string{
		"unmounted-ui":   issuer.String() + "/device",
		"lookalike":      issuer.String() + "/v1/oauth-server/device-inspect/",
		"encoded-path":   issuer.String() + "/v1/oauth-server/%64evice-inspect",
		"query":          issuer.String() + "/v1/oauth-server/device-inspect?user_code=BCDF-GHJK",
		"foreign-origin": "https://other.example/v1/oauth-server/device-inspect",
	} {
		t.Run(name, func(t *testing.T) {
			selected := policy
			selected.VerificationURI = uri
			if validReferenceDeviceProtocol(protocol, selected, time.Second) {
				t.Fatal("Reference accepted an unregistered verification endpoint")
			}
		})
	}
}
