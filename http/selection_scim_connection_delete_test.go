package identityhttp_test

import (
	"net/http"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestSCIMConnectionDeleteSelectsOnlyExactStoredSynchronizer(t *testing.T) {
	const operation = "identity.scim.connection-delete"
	exact := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
	for _, tc := range []struct {
		name, operation string
		csrf            identityhttp.CSRFPolicy
		want            bool
	}{
		{"stored", operation, exact, true},
		{"no csrf", operation, identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, false},
		{"alternate header", operation, identityhttp.CSRFPolicy{Mode: exact.Mode, TokenHeader: "X-Alternate-CSRF", RefererFallback: exact.RefererFallback}, false},
		{"referer fallback", operation, identityhttp.CSRFPolicy{Mode: exact.Mode, TokenHeader: exact.TokenHeader, RefererFallback: identityhttp.RefererFallbackSameOriginHTTPS}, false},
		{"independent age", operation, identityhttp.CSRFPolicy{Mode: exact.Mode, TokenHeader: exact.TokenHeader, RefererFallback: exact.RefererFallback, TokenMaximumAge: time.Minute}, false},
		{"reconcile unchanged", "identity.scim.connection-reconcile", exact, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
				Owner: "scim", OperationID: tc.operation, Handler: http.NotFoundHandler(), CSRF: tc.csrf, MaximumSerializedBytes: 4096,
			})
			if (err == nil) != tc.want {
				t.Fatalf("canonical deletion selection accepted=%t, want %t: %v", err == nil, tc.want, err)
			}
			if !tc.want {
				return
			}
			feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "scim", Operations: []identityhttp.OperationDescriptor{op}})
			if err != nil {
				t.Fatal(err)
			}
			selected, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
			if err != nil || len(selected) != 1 {
				t.Fatalf("deletion operation did not survive feature selection: %v", err)
			}
			got := selected[0]
			if got.Route.Method != http.MethodPost || got.Route.Path != "/v1/scim/connection-delete" ||
				got.Record.OperationID != operation || got.Route.CSRF != tc.csrf || got.Record.CSRFOrigin != tc.csrf ||
				got.Record.Idempotency != "repeat" || got.Record.RatePolicy != "rate.admin" || got.Record.Authorization.Access != "org:scim-write" {
				t.Fatal("stored synchronizer selection changed the deletion route or canonical authority")
			}
		})
	}
}
