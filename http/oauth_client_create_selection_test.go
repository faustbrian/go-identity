package identityhttp_test

import (
	"net/http"
	"reflect"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestOAuthClientCreateSelectsOriginalStoredSynchronizer(t *testing.T) {
	const create = "identity.oauth-server.client-create"
	stored := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
	defaultPolicy := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny}
	build := func(id string, policy identityhttp.CSRFPolicy) (identityhttp.OperationDescriptor, error) {
		return identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
			Owner: "oauth-server", OperationID: id, Handler: http.NotFoundHandler(), CSRF: policy, MaximumSerializedBytes: 4096,
		})
	}
	for _, policy := range []identityhttp.CSRFPolicy{stored, defaultPolicy} {
		op, err := build(create, policy)
		if err != nil {
			t.Fatalf("client creation rejected CSRF mode %d: %v", policy.Mode, err)
		}
		feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "oauth-server", Operations: []identityhttp.OperationDescriptor{op}})
		if err != nil {
			t.Fatal("configure client creation operation", err)
		}
		ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
		if err != nil || len(ops) != 1 {
			t.Fatal("compose selected client creation", err)
		}
		got := ops[0]
		wantAuthorization := identityhttp.RouteAuthorization{Access: "authorized user/org/admin", Policy: "administrative policy: authorized user/org/admin"}
		if got.Route.Method != http.MethodPost || got.Route.Path != "/v1/oauth-server/client-create" ||
			got.Route.CSRF != policy || got.Route.RatePolicy != "rate.admin" || got.Route.Authorization != wantAuthorization ||
			got.Record.CSRFOrigin != policy || got.Record.Idempotency != "keyed" || got.Record.Authorization != wantAuthorization ||
			got.Record.OperationID != create || got.Record.OpenAPIOperationID != create {
			t.Fatal("client creation changed the canonical route, rate, key or selected CSRF policy")
		}
	}
	for _, invalid := range []identityhttp.CSRFPolicy{
		{Mode: identityhttp.CSRFNone},
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-Other-Token", RefererFallback: identityhttp.RefererFallbackDeny},
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny},
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackSameOriginHTTPS},
	} {
		if _, err := build(create, invalid); err == nil {
			t.Fatal("client creation accepted a different CSRF policy")
		}
	}
	if _, err := build("identity.oauth-server.client-list", stored); err == nil {
		t.Fatal("client mutation selection changed the separate client read profile")
	}
}

func TestOAuthClientMutationsSelectOriginalStoredSynchronizerAndKey(t *testing.T) {
	stored := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
	defaultPolicy := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny}
	for _, tc := range []struct {
		id, defaultIdempotency string
	}{
		{"identity.oauth-server.client-update", "keyed"},
		{"identity.oauth-server.client-delete", "repeat"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			config := identityhttp.CanonicalOperationConfig{
				Owner: "oauth-server", OperationID: tc.id, Handler: http.NotFoundHandler(),
				CSRF: defaultPolicy, MaximumSerializedBytes: 4096,
			}
			legacy, err := identityhttp.NewCanonicalOperation(config)
			if err != nil || legacy.Record.Idempotency != tc.defaultIdempotency {
				t.Fatalf("default client policy changed: idempotency %q, error %v", legacy.Record.Idempotency, err)
			}
			config.CSRF = stored
			selected, err := identityhttp.NewCanonicalOperation(config)
			if err != nil {
				t.Fatal("select original client session synchronizer", err)
			}
			feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "oauth-server", Operations: []identityhttp.OperationDescriptor{selected}})
			if err != nil {
				t.Fatal("configure selected client mutation", err)
			}
			ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
			if err != nil || len(ops) != 1 {
				t.Fatal("compose selected client mutation", err)
			}
			got := ops[0]
			if got.Record.Idempotency != "keyed" || got.Record.CSRFOrigin != stored || got.Route.CSRF != stored {
				t.Fatal("selected client mutation lost original synchronizer or key custody")
			}
			got.Record.Idempotency = legacy.Record.Idempotency
			got.Record.CSRFOrigin = legacy.Record.CSRFOrigin
			got.Route.CSRF = legacy.Route.CSRF
			if !reflect.DeepEqual(got.Record, legacy.Record) || got.Route != legacy.Route || !reflect.DeepEqual(got.Schemas, legacy.Schemas) {
				t.Fatal("client mutation selection changed unrelated canonical metadata or schema bytes")
			}

			selected.Record.Idempotency = "repeat"
			if _, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "oauth-server", Operations: []identityhttp.OperationDescriptor{selected}}); err == nil {
				t.Fatal("stored client mutation accepted non-keyed custody")
			}
			if tc.defaultIdempotency == "repeat" {
				legacy.Record.Idempotency = "keyed"
				if _, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "oauth-server", Operations: []identityhttp.OperationDescriptor{legacy}}); err == nil {
					t.Fatal("default deletion acquired keyed custody without the explicit stored profile")
				}
			}
			for _, invalid := range []identityhttp.CSRFPolicy{
				{Mode: identityhttp.CSRFNone},
				{Mode: identityhttp.CSRFSessionState, RefererFallback: identityhttp.RefererFallbackDeny},
				{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-Other-Token", RefererFallback: identityhttp.RefererFallbackDeny},
				{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny},
				{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackSameOriginHTTPS},
			} {
				config.CSRF = invalid
				if _, err := identityhttp.NewCanonicalOperation(config); err == nil {
					t.Fatalf("client mutation accepted malformed stored policy: %+v", invalid)
				}
			}
		})
	}
}
