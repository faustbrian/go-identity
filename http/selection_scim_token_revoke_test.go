package identityhttp_test

import (
	"net/http"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestSCIMConnectionTokenRevokeSelectedProfilesPreserveCanonicalPolicy(t *testing.T) {
	const operationID = "identity.scim.connection-token-revoke"
	for _, profile := range []struct {
		name string
		csrf identityhttp.CSRFPolicy
	}{
		{"canonical cookie", identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny}},
		{"explicit stored browser synchronizer", identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}},
		{"explicit administrator bearer", identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}},
	} {
		t.Run(profile.name, func(t *testing.T) {
			op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
				Owner: "scim", OperationID: operationID, Handler: http.NotFoundHandler(),
				MaximumSerializedBytes: 4096, CSRF: profile.csrf,
			})
			if err != nil {
				t.Fatal("SCIM token revocation rejected its explicitly selected transport profile", err)
			}
			feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "scim", Operations: []identityhttp.OperationDescriptor{op}})
			if err != nil {
				t.Fatal("SCIM token revocation feature rejected its transport profile", err)
			}
			selected, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
			if err != nil || len(selected) != 1 {
				t.Fatal("SCIM token revocation selection failed", err)
			}
			got := selected[0]
			if got.Record.OperationID != operationID || got.Record.OpenAPIOperationID != operationID {
				t.Fatal("selected transport changed canonical token revocation identity", got.Record)
			}
			if got.Route.Method != http.MethodPost || got.Route.Path != "/v1/scim/connection-token-revoke" || got.Record.Method != got.Route.Method || got.Record.Path != got.Route.Path {
				t.Fatal("selected transport changed canonical token revocation route", got.Route)
			}
			if got.Record.Idempotency != "repeat" || got.Record.RatePolicy != "rate.admin" || got.Route.RatePolicy != "rate.admin" {
				t.Fatal("selected transport changed repeat custody or administrative rate policy", got.Record)
			}
			wantAuthorization := identityhttp.RouteAuthorization{
				Access: "fresh org:scim-credentials", Policy: "resource authorization policy: fresh org:scim-credentials",
			}
			if got.Record.Authorization != wantAuthorization || got.Route.Authorization != wantAuthorization {
				t.Fatal("selected transport changed fresh SCIM credential authority", got.Record.Authorization)
			}
			if got.Route.CSRF != profile.csrf || got.Record.CSRFOrigin != profile.csrf {
				t.Fatal("selection changed the explicitly selected CSRF profile", got.Record.CSRFOrigin)
			}
		})
	}
}

func TestSCIMConnectionTokenRevokeRejectsOtherStoredSynchronizerProfiles(t *testing.T) {
	for _, profile := range []identityhttp.CSRFPolicy{
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-Other-CSRF", RefererFallback: identityhttp.RefererFallbackDeny},
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny},
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackSameOriginHTTPS},
	} {
		_, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
			Owner: "scim", OperationID: "identity.scim.connection-token-revoke", Handler: http.NotFoundHandler(),
			MaximumSerializedBytes: 4096, CSRF: profile,
		})
		if err == nil {
			t.Fatal("token revocation accepted a noncanonical stored synchronizer profile")
		}
	}
}

func TestSCIMConnectionTokenRevokeBearerProfileDoesNotBroadenSiblingMutations(t *testing.T) {
	cookie := identityhttp.CSRFPolicy{
		Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token",
		TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny,
	}
	for _, operation := range []struct {
		id           string
		allowsBearer bool
	}{
		{"identity.scim.connection-create", true},
		{"identity.scim.connection-update", false},
		{"identity.scim.connection-rotate", false},
		{"identity.scim.connection-delete", false},
		{"identity.scim.connection-reconcile", false},
	} {
		t.Run(operation.id, func(t *testing.T) {
			config := identityhttp.CanonicalOperationConfig{
				Owner: "scim", OperationID: operation.id, Handler: http.NotFoundHandler(),
				MaximumSerializedBytes: 4096, CSRF: cookie,
			}
			selected, err := identityhttp.NewCanonicalOperation(config)
			if err != nil || selected.Route.CSRF != cookie || selected.Record.CSRFOrigin != cookie {
				t.Fatal("sibling SCIM mutation lost its canonical cookie synchronizer", err)
			}
			config.CSRF = identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}
			selected, err = identityhttp.NewCanonicalOperation(config)
			if !operation.allowsBearer {
				if err == nil {
					t.Fatal("token revocation bearer alternative broadened another SCIM mutation")
				}
				return
			}
			if err != nil || selected.Route.CSRF != config.CSRF || selected.Record.CSRFOrigin != config.CSRF {
				t.Fatal("token revocation alternative removed the existing explicit Create bearer profile", err)
			}
		})
	}
}
