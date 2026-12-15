package identityhttp_test

import (
	"net/http"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestPrivacyExportRequestSelectsOriginalSessionSynchronizer(t *testing.T) {
	policy := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
	config := identityhttp.CanonicalOperationConfig{
		Owner: "identity", OperationID: "identity.privacy-export.request",
		Handler: http.NotFoundHandler(), MaximumSerializedBytes: 16384, CSRF: policy,
	}
	operation, err := identityhttp.NewCanonicalOperation(config)
	if err != nil {
		t.Fatal("select privacy request with the original session synchronizer", err)
	}
	if operation.Route.Method != http.MethodPost || operation.Route.Path != "/v1/privacy-export/request" ||
		operation.Route.CSRF != policy || operation.Record.Access != "fresh" ||
		operation.Record.Idempotency != "keyed" || operation.Route.RatePolicy != "rate.secret" {
		t.Fatal("privacy request changed its fresh keyed secret profile")
	}
	feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: config.Owner, Operations: []identityhttp.OperationDescriptor{operation}})
	if err != nil {
		t.Fatal(err)
	}
	if operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}}); err != nil || len(operations) != 1 {
		t.Fatal("privacy request did not compose under its canonical owner", err)
	}
	for _, tc := range []struct {
		name   string
		policy identityhttp.CSRFPolicy
	}{
		{"no synchronizer", identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}},
		{"origin only", identityhttp.CSRFPolicy{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny}},
		{"independent token age", identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny}},
		{"stored token age", identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny}},
		{"alternate header", identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-Other", RefererFallback: identityhttp.RefererFallbackDeny}},
		{"referer fallback", identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackSameOriginHTTPS}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config.CSRF = tc.policy
			if _, err := identityhttp.NewCanonicalOperation(config); err == nil {
				t.Fatal("privacy request admitted another transport authority")
			}
		})
	}
}
