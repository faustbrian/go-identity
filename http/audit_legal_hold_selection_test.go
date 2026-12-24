package identityhttp_test

import (
	"net/http"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestCanonicalAuditLegalHoldRoutesRequireStoredSynchronizer(t *testing.T) {
	stored := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
	for _, tc := range []struct{ id, path, idempotency string }{
		{"identity.audit-retention.legal-hold.create", "/v1/audit-retention/legal-hold/create", "keyed"},
		{"identity.audit-retention.legal-hold.update", "/v1/audit-retention/legal-hold/update", "keyed"},
		{"identity.audit-retention.legal-hold.release", "/v1/audit-retention/legal-hold/release", "repeat"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			config := identityhttp.CanonicalOperationConfig{
				Owner: "identity/reference", OperationID: tc.id, CSRF: stored, MaximumSerializedBytes: 16384,
				Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }),
			}
			op, err := identityhttp.NewCanonicalOperation(config)
			if err != nil {
				t.Fatal("original stored synchronizer rejected", err)
			}
			feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/reference", Operations: []identityhttp.OperationDescriptor{op}})
			if err != nil {
				t.Fatal(err)
			}
			selected, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
			if err != nil || len(selected) != 1 {
				t.Fatal("operation not selected", err)
			}
			got := selected[0]
			if got.Route.Method != http.MethodPost || got.Route.Path != tc.path || got.Route.CSRF != stored || got.Record.Idempotency != tc.idempotency || got.Record.RatePolicy != "rate.admin" {
				t.Fatal("selection changed canonical custody", got.Record)
			}
			for _, weaker := range []identityhttp.CSRFPolicy{
				{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny, TokenMaximumAge: 1},
				{Mode: identityhttp.CSRFNone},
			} {
				config.CSRF = weaker
				if op, err := identityhttp.NewCanonicalOperation(config); err == nil {
					if f, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/reference", Operations: []identityhttp.OperationDescriptor{op}}); err == nil {
						if _, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{f}}); err == nil {
							t.Fatalf("a different CSRF profile %+v was selected", weaker)
						}
					}
				}
			}
		})
	}
}
