package identityhttp_test

import (
	"errors"
	"net/http"
	"testing"
	"time"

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
			for _, weaker := range []struct {
				name string
				csrf identityhttp.CSRFPolicy
			}{
				{"canonical catalog profile", identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: 15 * time.Minute, RefererFallback: identityhttp.RefererFallbackDeny}},
				{"stored with age", identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", TokenMaximumAge: 15 * time.Minute, RefererFallback: identityhttp.RefererFallbackDeny}},
				{"unprotected", identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}},
			} {
				candidate := config
				candidate.CSRF = weaker.csrf
				if _, err := identityhttp.NewCanonicalOperation(candidate); !errors.Is(err, identityhttp.ErrInvalidInput) {
					t.Fatalf("%s: construction admitted it: %v", weaker.name, err)
				}
				// The same check also guards feature construction and selection:
				// a descriptor whose profile changed after construction is refused
				// by NewFeature, and selection refuses it if it ever got through.
				altered := op
				altered.Record.CSRFOrigin, altered.Route.CSRF = weaker.csrf, weaker.csrf
				f, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/reference", Operations: []identityhttp.OperationDescriptor{altered}})
				if err == nil {
					_, err = identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{f}})
				}
				if !errors.Is(err, identityhttp.ErrInvalidInput) {
					t.Fatalf("%s: an altered descriptor was admitted: %v", weaker.name, err)
				}
			}
		})
	}
}
