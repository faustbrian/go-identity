package identityhttp_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestCanonicalAdminMFARecoveryIssueRequiresExactStoredSynchronizer(t *testing.T) {
	stored := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
	config := identityhttp.CanonicalOperationConfig{
		Owner: "identity/mfa", OperationID: "identity.admin.mfa-recovery-issue", CSRF: stored, MaximumSerializedBytes: 4096,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }),
	}
	op, err := identityhttp.NewCanonicalOperation(config)
	if err != nil {
		t.Fatal("native recovery issuance stored synchronizer rejected", err)
	}
	if op.Route.CSRF != stored || op.Record.CSRFOrigin != stored || op.Record.Idempotency != "rotate" || op.Route.RatePolicy != "rate.admin" || op.Route.Method != http.MethodPost || op.Route.Path != "/v1/admin/mfa-recovery-issue" {
		t.Fatal("issuance selection changed canonical custody or route")
	}
	feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/mfa", Operations: []identityhttp.OperationDescriptor{op}})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/admin/mfa-recovery-issue", nil))
	if w.Code != http.StatusNoContent {
		t.Fatal("exact selected route did not dispatch to its supplied owner", w.Code)
	}
	for _, check := range []struct {
		name string
		csrf identityhttp.CSRFPolicy
	}{
		{"generic-aged", identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny}},
		{"origin-only", identityhttp.CSRFPolicy{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny}},
		{"unprotected", identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}},
		{"alternate-header", identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "Other-Token", RefererFallback: identityhttp.RefererFallbackDeny}},
		{"stored-with-age", identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny}},
		{"referer-fallback", identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackSameOriginHTTPS}},
		{"login-variant", identityhttp.CSRFPolicy{Mode: identityhttp.CSRFVariantOriginSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}},
	} {
		t.Run(check.name, func(t *testing.T) {
			candidate := config
			candidate.CSRF = check.csrf
			if _, err := identityhttp.NewCanonicalOperation(candidate); !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("incompatible recovery issuance synchronizer admitted", err)
			}
		})
	}
	wrongOwner := config
	wrongOwner.Owner = "identity/session"
	if _, err := identityhttp.NewCanonicalOperation(wrongOwner); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("recovery issuance selected through another owner", err)
	}
	send := config
	send.OperationID = "identity.mfa.recovery-use"
	if _, err := identityhttp.NewCanonicalOperation(send); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("administrative compatibility silently expanded to an origin-only operation", err)
	}
}
