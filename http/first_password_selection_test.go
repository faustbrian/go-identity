package identityhttp_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// Core selection proves only exact descriptor admission/dispatch. The optional
// password factories separately prove actual source custody and wire behavior.
func TestFirstPasswordSelectsExplicitBearerProfile(t *testing.T) {
	calls := 0
	c := identityhttp.CanonicalOperationConfig{Owner: "identity/password", OperationID: "identity.password.set", Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls++; w.WriteHeader(http.StatusAccepted) }), CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: 16384}
	op, err := identityhttp.NewCanonicalOperation(c)
	if err != nil {
		t.Fatalf("explicit original Email OTP bearer profile rejected: %v", err)
	}
	if op.Record.Idempotency != "keyed" || op.Record.RatePolicy != "rate.secret" || op.Record.CSRFOrigin != c.CSRF || op.Record.RequestSchema.Digest == ([32]byte{}) || op.Route.Path != "/v1/password/set" || op.Route.Method != http.MethodPost {
		t.Fatal("first-password profile replaced canonical bindings")
	}
	feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: c.Owner, Operations: []identityhttp.OperationDescriptor{op}})
	if err != nil {
		t.Fatal(err)
	}
	h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/v1/password/set", nil))
	if w.Code != http.StatusAccepted || calls != 1 {
		t.Fatal("selected original handler not dispatched once")
	}
	for _, tc := range []struct {
		method, path string
		want         int
	}{{http.MethodGet, "/v1/password/set", 405}, {http.MethodPost, "/v1/password/change", 404}, {http.MethodPost, "/v1/password/reset-complete", 404}, {http.MethodPost, "/v1/password/%73et", 404}} {
		w = httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.want || calls != 1 {
			t.Fatal("selected route admitted a method/path/sibling alias")
		}
	}
	disabled, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{})
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	disabled.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/v1/password/set", nil))
	if w.Code != 404 || calls != 1 {
		t.Fatal("unselected first-password operation dispatched")
	}

	for _, mutate := range []func(*identityhttp.OperationDescriptor){
		func(v *identityhttp.OperationDescriptor) { v.Record.Idempotency = "none" },
		func(v *identityhttp.OperationDescriptor) { v.Record.RatePolicy = "rate.auth" },
		func(v *identityhttp.OperationDescriptor) { v.Record.Authorization.Policy = "anonymous" },
		func(v *identityhttp.OperationDescriptor) { v.Record.RequestSchema.Digest[0] ^= 1 },
		func(v *identityhttp.OperationDescriptor) { v.Record.HandlerOwner = "identity/session" },
	} {
		bad := op
		mutate(&bad)
		if _, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: c.Owner, Operations: []identityhttp.OperationDescriptor{bad}}); err == nil {
			t.Fatal("first-password canonical authority override admitted")
		}
	}
}

func TestFirstPasswordSelectionPreservesCatalogAndRejectsCookieAlternatives(t *testing.T) {
	c := identityhttp.CanonicalOperationConfig{Owner: "identity/password", OperationID: "identity.password.set", Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), MaximumSerializedBytes: 16384}
	// This is the existing catalog metadata policy, not a cookie implementation
	// supplied by the new bearer-only factory. It remains a distinct contract.
	c.CSRF = identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny}
	if _, err := identityhttp.NewCanonicalOperation(c); err != nil {
		t.Fatal("existing canonical metadata policy changed")
	}
	for _, policy := range []identityhttp.CSRFPolicy{
		{},
		{Mode: identityhttp.CSRFNone, TokenHeader: "X-CSRF-Token"},
		{Mode: identityhttp.CSRFNone, TokenMaximumAge: time.Minute},
		{Mode: identityhttp.CSRFNone, RefererFallback: identityhttp.RefererFallbackDeny},
		{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny},
	} {
		invalid := c
		invalid.CSRF = policy
		if _, err := identityhttp.NewCanonicalOperation(invalid); err == nil {
			t.Fatal("missing/mixed/cookie first-password policy admitted")
		}
	}
	c.CSRF = identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}
	for _, id := range []string{"identity.password.reset-complete", "identity.admin.user-password-set"} {
		invalid := c
		invalid.OperationID = id
		if _, err := identityhttp.NewCanonicalOperation(invalid); err == nil {
			t.Fatal("first-password bearer selection relaxed a sibling")
		}
	}
	c.Owner = "identity/session"
	if _, err := identityhttp.NewCanonicalOperation(c); err == nil {
		t.Fatal("foreign first-password owner admitted")
	}
}

func TestFirstPasswordSelectsOnlyExactStoredCookiePolicy(t *testing.T) {
	c := identityhttp.CanonicalOperationConfig{
		Owner: "identity/password", OperationID: "identity.password.set",
		Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), MaximumSerializedBytes: 16384,
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny},
	}
	cookie, err := identityhttp.NewCanonicalOperation(c)
	if err != nil || cookie.Record.Idempotency != "keyed" || cookie.Record.RatePolicy != "rate.secret" ||
		cookie.Record.CSRFOrigin != c.CSRF || cookie.Route.Path != "/v1/password/set" || cookie.Route.Method != http.MethodPost {
		t.Fatal("stored synchronizer did not retain the canonical first-password operation", err)
	}
	if _, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: c.Owner, Operations: []identityhttp.OperationDescriptor{cookie}}); err != nil {
		t.Fatal("explicit OAuth-cookie profile cannot be selected", err)
	}
	for _, mutate := range []func(*identityhttp.CanonicalOperationConfig){
		func(v *identityhttp.CanonicalOperationConfig) { v.CSRF.TokenHeader = "X-Other-Token" },
		func(v *identityhttp.CanonicalOperationConfig) { v.CSRF.TokenMaximumAge = time.Minute },
		func(v *identityhttp.CanonicalOperationConfig) {
			v.CSRF.RefererFallback = identityhttp.RefererFallbackSameOriginHTTPS
		},
		func(v *identityhttp.CanonicalOperationConfig) { v.OperationID = "identity.password.reset-complete" },
		func(v *identityhttp.CanonicalOperationConfig) { v.OperationID = "identity.admin.user-password-set" },
	} {
		invalid := c
		mutate(&invalid)
		if _, err := identityhttp.NewCanonicalOperation(invalid); err == nil {
			t.Fatal("stored synchronizer selection admitted a different policy or operation")
		}
	}
	c.CSRF = identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}
	bearer, err := identityhttp.NewCanonicalOperation(c)
	if err != nil {
		t.Fatal("existing first-password bearer profile changed", err)
	}
	if _, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: c.Owner, Operations: []identityhttp.OperationDescriptor{bearer, cookie}}); err == nil {
		t.Fatal("both first-password implementations were selected for one route")
	}
}
