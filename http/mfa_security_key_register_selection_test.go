package identityhttp_test

import (
	"errors"
	"net/http"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestCanonicalSecurityKeyRegisterRequiresExactStoredSynchronizer(t *testing.T) {
	stored := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
	for _, tc := range []struct{ id, path, idempotency, rate string }{
		{"identity.mfa.security-key-register-options", "/v1/mfa/security-key-register-options", "keyed", "rate.secret"},
		{"identity.mfa.security-key-register-verify", "/v1/mfa/security-key-register-verify", "once", "rate.verify"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			config := identityhttp.CanonicalOperationConfig{
				Owner: "identity/mfa", OperationID: tc.id, CSRF: stored, MaximumSerializedBytes: 4096,
				Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }),
			}
			op, err := identityhttp.NewCanonicalOperation(config)
			if err != nil {
				t.Fatal("native stored synchronizer rejected", err)
			}
			if op.Route.CSRF != stored || op.Record.Idempotency != tc.idempotency || string(op.Route.RatePolicy) != tc.rate || op.Route.Method != http.MethodPost || op.Route.Path != tc.path {
				t.Fatal("selection changed canonical custody or route")
			}
			for name, csrf := range map[string]identityhttp.CSRFPolicy{
				"generic-aged":     {Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny},
				"origin-only":      {Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny},
				"unprotected":      {Mode: identityhttp.CSRFNone},
				"alternate-header": {Mode: identityhttp.CSRFSessionState, TokenHeader: "Other-Token", RefererFallback: identityhttp.RefererFallbackDeny},
				"stored-with-age":  {Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny},
				"referer-fallback": {Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackSameOriginHTTPS},
			} {
				candidate := config
				candidate.CSRF = csrf
				if _, err := identityhttp.NewCanonicalOperation(candidate); !errors.Is(err, identityhttp.ErrInvalidInput) {
					t.Fatal("incompatible synchronizer admitted", name, err)
				}
			}
			wrongOwner := config
			wrongOwner.Owner = "identity/oauth"
			if _, err := identityhttp.NewCanonicalOperation(wrongOwner); !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("selected through an unrelated owner", err)
			}
		})
	}
}
