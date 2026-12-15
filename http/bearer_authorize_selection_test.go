package identityhttp_test

import (
	"net/http"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestBearerAuthorizeSelectsOnlyOriginalStoredSynchronizer(t *testing.T) {
	stored := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
	config := identityhttp.CanonicalOperationConfig{
		Owner: "identity/session", OperationID: "identity.session.bearer-authorize",
		Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), CSRF: stored, MaximumSerializedBytes: 1024,
	}
	op, err := identityhttp.NewCanonicalOperation(config)
	if err != nil {
		t.Fatal("bearer authorization rejected the native stored synchronizer policy", err)
	}
	if op.Route.Method != http.MethodPost || op.Route.Path != "/v1/session/bearer-authorize" || op.Route.CSRF != stored ||
		op.Record.Idempotency != "keyed" || op.Record.RatePolicy != "rate.secret" || op.Record.HandlerOwner != "identity/session" {
		t.Fatal("bearer authorization changed its canonical route, request key, owner or rate policy")
	}
	for _, policy := range []identityhttp.CSRFPolicy{
		{Mode: identityhttp.CSRFNone},
		{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny},
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-Other-Token", RefererFallback: identityhttp.RefererFallbackDeny},
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny},
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackSameOriginHTTPS},
		{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny},
	} {
		invalid := config
		invalid.CSRF = policy
		if _, err := identityhttp.NewCanonicalOperation(invalid); err == nil {
			t.Fatal("bearer authorization accepted another synchronizer, origin fallback or independent token age")
		}
	}
	for _, operation := range []string{"identity.session.bearer-issue", "identity.session.get"} {
		other := config
		other.OperationID = operation
		if _, err := identityhttp.NewCanonicalOperation(other); err == nil {
			t.Fatal("bearer authorization policy selection changed another canonical operation")
		}
	}
}
