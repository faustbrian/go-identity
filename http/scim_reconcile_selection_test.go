package identityhttp_test

import (
	"errors"
	"net/http"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestManagedSCIMReconcileSelectsOriginalStoredSynchronizer(t *testing.T) {
	const id = "identity.scim.connection-reconcile"
	stored := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
	config := identityhttp.CanonicalOperationConfig{
		Owner: "scim", OperationID: id, CSRF: stored, MaximumSerializedBytes: 4096,
		Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
	}
	op, err := identityhttp.NewCanonicalOperation(config)
	if err != nil {
		t.Fatal("original stored synchronizer was not selectable", err)
	}
	if op.Record.Idempotency != "keyed" || op.Record.Access != "fresh org:scim-reconcile" || op.Record.HandlerOwner != "scim" ||
		op.Route.Method != http.MethodPost || op.Route.Path != "/v1/scim/connection-reconcile" || op.Route.CSRF != stored || op.Route.RatePolicy != "rate.admin" {
		t.Fatal("selected reconciliation changed canonical authority or request custody")
	}
	for _, policy := range []identityhttp.CSRFPolicy{
		{Mode: identityhttp.CSRFNone},
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackSameOriginHTTPS},
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-Alternate-CSRF", RefererFallback: identityhttp.RefererFallbackDeny},
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny},
	} {
		config.CSRF = policy
		if _, err := identityhttp.NewCanonicalOperation(config); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("reconciliation admitted without its stored browser profile", err)
		}
	}
}
