package identityhttp_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestSessionLabelUpdateSelectionRequiresCurrentStoredSynchronizer(t *testing.T) {
	policy := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
	config := identityhttp.CanonicalOperationConfig{
		Owner: "identity/session", OperationID: "identity.session.update",
		Handler: http.NotFoundHandler(), MaximumSerializedBytes: 4096, CSRF: policy,
	}
	op, err := identityhttp.NewCanonicalOperation(config)
	if err != nil || op.Route.Method != http.MethodPost || op.Route.Path != "/v1/session/update" ||
		op.Route.CSRF != policy || op.Record.Idempotency != "keyed" || op.Record.RatePolicy != "rate.safe" {
		t.Fatal("label update must select the exact existing keyed operation and stored proof", err)
	}
	for _, other := range []identityhttp.CSRFPolicy{
		{Mode: identityhttp.CSRFNone},
		{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny},
		{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny},
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-Other", RefererFallback: identityhttp.RefererFallbackDeny},
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackSameOriginHTTPS},
	} {
		config.CSRF = other
		if _, err := identityhttp.NewCanonicalOperation(config); err == nil {
			t.Fatal("label update accepted an alternate synchronizer or origin profile")
		}
	}
}

func TestRouterSessionLabelUpdateRejectsTrailersObservedAtBodyEOF(t *testing.T) {
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity/session", OperationID: "identity.session.update", MaximumSerializedBytes: 4096,
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, err := io.Copy(io.Discard, r.Body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusOK)
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	op.Wire = &identityhttp.WireOperation{Definition: []byte(`{"operationId":"identity.session.update","security":[],"responses":{"200":{"description":"ok"}}}`)}
	h, _, err := identityhttp.NewRouter(routerPolicy(), []identityhttp.OperationDescriptor{op}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		late bool
		want int
	}{{"trailer-free stream", false, http.StatusOK}, {"trailer at EOF", true, http.StatusBadRequest}} {
		t.Run(tc.name, func(t *testing.T) {
			r := corsRequest(http.MethodPost, "/v1/session/update", "")
			r.ContentLength, r.TransferEncoding = -1, []string{"chunked"}
			r.Body = io.NopCloser(searchEOFTrailerReader{Reader: strings.NewReader("{}"), request: r, late: tc.late})
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("status %d, want %d", w.Code, tc.want)
			}
		})
	}
}
