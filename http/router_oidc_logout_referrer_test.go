package identityhttp_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestRouterOIDCLogoutReferrerPolicyIsConfinedToTheExplicitLanding(t *testing.T) {
	const landingMedia = "text/html; charset=utf-8"
	for _, tc := range []struct {
		name         string
		status       int
		media        string
		referrers    []string
		caseAlias    string
		ordinaryRead bool
		wantReferrer string
	}{
		{name: "explicit local HTML confirmation", status: http.StatusOK, media: landingMedia, referrers: []string{"strict-origin"}, wantReferrer: "strict-origin"},
		{name: "implicit success is not a selected landing", media: landingMedia, referrers: []string{"strict-origin"}, wantReferrer: "no-referrer"},
		{name: "arrival redirect", status: http.StatusSeeOther, media: landingMedia, referrers: []string{"strict-origin"}, wantReferrer: "no-referrer"},
		{name: "rejected landing", status: http.StatusBadRequest, media: landingMedia, referrers: []string{"strict-origin"}, wantReferrer: "no-referrer"},
		{name: "JSON response", status: http.StatusOK, media: "application/json", referrers: []string{"strict-origin"}, wantReferrer: "no-referrer"},
		{name: "missing HTML media type", status: http.StatusOK, referrers: []string{"strict-origin"}, wantReferrer: "no-referrer"},
		{name: "ordinary unrelated GET", status: http.StatusOK, media: landingMedia, referrers: []string{"strict-origin"}, ordinaryRead: true, wantReferrer: "no-referrer"},
		{name: "no owner request", status: http.StatusOK, media: landingMedia, wantReferrer: "no-referrer"},
		{name: "unsafe owner request", status: http.StatusOK, media: landingMedia, referrers: []string{"unsafe-url"}, wantReferrer: "no-referrer"},
		{name: "multiple different values", status: http.StatusOK, media: landingMedia, referrers: []string{"strict-origin", "unsafe-url"}, wantReferrer: "no-referrer"},
		{name: "duplicate same value", status: http.StatusOK, media: landingMedia, referrers: []string{"strict-origin", "strict-origin"}, wantReferrer: "no-referrer"},
		{name: "comma-separated values", status: http.StatusOK, media: landingMedia, referrers: []string{"strict-origin, unsafe-url"}, wantReferrer: "no-referrer"},
		{name: "case-aliased values", status: http.StatusOK, media: landingMedia, referrers: []string{"strict-origin"}, caseAlias: "strict-origin", wantReferrer: "no-referrer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			respond := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Cache-Control", "public")
				if tc.media != "" {
					w.Header().Set("Content-Type", tc.media)
				}
				if len(tc.referrers) != 0 {
					w.Header()["Referrer-Policy"] = slices.Clone(tc.referrers)
				}
				if tc.caseAlias != "" {
					w.Header()["referrer-policy"] = []string{tc.caseAlias}
				}
				if tc.status != 0 {
					w.WriteHeader(tc.status)
				}
				_, _ = io.WriteString(w, "<!doctype html><title>Local confirmation</title>")
			})
			var op identityhttp.OperationDescriptor
			if tc.ordinaryRead {
				op = routerOperation(t, respond)
			} else {
				const operationID = "identity.oauth-server.end-session"
				var err error
				op, err = identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
					Owner: "oauth-server/oidc", OperationID: operationID, MaximumSerializedBytes: 32768,
					CSRF:    identityhttp.CSRFPolicy{Mode: identityhttp.CSRFBoundOrigin, RefererFallback: identityhttp.RefererFallbackDeny},
					Handler: respond,
				})
				if err != nil {
					t.Fatal("select canonical response owner", err)
				}
				op.Wire = &identityhttp.WireOperation{Definition: []byte(`{"operationId":"` + operationID + `","responses":{"200":{"description":"Local browser response"}}}`)}
			}
			handler, _, err := identityhttp.NewRouter(routerPolicy(), []identityhttp.OperationDescriptor{op}, nil)
			if err != nil {
				t.Fatal("compose canonical owner with the actual router", err)
			}
			w := httptest.NewRecorder()
			request := corsRequest(http.MethodGet, op.Route.Path, "")
			request.Host = "tenant.example"
			handler.ServeHTTP(w, request)
			response := w.Result()
			defer response.Body.Close()
			wantStatus := tc.status
			if wantStatus == 0 {
				wantStatus = http.StatusOK
			}
			if response.StatusCode != wantStatus || w.Body.String() != "<!doctype html><title>Local confirmation</title>" {
				t.Fatalf("owner response did not reach the committed wire: status %d; want %d with the original body", response.StatusCode, wantStatus)
			}
			if got := response.Header.Values("Referrer-Policy"); !slices.Equal(got, []string{tc.wantReferrer}) {
				t.Errorf("committed Referrer-Policy %q; want exactly [%q]", got, tc.wantReferrer)
			}
			if got := response.Header.Values("Cache-Control"); !slices.Equal(got, []string{"no-store"}) {
				t.Errorf("committed Cache-Control %q; want exactly [no-store]", got)
			}
			if _, present := response.Header["referrer-policy"]; present {
				t.Error("case-aliased Referrer-Policy survived in the committed response")
			}
		})
	}
}
