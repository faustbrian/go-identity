package mfahttp

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/http/deliverytest"
	"github.com/faustbrian/go-identity/mfa"
)

// Middleware that flushes or streams before the TOTP completion handler never
// makes the response claim a sign-in it did not deliver. A flush carries no
// bytes, so the fresh sign-in is delivered in full; a stream commits a 200
// first, so the later sign-in is demoted to unavailable in the body.
func TestTOTPEarlyCommitNeverClaimsAnUndeliveredSignin(t *testing.T) {
	for _, tc := range []struct {
		name      string
		write     deliverytest.Write
		delivered bool
	}{
		{"flush", deliverytest.Flush, true},
		{"stream", deliverytest.Stream, false},
		// A ResponseController flush commits nothing through the pipeline
		// either, so the result is delivered in full.
		{"flush error", deliverytest.FlushError, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, owner, body, device := handlerFixture(t)
			owner.result = func(r mfa.TotpVerifyRequest) (mfa.TotpVerifyResult, error) { return issuance(t, c, r), nil }
			h, err := NewTOTPVerifyHandlerWithMiddleware(c, deliverytest.EarlyWrite("identity/mfa", tc.write))
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://tenant.example/v1/mfa/totp-verify", strings.NewReader(body))
			r.RequestURI = r.URL.RequestURI()
			r.RemoteAddr = "127.0.0.1:4242"
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", string(c.Origin))
			r.AddCookie(&http.Cookie{Name: "__Host-identity_flow", Value: strings.Repeat("A", 43)})
			r.AddCookie(device)
			w := deliverytest.NewRecorder()
			h.ServeHTTP(w, r)
			if err := deliverytest.Undelivered(w.ResponseRecorder, true, "signedIn", "sessionID"); err != nil {
				t.Fatal(err, w.Body.String())
			}
			if err := deliverytest.Redirected(w.ResponseRecorder); err != nil {
				t.Fatal(err)
			}
			signedIn := w.Result().Header.Get("Set-Cookie") != "" && w.Result().StatusCode == http.StatusOK
			if signedIn != tc.delivered {
				t.Fatal("unexpected delivery after an early write", tc.name, w.Result().StatusCode, w.Body.String())
			}
		})
	}
}
