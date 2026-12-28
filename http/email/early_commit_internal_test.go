package emailhttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/faustbrian/go-identity/http/deliverytest"
)

// Middleware that flushes or streams before the verification sign-in result
// never makes the response claim a sign-in it did not deliver. A flush
// carries no bytes, so the fresh sign-in is delivered in full; a stream
// commits a 200 first, so the later sign-in is demoted to unavailable in the
// body. Response custody is the unit boundary, as in the challenge test.
func TestVerificationSigninEarlyCommitNeverClaimsAnUndeliveredSignin(t *testing.T) {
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
			owner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				a := attemptFor(r)
				a.out.Confirmed, a.out.CommitOutcome = true, "committed"
				a.out.Signin = &VerificationSigninResponse{SignedIn: true, CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", CommitOutcome: "committed", SessionID: "session-a"}
				a.ctx = context.Background()
				a.cookie, a.csrf = "__Host-identity_session=fresh; Path=/; Secure; HttpOnly; SameSite=Lax", "fresh-synchronizer"
				w.WriteHeader(http.StatusOK)
				_ = json.NewEncoder(w).Encode(a.out)
			})
			p := &confirmationPipeline{pipeline: deliverytest.EarlyWrite("identity/email", tc.write)[0].Middleware.Handler(owner)}
			w := deliverytest.NewRecorder()
			p.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://app.test/v1/email/verification-confirm", nil))
			// The sign-in claims sit under "signin", so this applies the
			// harness rule to that object directly.
			var out ConfirmationResponse
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Signin == nil {
				t.Fatal("undecodable confirmation", err, w.Body.String())
			}
			committed := w.Result().Header
			if slices.Contains(committed.Values("Set-Cookie"), "forged=1") || committed.Get("Content-Type") == "text/html" || deliverytest.Redirected(w.ResponseRecorder) != nil {
				t.Fatal("forged headers committed", committed)
			}
			claims := out.Signin.SignedIn || out.Signin.SessionID != "" || out.Signin.ChallengeRequired
			if claims && (out.Error == "unavailable" || committed.Get("Set-Cookie") == "" || committed.Get("X-CSRF-Token") == "") {
				t.Fatal("a sign-in was claimed without delivered credentials", w.Body.String(), committed)
			}
			delivered := w.Result().Header.Get("Set-Cookie") != "" && w.Result().StatusCode == http.StatusOK
			if delivered != tc.delivered {
				t.Fatal("unexpected delivery after an early write", tc.name, w.Result().StatusCode, w.Body.String())
			}
		})
	}
}
