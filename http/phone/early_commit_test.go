package phonehttp

import (
	"net/http"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/http/deliverytest"
)

// Middleware that flushes or streams before the phone signup verify handler
// never makes the response claim a session it did not deliver. A flush
// carries no bytes, so the fresh signup is delivered in full; a stream
// commits a 200 first, so the later verified signup is demoted to
// unavailable in the body.
func TestSignupVerifyEarlyCommitNeverClaimsAnUndeliveredSession(t *testing.T) {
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
			c, r, _, _, _ := signupVerifyHandlerFixture(t)
			h, err := newSignupVerifyHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			h, err = identityhttp.WithOperationMiddleware(h, deliverytest.EarlyWrite("identity/phone", tc.write))
			if err != nil {
				t.Fatal(err)
			}
			w := deliverytest.NewRecorder()
			h.ServeHTTP(w, r)
			if err := deliverytest.Undelivered(w.ResponseRecorder, true, "verified", "sessionID"); err != nil {
				t.Fatal(err, w.Body.String())
			}
			if err := deliverytest.Redirected(w.ResponseRecorder); err != nil {
				t.Fatal(err)
			}
			delivered := w.Result().Header.Get("Set-Cookie") != "" && w.Result().StatusCode == http.StatusOK
			if delivered != tc.delivered {
				t.Fatal("unexpected delivery after an early write", tc.name, w.Result().StatusCode, w.Body.String())
			}
		})
	}
}
