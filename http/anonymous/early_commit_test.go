package anonymoushttp_test

import (
	"net/http"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	anonymoushttp "github.com/faustbrian/go-identity/http/anonymous"
	"github.com/faustbrian/go-identity/http/deliverytest"
)

// Middleware that flushes or streams before the guest sign-in handler never
// makes the response claim a guest session it did not deliver. A plain flush
// carries no bytes, so the fresh session is delivered in full; a stream and
// the error-returning flush (which still commits, so its writer's error
// propagates) commit a 200 first, so the later sign-in is demoted to
// unavailable in the body.
func TestSigninEarlyCommitNeverClaimsAnUndeliveredGuestSession(t *testing.T) {
	for _, tc := range []struct {
		name      string
		write     deliverytest.Write
		delivered bool
	}{
		{"flush", deliverytest.Flush, true},
		{"stream", deliverytest.Stream, false},
		{"flush error", deliverytest.FlushError, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, owner, request := signinFixture(t)
			result := freshGuestResult(t, c)
			owner.result = &result
			h, err := anonymoushttp.NewSigninHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			h, err = identityhttp.WithOperationMiddleware(h, deliverytest.EarlyWrite("identity/anonymous", tc.write))
			if err != nil {
				t.Fatal(err)
			}
			w := deliverytest.NewRecorder()
			h.ServeHTTP(w, request())
			if err := deliverytest.Undelivered(w.ResponseRecorder, true, "signedIn"); err != nil {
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
