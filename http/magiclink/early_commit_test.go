package magiclinkhttp_test

import (
	"net/http"
	"testing"

	"github.com/faustbrian/go-identity/http/deliverytest"
	magiclinkhttp "github.com/faustbrian/go-identity/http/magiclink"
	"github.com/faustbrian/go-identity/magiclink"
)

// Middleware that flushes or streams before the consume handler never makes
// the response claim a sign-in it did not deliver. A flush carries no bytes,
// so the fresh sign-in is still delivered in full; a stream commits a 200
// first, so the later sign-in is demoted to unavailable in the body.
func TestConsumeEarlyCommitNeverClaimsAnUndeliveredSignin(t *testing.T) {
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
			c, work, raw := consumeFixture(t)
			work.result = func(r magiclink.ConsumeRequest) (magiclink.ConsumeResult, error) {
				return consumingIssuance(t, c, r), nil
			}
			h, err := magiclinkhttp.NewConsumeHandlerWithMiddleware(c, deliverytest.EarlyWrite("identity/magiclink", tc.write))
			if err != nil {
				t.Fatal(err)
			}
			w := deliverytest.NewRecorder()
			h.ServeHTTP(w, consumeRequest(raw))
			if err := deliverytest.Undelivered(w.ResponseRecorder, true, "signedIn", "sessionID", "challengeRequired"); err != nil {
				t.Fatal(err, w.Body.String())
			}
			if err := deliverytest.Redirected(w.ResponseRecorder); err != nil {
				t.Fatal(err)
			}
			signedIn := w.Result().Header.Get("Set-Cookie") != "" && w.Result().StatusCode == http.StatusOK
			if signedIn != tc.delivered || work.calls != 1 {
				t.Fatal("unexpected delivery after an early write", tc.name, w.Result().StatusCode, w.Body.String())
			}
		})
	}
}
