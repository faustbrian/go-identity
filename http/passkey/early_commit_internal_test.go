package passkeyhttp

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/http/deliverytest"
)

// Middleware that commits early through any path never makes a passkey
// response claim a sign-in it did not deliver: the protected pipeline
// buffers everything and renders once, so the fresh result is delivered in
// full with its credentials. Response custody is the unit boundary, as in
// the owned-render test.
func TestPasskeyEarlyCommitNeverClaimsAnUndeliveredSignin(t *testing.T) {
	for _, write := range []deliverytest.Write{deliverytest.Flush, deliverytest.Stream, deliverytest.FlushError} {
		owner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx, cancel := context.WithTimeout(r.Context(), time.Second)
			defer cancel()
			r = r.WithContext(ctx)
			d := requestDelivery(r)
			if d == nil {
				t.Fatal("the protected pipeline armed no delivery")
			}
			d.cookie, d.csrf = "__Host-identity_session=fresh; Path=/; Secure; HttpOnly; SameSite=Lax", "fresh-synchronizer"
			d.render(w, r, map[string]any{"signedIn": true, "sessionID": "session-a"}, func() bool { return true })
		})
		h := &protectedPipeline{maximum: time.Second, pipeline: deliverytest.EarlyWrite("identity/passkey", write)[0].Middleware.Handler(owner)}
		w := deliverytest.NewRecorder()
		h.ServeHTTP(w, httpRequest(t))
		if err := deliverytest.Undelivered(w.ResponseRecorder, true, "signedIn", "sessionID"); err != nil {
			t.Fatal(write, err, w.Body.String())
		}
		if err := deliverytest.Redirected(w.ResponseRecorder); err != nil {
			t.Fatal(write, err)
		}
		if w.Result().StatusCode != http.StatusOK || w.Result().Header.Get("Set-Cookie") == "" {
			t.Fatal(write, "the buffered fresh result was not delivered in full", w.Result().StatusCode, w.Body.String())
		}
	}
}

func httpRequest(t *testing.T) *http.Request {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
