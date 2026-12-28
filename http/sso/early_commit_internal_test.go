package ssohttp

import (
	"net/http"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/http/deliverytest"
)

// Middleware that commits early through any path never makes the SSO
// sign-in callback claim a sign-in: its success is a body-less 303 with
// cookies, so after an early 200 the browser gets no redirect, no cookie and
// no success body. Response custody is the unit boundary; the full native
// delivery is proven by the callback flow test.
func TestSigninCallbackEarlyCommitNeverClaimsAnUndeliveredSignin(t *testing.T) {
	for _, write := range []deliverytest.Write{deliverytest.Flush, deliverytest.Stream, deliverytest.FlushError} {
		owner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			delivery := r.Context().Value(signinDeliveryKey{}).(*signinDelivery)
			delivery.redirect = "https://tenant.example/ok"
			delivery.cookies = []string{"__Host-identity_session=fresh; Path=/; Secure; HttpOnly; SameSite=Lax", "__Host-identity_csrf=fresh; Path=/; Secure; SameSite=Lax"}
			delivery.current = func() bool { return true }
			w.WriteHeader(http.StatusSeeOther)
		})
		h := &signinCallbackHandler{pipeline: deliverytest.EarlyWrite("identity/sso", write)[0].Middleware.Handler(owner)}
		w := deliverytest.NewRecorder()
		r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://tenant.example/sso/oidc/callback", nil)
		if err != nil {
			t.Fatal(err)
		}
		h.ServeHTTP(w, r)
		committed := w.Result()
		delivered := committed.StatusCode == http.StatusSeeOther && committed.Header.Get("Location") == "https://tenant.example/ok" && len(committed.Cookies()) == 2
		if !delivered && (len(committed.Cookies()) != 0 || committed.Header.Get("Location") != "" || strings.Contains(w.Body.String(), "signed")) {
			t.Fatal(write, "an early commit claimed or half-delivered a sign-in", committed.StatusCode, committed.Header, w.Body.String())
		}
		if err := deliverytest.Redirected(w.ResponseRecorder); err != nil {
			t.Fatal(write, err)
		}
	}
}
