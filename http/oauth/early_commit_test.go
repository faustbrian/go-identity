package oauthhttp_test

import (
	"net/http"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/http/deliverytest"
	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
	"github.com/faustbrian/go-identity/session"
)

// Middleware that commits early through any path never makes a One Tap
// callback claim a sign-in it did not deliver, even with a fresh native
// result armed: the callback refuses an early commit before native work.
func TestOneTapCallbackEarlyCommitNeverClaimsAnUndeliveredSignin(t *testing.T) {
	for _, write := range []deliverytest.Write{deliverytest.Flush, deliverytest.Stream, deliverytest.FlushError} {
		c, p, _, r, _ := oneTapCallbackHTTPFixture(t)
		p.result, p.err = oneTapCallbackHTTPResult(t, c, session.BrowserSession), nil
		h, err := oauthhttp.NewOneTapCallbackHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		h, err = identityhttp.WithOperationMiddleware(h, deliverytest.EarlyWrite("identity/oauth", write))
		if err != nil {
			t.Fatal(err)
		}
		w := deliverytest.NewRecorder()
		h.ServeHTTP(w, r)
		// A refused early commit may carry no body at all, which claims
		// nothing; it must still deliver no cookie and not answer 200.
		if w.Body.Len() == 0 {
			if w.Result().StatusCode == http.StatusOK || len(w.Result().Cookies()) != 0 {
				t.Fatal(write, "an empty early commit delivered", w.Result().StatusCode, w.Result().Header)
			}
		} else if err := deliverytest.Undelivered(w.ResponseRecorder, false, "status"); err != nil {
			t.Fatal(write, err, w.Body.String())
		}
		if err := deliverytest.Redirected(w.ResponseRecorder); err != nil {
			t.Fatal(write, err)
		}
	}
}

// Middleware that commits early through any path never makes the OAuth
// sign-in callback claim a sign-in: its success is a body-less 303 with
// cookies, so after an early 200 the browser gets no redirect, no cookie and
// no success body.
func TestSigninCallbackEarlyCommitNeverClaimsAnUndeliveredSignin(t *testing.T) {
	for _, write := range []deliverytest.Write{deliverytest.Flush, deliverytest.Stream, deliverytest.FlushError} {
		c, _, _, _, r, _ := sharedCallbackFixture(t, "identity.oauth.signin-start")
		result, _, _ := signinDeliveryResult(t, c, session.BrowserSession)
		owner := &signinDeliveryOwner{result: result}
		c.Signin.Complete = owner
		h, err := oauthhttp.NewCallbackHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		h, err = identityhttp.WithOperationMiddleware(h, deliverytest.EarlyWrite("identity/oauth", write))
		if err != nil {
			t.Fatal(err)
		}
		w := deliverytest.NewRecorder()
		h.ServeHTTP(w, r)
		committed := w.Result()
		delivered := committed.StatusCode == http.StatusSeeOther && committed.Header.Get("Location") == "https://app.example/complete" && len(committed.Cookies()) == 2
		if !delivered && (len(committed.Cookies()) != 0 || committed.Header.Get("Location") != "" || strings.Contains(w.Body.String(), "signed")) {
			t.Fatal(write, "an early commit claimed or half-delivered a sign-in", committed.StatusCode, committed.Header, w.Body.String())
		}
		if err := deliverytest.Redirected(w.ResponseRecorder); err != nil {
			t.Fatal(write, err)
		}
		// No session may be created once its delivery can no longer be
		// emitted.
		if !delivered && owner.calls != 0 {
			t.Fatal(write, "an early commit still created an undeliverable session", owner.calls)
		}
	}
}
