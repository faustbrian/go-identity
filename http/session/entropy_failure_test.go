package sessionhttp_test

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// entropyFault fails the failAt-th 16-byte read, the size identity.NewCommandID
// and identity.NewSubjectID draw, and passes every other read to the real
// source, so tokens and keys minted around it are unaffected.
type entropyFault struct {
	real          io.Reader
	failAt, calls int
}

func (e *entropyFault) Read(p []byte) (int, error) {
	if len(p) == 16 {
		e.calls++
		if e.calls == e.failAt {
			return 0, errors.New("entropy unavailable")
		}
	}
	return e.real.Read(p)
}

// failSixteenByteRead swaps crypto/rand.Reader for one that fails its
// failAt-th 16-byte read and returns the restore function. Tests that use it
// must not run in parallel.
func failSixteenByteRead(failAt int) (restore func()) {
	previous := rand.Reader
	rand.Reader = &entropyFault{real: previous, failAt: failAt}
	return func() { rand.Reader = previous }
}

// Each request-scoped command ID that cannot be drawn refuses the request as
// unavailable before the owner commits anything.
func TestCommandIDEntropyFailureRefusesBeforeTheOwner(t *testing.T) {
	t.Run("self revoke", func(t *testing.T) {
		owner := &selfRevokeOwner{}
		op, err := sessionhttp.NewSelfRevokeOperation(selfRevokeConfig(t, owner, &selfRevokeRate{}))
		h := descriptorHandler(t, op, err)
		defer failSixteenByteRead(1)()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, selfRevokeRequest())
		if w.Code != http.StatusServiceUnavailable || w.Body.String() != "{\"commitOutcome\":\"none\",\"error\":\"unavailable\"}\n" || owner.calls != 0 {
			t.Fatal("a missing command ID reached the owner", w.Code, w.Body.String(), owner.calls)
		}
	})
	t.Run("self session list", func(t *testing.T) {
		f, owner, c := m38SelfListConfig(t)
		h := m38SelfListHandler(t, c)
		defer failSixteenByteRead(1)()
		w := m38SelfListServe(t, f, h, m38SelfListRequest(f, "limit=1"))
		if w.Code != http.StatusServiceUnavailable || owner.calls != 0 {
			t.Fatal("a missing correlation ID reached the owner", w.Code, w.Body.String(), owner.calls)
		}
	})
	t.Run("sign out", func(t *testing.T) {
		f := newLogout(t, session.CredentialCookie)
		r := logoutRequest(f, true)
		defer failSixteenByteRead(1)()
		w := logoutServe(t, f, r)
		if w.Code != http.StatusServiceUnavailable || w.Body.String() != signOutRefusal(t, "unavailable") || f.executions != 0 || len(w.Result().Cookies()) != 0 {
			t.Fatal("a missing command ID reached sign-out", w.Code, w.Body.String(), f.executions)
		}
	})
	t.Run("refresh", func(t *testing.T) {
		p := newRefreshPaths(t)
		r := p.request(t)
		r.RequestURI = r.URL.RequestURI()
		defer failSixteenByteRead(1)()
		w := p.serve(t, r)
		if w.Code != http.StatusServiceUnavailable || p.executions != 0 || len(w.Result().Cookies()) != 0 {
			t.Fatal("a missing command ID reached rotation", w.Code, w.Body.String(), p.executions)
		}
	})
	t.Run("pre-auth", func(t *testing.T) {
		c, owner, executor := preAuthHTTPFixture(t)
		h, err := sessionhttp.NewPreAuthHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		defer failSixteenByteRead(1)()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, preAuthHTTPRequest("{}"))
		if w.Code != http.StatusServiceUnavailable || owner.prepares.Load() != 0 || executor.calls.Load() != 0 || len(w.Result().Cookies()) != 0 {
			t.Fatal("a missing command ID reached pre-auth issuance", w.Code, w.Body.String())
		}
	})
	t.Run("sso recovery pre-auth", func(t *testing.T) {
		c, owner, body := ssoRecoveryPreAuthFixture(t)
		h, err := sessionhttp.NewPreAuthHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		defer failSixteenByteRead(1)()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, preAuthHTTPRequest(body))
		if w.Code != http.StatusServiceUnavailable || owner.calls != 0 || len(w.Result().Cookies()) != 0 {
			t.Fatal("a missing command ID reached the recovery owner", w.Code, w.Body.String(), owner.calls)
		}
	})
}

// A pre-auth flow that committed but cannot mint the account-set container
// ID delivers no cookie: it answers unavailable, reporting the committed
// command so the client can recover. The path draws 16 bytes for
// its command ID, then the flow's own ID, then the container ID.
func TestPreAuthAccountSetContainerEntropyFailureDeliversNothing(t *testing.T) {
	c, _, executor := preAuthAccountSetConfig(t)
	feature, err := sessionhttp.NewPreAuthFeatureWithAccountSet(c, nil, accountSetBootstrapKey(t), accountSetBrowserScope().Audience, nil)
	if err != nil {
		t.Fatal(err)
	}
	h, _, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	defer failSixteenByteRead(3)()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, preAuthHTTPRequest(`{"method":"password"}`))
	var out sessionhttp.PreAuthResponse
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != http.StatusServiceUnavailable || out.Issued || out.CommitOutcome != "committed" || out.CommandID == "" || out.Error != "unavailable" || len(w.Result().Cookies()) != 0 || executor.calls.Load() != 1 {
		t.Fatal("an account set without a container ID was delivered", w.Code, w.Body.String(), executor.calls.Load())
	}
}
