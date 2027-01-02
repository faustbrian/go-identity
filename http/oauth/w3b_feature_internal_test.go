package oauthhttp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
)

// w3bUncomparableLink is a form_post link owner of a non-comparable type.
type w3bUncomparableLink struct{ ids []string }

func (w3bUncomparableLink) FormPostLinkTransaction(context.Context, oauth.FormPostCallbackRequest) (bool, error) {
	return false, errors.New("unused")
}
func (w3bUncomparableLink) FormPostLinkCallbackRateSource(context.Context, oauth.FormPostCallbackRequest) (oauth.CallbackRateContext, error) {
	return oauth.CallbackRateContext{}, errors.New("unused")
}
func (w3bUncomparableLink) SealFormPostLinkResult(context.Context, oauth.FormPostCallbackRequest, string) (oauth.EncryptedIdentityResult, error) {
	return "", errors.New("unused")
}
func (w3bUncomparableLink) CompleteFormPostLink(context.Context, oauth.FormPostLinkCompleteRequest) (oauth.CallbackResult, error) {
	return oauth.CallbackResult{}, errors.New("unused")
}

type w3bFormPostComplete struct{}

func (w3bFormPostComplete) FormPostCallbackRateSource(context.Context, oauth.FormPostCallbackRequest) (oauth.CallbackRateContext, error) {
	return oauth.CallbackRateContext{}, errors.New("unused")
}
func (w3bFormPostComplete) FormPostCallback(context.Context, oauth.FormPostCallbackRequest) (oauth.SigninCallbackResult, error) {
	return oauth.SigninCallbackResult{}, errors.New("unused")
}

// Only one comparable owner shared by both routes proves a shared link owner.
func TestW3bSameFormPostLinkRequiresOneComparableOwner(t *testing.T) {
	a, b := &w3bUncomparableLink{}, &w3bUncomparableLink{}
	value := w3bUncomparableLink{ids: []string{"x"}}
	for name, tc := range map[string]struct {
		a, b oauth.FormPostLink
		want bool
	}{
		"same pointer":        {a, a, true},
		"different pointers":  {a, b, false},
		"first missing":       {nil, a, false},
		"second missing":      {a, nil, false},
		"non-comparable self": {value, value, false},
		"non-comparable pair": {a, value, false},
	} {
		if got := sameFormPostLink(tc.a, tc.b); got != tc.want {
			t.Fatal(name, got)
		}
	}
}

// A non-canonical origin is refused at construction; the canonical one is
// admitted.
func TestW3bLinkStartRefusesANonCanonicalOrigin(t *testing.T) {
	c, _, _ := linkStartFixture(t, "query")
	if _, err := NewLinkStartHandler(c); err != nil {
		t.Fatal("the canonical composition was refused", err)
	}
	c.Origin = "https://App.example"
	if _, err := NewLinkStartHandler(c); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("a non-canonical origin was admitted", err)
	}
}

// A current session bound to another tenant than the request's host is
// denied before the native start.
func TestW3bLinkStartDeniesASessionOfAnotherTenant(t *testing.T) {
	c, owner, f := linkStartFixture(t, "query")
	token, err := session.ParseToken(strings.Repeat("A", 43))
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	current, err := f.config.Sessions.Get(t.Context(), session.GetRequest{TenantID: "tenant-a", Credential: credential})
	if err != nil || !current.Authenticated {
		t.Fatal("fixture session", err)
	}
	c.Sessions = linkStartTestSessions{result: current}
	// Positive control: the same session on its own tenant's host starts.
	if w := serveLinkStart(t, c, linkStartRequest(linkStartBody, nil)); w.Code != http.StatusOK || owner.calls != 1 {
		t.Fatal("the session's own tenant was refused", w.Code, w.Body.String())
	}
	c.Network.TenantHosts = []identityhttp.TenantHost{{Host: "app.example", TenantID: "tenant-b"}}
	w := serveLinkStart(t, c, linkStartRequest(linkStartBody, nil))
	w3bRequireRefusal(t, w, http.StatusForbidden, "denied", "")
	if owner.calls != 1 {
		t.Fatal("a foreign-tenant session reached the native start")
	}
}

// The form_post correlation cookie expires with the transaction but never
// later than five minutes, and an already expiring transaction is refused
// without a cookie.
func TestW3bLinkStartFormPostBoundsTheCorrelationLifetime(t *testing.T) {
	c, owner, f := linkStartFixture(t, "form_post")
	owner.result.ExpiresAt = f.clock.now.Add(10 * time.Minute)
	w := serveLinkStart(t, c, linkStartRequest(linkStartBody, nil))
	var frontchannel *http.Cookie
	for _, cookie := range w.Result().Cookies() {
		if cookie.Path == formPostCallbackPath {
			frontchannel = cookie
		}
	}
	if w.Code != http.StatusOK || frontchannel == nil || frontchannel.MaxAge != 300 {
		t.Fatal("the correlation outlived five minutes", w.Code, w.Header())
	}
	c, owner, f = linkStartFixture(t, "form_post")
	owner.result.ExpiresAt = f.clock.now.Add(500 * time.Millisecond)
	w = serveLinkStart(t, c, linkStartRequest(linkStartBody, nil))
	w3bRequireRefusal(t, w, http.StatusServiceUnavailable, "unavailable", "")
	if len(w.Result().Cookies()) != 0 || owner.calls != 1 {
		t.Fatal("an expiring transaction set a correlation", w.Header())
	}
}

// Binding middleware requires a real custody handler and valid middleware.
func TestW3bCustodyHandlerBindsOnlyValidMiddleware(t *testing.T) {
	var missingHandler *custodyHandler
	if _, err := missingHandler.WithOperationMiddleware(nil); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("a nil custody handler bound middleware", err)
	}
	if _, err := (&custodyHandler{}).WithOperationMiddleware(nil); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("a custody handler without a pipeline bound middleware", err)
	}
	c, _, _ := linkStartFixture(t, "query")
	h, err := NewLinkStartHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	custody := h.(*custodyHandler)
	if _, err := custody.WithOperationMiddleware([]identityhttp.MiddlewareDescriptor{{}}); err == nil {
		t.Fatal("an invalid middleware descriptor was bound")
	}
	bound, err := custody.WithOperationMiddleware(nil)
	if err != nil {
		t.Fatal("no middleware was refused", err)
	}
	if _, ok := bound.(*custodyHandler); !ok {
		t.Fatal("binding dropped custody")
	}
	w := httptest.NewRecorder()
	bound.ServeHTTP(w, linkStartRequest(linkStartBody, nil))
	if w.Code != http.StatusOK {
		t.Fatal("the bound handler did not serve", w.Code)
	}
}
