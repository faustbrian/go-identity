package oauthserverhttp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

func TestPublicAccountSelectionHTTPIsExplicitAndPreservesMissingSession(t *testing.T) {
	c, human, store := publicSilentAuthorizationFixture(t)
	key, err := session.NewDigestKey(44, []byte(strings.Repeat("s", 32)))
	if err != nil {
		t.Fatal(err)
	}
	selection := &AccountSelectionAuthorizationConfig{Audience: "identity-service", BootstrapKey: key}
	codec, err := sessionhttp.NewAccountSetBrowserCookieCodec(key)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := codec.New(session.SessionSetScope{TenantID: "tenant", Origin: "https://issuer.example", Audience: selection.Audience})
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := pending.Cookie()
	if err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []bool{false, true} {
		options := PublicAuthorizationOptions{FreshAuthentication: true, Silent: true}
		if enabled {
			options.AccountSelection = selection
		}
		feature, err := NewFeatureWithPublicAuthorization(t.Context(), c, human, options)
		if err != nil {
			t.Fatal(err)
		}
		ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
		if err != nil {
			t.Fatal(err)
		}
		handler, doc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: c.MaximumDuration, Document: identityhttp.DocumentConfig{Title: "Account selection", Version: "1"}}, ops, nil)
		if err != nil {
			t.Fatal(err)
		}
		request := humanAuthorizationRequest("")
		query := request.URL.Query()
		query.Set("client_id", "public-client")
		query.Set("scope", "openid")
		query.Set("prompt", "select_account")
		request.URL.RawQuery = query.Encode()
		request.RequestURI = request.URL.RequestURI()
		request.AddCookie(&cookie)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, request)
		if enabled {
			if w.Code != http.StatusOK || w.Body.String() != `{"outcome":"login_required"}` {
				t.Fatal("selected missing-session outcome changed", w.Code)
			}
			assertHumanAuthorizationInteractionSchema(t, doc, w)
		} else if w.Code != http.StatusBadRequest {
			t.Fatal("unselected account profile accepted prompt", w.Code)
		}
		if store.authorizations != 0 || store.continuations != 0 || w.Header().Get("Set-Cookie") != "" {
			t.Fatal("transport created authentication or authorization authority")
		}
		query.Set("max_age", "0")
		request.URL.RawQuery = query.Encode()
		request.RequestURI = request.URL.RequestURI()
		w = httptest.NewRecorder()
		handler.ServeHTTP(w, request)
		if w.Code != http.StatusBadRequest {
			t.Fatal("selection plus max_age was silently reinterpreted", w.Code)
		}
	}
}

func TestAccountSelectionContinuationClosedBodyRequiresExplicitProfile(t *testing.T) {
	c, _, _ := publicSilentAuthorizationFixture(t)
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"client_id": "public-client", "continuation": wire, "approve": true, "selection_slot": 2, "selection_session_id": "original-selected-session"}
	request := func() *http.Request {
		encoded, _ := json.Marshal(body)
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/oauth2/continue", strings.NewReader(string(encoded)))
		r.Header.Set("Content-Type", "application/json")
		return r
	}
	if _, err := decodeHumanContinuation(decoder, request()); err == nil {
		t.Fatal("ordinary body decoder accepted an unselected account selector")
	}
	got, err := decodeHumanContinuationSelected(decoder, request(), true)
	if err != nil || got.SelectionSlot == nil || *got.SelectionSlot != 2 || got.SelectionSessionID != "original-selected-session" {
		t.Fatal("selected body lost exact bounded locators", err)
	}
	for _, name := range []string{"user_id", "receipt", "idempotency_key", "command_id"} {
		body[name] = "untrusted"
		if _, err := decodeHumanContinuationSelected(decoder, request(), true); err == nil {
			t.Fatal("body accepted caller authority", name)
		}
		delete(body, name)
	}
}
