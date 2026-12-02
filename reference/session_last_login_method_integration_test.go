//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

type referenceLastLoginMethodProof struct {
	enabled bool
	codec   *session.LastLoginMethodCookieCodec
}

func TestReferenceServerNativeLastLoginMethod(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		name := "unselected"
		if enabled {
			name = "selected"
		}
		t.Run(name, func(t *testing.T) {
			proof := &referenceLastLoginMethodProof{enabled: enabled}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, sessionLastLoginMethod: proof})
		})
	}
}

func (p *referenceLastLoginMethodProof) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if c.HTTPSession == nil || c.Session == nil || c.PasswordSignin == nil || c.HTTPPasswordSignin == nil {
		t.Fatal("last-method proof requires genuine browser password signin and primary session HTTP")
	}
	key, err := session.NewLastLoginMethodKey(1, []byte(strings.Repeat("a", 32)))
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_last_method", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	// This selects a configured notice version. It does not assert that a UI
	// presented the notice, or that the user provided explicit consent.
	p.codec, err = session.NewLastLoginMethodCookieCodec(session.LastLoginMethodCookieConfig{
		Namespace: "reference.last-method.test", NoticeVersion: "login-hint.en.1",
		Keys: []session.LastLoginMethodKey{key}, ActiveVersion: 1,
		Methods: []session.LoginMethodID{"password", "oidc.example-idp"}, Cookie: cookie,
	})
	if err != nil {
		t.Fatal(err)
	}
	if p.enabled {
		c.HTTPSession.LastLoginMethod = p.codec
	}
}

func (p *referenceLastLoginMethodProof) document(t *testing.T, data []byte) {
	t.Helper()
	var document struct {
		Paths map[string]map[string]struct {
			OperationID string `json:"operationId"`
		} `json:"paths"`
	}
	if json.Unmarshal(data, &document) != nil {
		t.Fatal("Reference OpenAPI is malformed")
	}
	for _, route := range []struct{ path, method, operation string }{
		{"/v1/session/last-method-get", "get", "identity.session.last-method-get"},
		{"/v1/session/last-method-check", "get", "identity.session.last-method-check"},
		{"/v1/session/last-method-clear", "post", "identity.session.last-method-clear"},
	} {
		operation, present := document.Paths[route.path][route.method]
		if present != p.enabled || present && operation.OperationID != route.operation {
			t.Fatal("Reference document does not match explicit last-method selection", route.path)
		}
	}
}

func (p *referenceLastLoginMethodProof) prove(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, base, origin string, user identity.UserID, cookies []*http.Cookie, csrf string) {
	t.Helper()
	byName := make(map[string]*http.Cookie, len(cookies))
	for _, cookie := range cookies {
		if byName[cookie.Name] != nil {
			t.Fatal("genuine password signin returned duplicate cookie scope")
		}
		byName[cookie.Name] = cookie
	}
	sessionAttributes, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	sessionCookie := byName[sessionAttributes.Name]
	if sessionCookie == nil || !sessionCookie.Secure || !sessionCookie.HttpOnly || sessionCookie.Domain != "" || sessionCookie.Path != "/" || sessionCookie.SameSite != sessionAttributes.SameSite || sessionCookie.MaxAge != 0 || !sessionCookie.Expires.IsZero() {
		t.Fatal("selected hint changed the original browser-session cookie profile")
	}
	owner, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(sessionCookie.Value)
	if err != nil {
		t.Fatal("genuine password signin did not retain its original session credential")
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	nativeRequest := session.GetRequest{TenantID: otpTenant, Credential: credential}
	before, err := owner.Get(ctx, nativeRequest)
	if err != nil || !before.Authenticated || before.ValidateAt(time.Now()) != nil {
		t.Fatal("genuine registered/verified password session is not active")
	}
	bindings, err := before.Session.Bindings()
	if err != nil || bindings.UserID != user || string(bindings.TenantID) != otpTenant || bindings.Authentication.Proof.Method != "password" {
		t.Fatal("last-method selection replaced the registered password session owner")
	}
	synchronizer, err := session.ParseCSRFToken(csrf)
	if err != nil || before.Session.CSRFState().Check(session.CSRFBinding{TenantID: bindings.TenantID, SessionID: bindings.SessionID, SessionVersion: bindings.Version}, synchronizer, c.PasswordSignin.Native.CSRFKey) != nil {
		t.Fatal("last-method selection replaced the original session-bound synchronizer")
	}
	assertUnchanged := func() {
		t.Helper()
		after, err := owner.Get(ctx, nativeRequest)
		if err != nil || !after.Authenticated || after.ValidateAt(time.Now()) != nil || !reflect.DeepEqual(after.Session, before.Session) {
			t.Fatal("advisory operations changed native session, authority or activity")
		}
	}
	call := func(method, path, csrf string, selected []*http.Cookie) (*http.Response, map[string]any) {
		t.Helper()
		var body io.Reader
		if method == http.MethodPost {
			body = strings.NewReader("{}")
		}
		request, err := http.NewRequestWithContext(ctx, method, base+path, body)
		if err != nil {
			t.Fatal(err)
		}
		if method == http.MethodPost {
			request.Header.Set("Origin", origin)
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("X-CSRF-Token", csrf)
		}
		for _, cookie := range selected {
			request.AddCookie(cookie)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("last-method HTTPS request failed")
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		var result map[string]any
		if readErr != nil || closeErr != nil || len(payload) > 16384 || json.Unmarshal(payload, &result) != nil || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("last-method HTTPS response was unbounded, malformed or cacheable")
		}
		if response.Header.Get("X-CSRF-Token") != "" || response.Header.Get("Authorization") != "" || strings.Contains(string(payload), sessionCookie.Value) || strings.Contains(string(payload), csrf) && csrf != "" {
			t.Fatal("advisory operation disclosed authentication material")
		}
		return response, result
	}
	hint := byName["__Host-identity_last_method"]
	if !p.enabled {
		if hint != nil || len(cookies) != 1 {
			t.Fatal("unselected Reference signin acquired last-method state")
		}
		for _, route := range []struct{ method, path string }{
			{http.MethodGet, "/v1/session/last-method-get"},
			{http.MethodGet, "/v1/session/last-method-check?method=password"},
			{http.MethodPost, "/v1/session/last-method-clear"},
		} {
			response, _ := call(route.method, route.path, csrf, cookies)
			if response.StatusCode != http.StatusNotFound || len(response.Cookies()) != 0 {
				t.Fatal("unselected Reference exposed a last-method route")
			}
		}
		assertUnchanged()
		return
	}
	if len(cookies) != 2 || hint == nil || !hint.Secure || !hint.HttpOnly || hint.Domain != "" || hint.Path != "/" || hint.SameSite != http.SameSiteLaxMode || hint.MaxAge <= 0 || hint.MaxAge > 90*24*60*60 || hint.Expires.After(time.Now().Add(90*24*time.Hour)) {
		t.Fatal("selected genuine password signin did not deliver the bounded host-only hint")
	}
	method, err := p.codec.Read(ctx, time.Now(), otpTenant, origin, hint.Value)
	if err != nil || method != "password" {
		t.Fatal("genuine signin hint does not identify its successful configured method")
	}
	for _, read := range []struct {
		path    string
		cookies []*http.Cookie
		want    map[string]any
	}{
		{"/v1/session/last-method-get", []*http.Cookie{hint}, map[string]any{"method": "password"}},
		{"/v1/session/last-method-check?method=password", []*http.Cookie{hint}, map[string]any{"matches": true}},
		{"/v1/session/last-method-check?method=oidc.example-idp", []*http.Cookie{hint}, map[string]any{"matches": false}},
		{"/v1/session/last-method-get", nil, map[string]any{}},
		{"/v1/session/last-method-check?method=password", nil, map[string]any{"matches": false}},
	} {
		response, result := call(http.MethodGet, read.path, "", read.cookies)
		if response.StatusCode != http.StatusOK || !reflect.DeepEqual(result, read.want) || len(response.Cookies()) != 0 {
			t.Fatal("hint-only read changed its advisory contract or cookie retention")
		}
	}
	wrong, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	wrongCSRF, err := wrong.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	denied, _ := call(http.MethodPost, "/v1/session/last-method-clear", wrongCSRF, cookies)
	if denied.StatusCode != http.StatusForbidden || len(denied.Cookies()) != 0 {
		t.Fatal("wrong synchronizer deleted the hint")
	}
	assertUnchanged()
	response, result := call(http.MethodPost, "/v1/session/last-method-clear", csrf, cookies)
	deleted := response.Cookies()
	wantDeletion, err := p.codec.ClearAttributes()
	if err != nil || response.StatusCode != http.StatusOK || !reflect.DeepEqual(result, map[string]any{"cleared": true}) || len(deleted) != 1 || deleted[0].String() != wantDeletion.String() {
		t.Fatal("authenticated clear did not delete only the exact hint cookie")
	}
	// Model the browser applying that one deletion, retaining its original
	// session cookie. This signed-cookie profile does not revoke copied hints.
	response, result = call(http.MethodGet, "/v1/session/last-method-get", "", []*http.Cookie{sessionCookie})
	if response.StatusCode != http.StatusOK || len(result) != 0 || len(response.Cookies()) != 0 {
		t.Fatal("cleared browser retained a method or read renewed cookie state")
	}
	assertUnchanged()
}
