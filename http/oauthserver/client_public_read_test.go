package oauthserverhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	oauth "github.com/faustbrian/go-oauth-server"
)

const clientPublicReadPath = "/v1/oauth-server/client-get-public"

// Only the native public-read port is substituted. Session authentication,
// shared safe admission, transport, routing and response schemas remain real.
// This port has no management or mutation method to call.
type clientPublicReadOwner struct {
	request   oauth.ClientGetPublicRequest
	result    oauth.ClientGetPublicResult
	err       error
	calls     int
	unbounded bool
}

func (s *clientPublicReadOwner) ClientGetPublic(ctx context.Context, in oauth.ClientGetPublicRequest) (oauth.ClientGetPublicResult, error) {
	s.calls++
	s.request = in
	_, bounded := ctx.Deadline()
	s.unbounded = s.unbounded || !bounded
	return s.result, s.err
}

type clientPublicReadFixture struct {
	config ClientPublicReadConfig
	native *clientPublicReadOwner
	base   consentReadFixture
}

func newClientPublicReadFixture(t *testing.T) clientPublicReadFixture {
	t.Helper()
	f := newConsentReadFixture(t)
	native := &clientPublicReadOwner{result: oauth.ClientGetPublicResult{Client: oauth.PublicClientProjection{ClientID: clientReadFixtureID, Public: false}}}
	return clientPublicReadFixture{config: ClientPublicReadConfig{
		Native: native, Sessions: f.config.Sessions, SessionCookie: f.config.SessionCookie,
		Network: f.config.Network, Origin: f.config.Origin, TenantID: f.config.TenantID,
		SafeRate: f.config.SafeRate, Now: f.config.Now, MaximumDuration: f.config.MaximumDuration,
	}, native: native, base: f}
}

func (f clientPublicReadFixture) router(t *testing.T) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	ops, err := NewClientPublicReadOperations(f.config)
	if err != nil {
		t.Fatal("authenticated public client read cannot be selected", err)
	}
	h, doc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: f.config.Network,
		HandlerTimeout: f.config.MaximumDuration, Document: identityhttp.DocumentConfig{Title: "Authenticated client metadata", Version: "1"}}, ops, nil)
	if err != nil {
		t.Fatal("public client read does not compose with the real router", err)
	}
	if f.native.calls != 0 {
		t.Fatal("construction accessed the native public reader")
	}
	return h, doc
}

func TestClientPublicReadHTTPPreservesOriginalCookieAndClosedProjection(t *testing.T) {
	for _, public := range []bool{false, true} {
		t.Run(fmt.Sprint(public), func(t *testing.T) {
			f := newClientPublicReadFixture(t)
			f.native.result.Client.Public = public
			h, doc := f.router(t)
			before := f.base.reader.observed
			w := consentReadResponse(t, h, f.base.request(clientPublicReadPath+"?clientID="+clientReadFixtureID), http.StatusOK,
				map[string]any{"client": map[string]any{"client_id": clientReadFixtureID, "public": public}})
			in := f.native.request
			if f.native.calls != 1 || f.native.unbounded || in.TenantID != f.config.TenantID ||
				in.Session.Token() != f.base.browser || in.ClientID != clientReadFixtureID {
				t.Fatal("public read lost original cookie custody or exact configured tenant")
			}
			if f.base.reader.observed != before {
				t.Fatal("public metadata read changed original session evidence")
			}
			if w.Header().Get("WWW-Authenticate") != "" {
				t.Fatal("session read advertised client authentication")
			}
			consentReadSchemaResponse(t, doc, clientPublicReadPath, w)
		})
	}
}

func TestClientPublicReadHTTPMalformedSelectorNeverReachesNative(t *testing.T) {
	for _, query := range []string{
		"", "clientID=", "clientID=static-client", "clientID=managed.bad", "clientID=" + strings.Repeat("a", 129),
		"clientID=%00", "clientID=%C3%A4", "clientID=" + clientReadFixtureID + "&clientID=" + clientReadFixtureID,
		"clientID=" + clientReadFixtureID + "&tenantID=foreign", "clientID=" + clientReadFixtureID + "&owner=foreign",
		"clientID=" + clientReadFixtureID + "&cursor=alternative", "clientID=" + clientReadFixtureID + "&scope=private",
	} {
		t.Run(query, func(t *testing.T) {
			f := newClientPublicReadFixture(t)
			h, doc := f.router(t)
			w := consentReadResponse(t, h, f.base.request(clientPublicReadPath+"?"+query), 400, map[string]any{"error": "invalid_request"})
			if f.native.calls != 0 {
				t.Fatal("malformed or alternative selector reached native public authority")
			}
			consentReadSchemaResponse(t, doc, clientPublicReadPath, w)
		})
	}
}

func TestClientPublicReadHTTPRequiresCurrentOriginalHostSession(t *testing.T) {
	for _, state := range []string{"missing", "inactive", "authorization", "proxy-authorization", "csrf", "idempotency", "body", "foreign-host"} {
		t.Run(state, func(t *testing.T) {
			f := newClientPublicReadFixture(t)
			h, _ := f.router(t)
			r := f.base.request(clientPublicReadPath + "?clientID=" + clientReadFixtureID)
			status, code := 400, "invalid_request"
			switch state {
			case "missing":
				r.Header.Del("Cookie")
				status, code = 403, "authorization_denied"
			case "inactive":
				f.base.reader.observed.Active = false
				status, code = 403, "authorization_denied"
			case "authorization":
				r.Header.Set("Authorization", "Bearer alternative")
			case "proxy-authorization":
				r.Header.Set("Proxy-Authorization", "Bearer alternative")
			case "csrf":
				r.Header.Set("X-CSRF-Token", "alternative")
			case "idempotency":
				r.Header.Set("Idempotency-Key", "alternative")
			case "body":
				r.Body = http.NoBody
				r.ContentLength = 1
			case "foreign-host":
				r.Host = "foreign.example"
				status, code = 421, "misdirected_request"
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != status || !strings.Contains(w.Body.String(), code) || f.native.calls != 0 {
				t.Fatal("invalid custody or transport reached native public read", w.Code)
			}
		})
	}
}

func TestClientPublicReadHTTPMapsNativeNotFoundWithoutClientAuthentication(t *testing.T) {
	// The native owner proves absent/disabled/withheld equivalence. Transport
	// maps its one sentinel identically, including an independently wrapped cause.
	for _, wrapped := range []bool{false, true} {
		t.Run(fmt.Sprint(wrapped), func(t *testing.T) {
			f := newClientPublicReadFixture(t)
			f.native.err = oauth.ErrInvalidClient
			if wrapped {
				f.native.err = fmt.Errorf("private lookup detail: %w", oauth.ErrInvalidClient)
			}
			h, doc := f.router(t)
			w := consentReadResponse(t, h, f.base.request(clientPublicReadPath+"?clientID="+clientReadFixtureID), 404, map[string]any{"error": "not_found"})
			if f.native.calls != 1 || f.native.unbounded || w.Header().Get("WWW-Authenticate") != "" {
				t.Fatal("not-found disclosed native state or advertised client authentication")
			}
			consentReadSchemaResponse(t, doc, clientPublicReadPath, w)
		})
	}
}

func TestClientPublicReadHTTPNormalizesFailuresWithoutClientMetadata(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{oauth.ErrAccessDenied, 403, "authorization_denied"}, {oauth.ErrInvalidRequest, 400, "invalid_request"},
		{oauth.ErrUnavailable, 503, "temporarily_unavailable"}, {context.Canceled, 503, "temporarily_unavailable"},
		{context.DeadlineExceeded, 503, "temporarily_unavailable"}, {errors.New("private underlying details"), 503, "temporarily_unavailable"},
	} {
		t.Run(fmt.Sprint(tc.err), func(t *testing.T) {
			f := newClientPublicReadFixture(t)
			f.native.err = tc.err
			h, doc := f.router(t)
			w := consentReadResponse(t, h, f.base.request(clientPublicReadPath+"?clientID="+clientReadFixtureID), tc.status, map[string]any{"error": tc.code})
			if f.native.calls != 1 {
				t.Fatal("native failure was not observed")
			}
			consentReadSchemaResponse(t, doc, clientPublicReadPath, w)
		})
	}
}

func TestClientPublicReadHTTPWithholdsExpiredAndInconsistentProjection(t *testing.T) {
	for _, state := range []string{"expired", "different-client", "zero-result"} {
		t.Run(state, func(t *testing.T) {
			f := newClientPublicReadFixture(t)
			status, code := 503, "temporarily_unavailable"
			switch state {
			case "expired":
				now := f.config.Now()
				f.config.Now = func() time.Time {
					if f.native.calls != 0 {
						return now.Add(time.Hour)
					}
					return now
				}
				status, code = 403, "authorization_denied"
			case "different-client":
				f.native.result.Client.ClientID = "managed.BAAAAAAAAAAAAAAAAAAAAQ"
			case "zero-result":
				f.native.result = oauth.ClientGetPublicResult{}
			}
			h, doc := f.router(t)
			w := consentReadResponse(t, h, f.base.request(clientPublicReadPath+"?clientID="+clientReadFixtureID), status, map[string]any{"error": code})
			consentReadSchemaResponse(t, doc, clientPublicReadPath, w)
		})
	}
}

func TestClientPublicReadHTTPSelectionRequiresCompleteExplicitDependencies(t *testing.T) {
	for _, change := range []func(*ClientPublicReadConfig){
		func(c *ClientPublicReadConfig) { c.Native = nil }, func(c *ClientPublicReadConfig) { c.Native = (*clientPublicReadOwner)(nil) },
		func(c *ClientPublicReadConfig) { c.TenantID = "foreign" }, func(c *ClientPublicReadConfig) { c.Sessions = nil },
		func(c *ClientPublicReadConfig) { c.SafeRate = nil }, func(c *ClientPublicReadConfig) { c.Now = nil },
		func(c *ClientPublicReadConfig) { c.MaximumDuration = 0 }, func(c *ClientPublicReadConfig) { c.Origin = "http://issuer.example" },
	} {
		f := newClientPublicReadFixture(t)
		change(&f.config)
		if ops, err := NewClientPublicReadOperations(f.config); err == nil || len(ops) != 0 {
			t.Fatal("incomplete selection exposed a partial public route")
		}
	}
	f := newClientPublicReadFixture(t)
	if _, err := json.Marshal(f.config); err == nil {
		t.Fatal("configuration serialized borrowed custody")
	}
	if strings.Contains(fmt.Sprintf("%+v", f.config), f.base.browser) {
		t.Fatal("configuration disclosed session custody")
	}
}
