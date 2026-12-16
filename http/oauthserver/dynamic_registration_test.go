package oauthserverhttp

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	oauth "github.com/faustbrian/go-oauth-server"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

// Substitution is only at the native durable registration boundary. Native
// tests, not this transport suite, prove single-use token and command recovery.
type dynamicRegistrationOwner struct {
	request oauth.DynamicRegisterRequest
	result  oauth.DynamicRegisterResult
	err     error
	calls   int
	bounded bool
}

func (n *dynamicRegistrationOwner) DynamicRegister(ctx context.Context, r oauth.DynamicRegisterRequest) (oauth.DynamicRegisterResult, error) {
	n.calls++
	n.request = r
	_, n.bounded = ctx.Deadline()
	return n.result, n.err
}

func dynamicRegistrationFixture(t *testing.T, public bool) (DynamicRegistrationConfig, *dynamicRegistrationOwner) {
	t.Helper()
	f := newClientCreateFixture(t, public)
	_, rates := rateFixture(t)
	n := &dynamicRegistrationOwner{result: oauth.DynamicRegisterResult{
		Client: f.native.result.Client, ClientName: "Example", ClientSecret: f.native.result.Secret,
		Completion: f.native.result.Completion,
	}}
	return DynamicRegistrationConfig{Enabled: true, Native: n, Owner: f.config.Owner,
		Origin: f.config.Origin, Network: f.config.Network,
		Rate:            RateConfig{Shared: rates, Namespace: "registration-test", Now: f.config.Now, MaximumDuration: time.Second},
		MaximumDuration: time.Second}, n
}

func dynamicRegistrationRouter(t *testing.T, c DynamicRegistrationConfig) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	op, err := NewDynamicRegistrationOperation(c)
	if err != nil {
		t.Fatal(err)
	}
	h, doc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: time.Second,
		Document: identityhttp.DocumentConfig{Title: "Registration", Version: "1"}}, []identityhttp.OperationDescriptor{op}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return h, doc
}

func dynamicRegistrationRequest(t *testing.T, public bool) *http.Request {
	t.Helper()
	method, selection := "client_secret_basic", "false"
	if public {
		method, selection = "none", "true"
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/oauth2/register", strings.NewReader(`{"public":`+selection+`,"redirect_uris":["https://client.example/cb"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"`+method+`","scope":"identity:read","client_name":"Example"}`))
	r.Host, r.TLS, r.RemoteAddr = "issuer.example", &tls.ConnectionState{}, "198.51.100.7:1234"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+strings.Repeat("A", 43))
	return r
}

func TestDynamicRegistrationHTTPPublicConfidentialAndReplay(t *testing.T) {
	for _, public := range []bool{true, false} {
		t.Run(map[bool]string{true: "public", false: "confidential"}[public], func(t *testing.T) {
			c, n := dynamicRegistrationFixture(t, public)
			h, doc := dynamicRegistrationRouter(t, c)
			if n.calls != 0 {
				t.Fatal("construction invoked registration")
			}
			for attempt := range 2 {
				n.result.Completion.Replayed = attempt != 0
				w := httptest.NewRecorder()
				h.ServeHTTP(w, dynamicRegistrationRequest(t, public))
				if w.Code != http.StatusCreated {
					t.Fatalf("status %d: %s", w.Code, w.Body)
				}
				var body map[string]json.RawMessage
				if json.Unmarshal(w.Body.Bytes(), &body) != nil || string(body["client_id"]) != `"`+clientReadFixtureID+`"` || string(body["client_name"]) != `"Example"` {
					t.Fatal("lost registered metadata")
				}
				_, secret := body["client_secret"]
				if secret != (!public && attempt == 0) {
					t.Fatal("secret was not reveal-once for confidential selection")
				}
				if secret && string(body["client_secret_expires_at"]) != "0" {
					t.Fatal("missing required native non-expiring secret metadata")
				}
				dynamicRegistrationSchema(t, doc, w.Code, w.Header().Get("Content-Type"), w.Body.Bytes())
				if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Location") != "" || len(w.Header().Values("Set-Cookie")) != 0 {
					t.Fatal("unsafe registration response headers")
				}
				if strings.Contains(w.Body.String(), "registration_access_token") || strings.Contains(w.Body.String(), "registration_client_uri") || strings.Contains(w.Body.String(), "command") || strings.Contains(w.Body.String(), "198.51.100.7") {
					t.Fatal("disclosed non-RFC7591 custody")
				}
				if n.request.Public != public || n.request.AuthenticationMethod != n.result.Client.AuthenticationMethod || n.request.InitialAccessToken != strings.Repeat("A", 43) || n.request.Network != "198.51.100.7" || !n.bounded {
					t.Fatal("lost bounded native custody")
				}
			}
			if !strings.Contains(string(doc.JSON()), `"/oauth2/register"`) || strings.Contains(string(doc.JSON()), `"Idempotency-Key"`) {
				t.Fatal("incorrect canonical operation document")
			}
		})
	}
}

func dynamicRegistrationSchema(t *testing.T, document identityhttp.OpenAPIDocument, status int, media string, body []byte) {
	t.Helper()
	parsed, err := openapi.ParseJSON(t.Context(), bytes.NewReader(document.JSON()), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	schema := parsed.Raw()
	for _, field := range []string{"paths", "/oauth2/register", "post", "responses", strconv.Itoa(status), "content", media, "schema"} {
		var found bool
		schema, found = schema.Lookup(field)
		if !found {
			t.Fatal("missing registration schema", field)
		}
	}
	instance, err := parse.JSON(t.Context(), bytes.NewReader(body), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	report, err := validate.SchemaInstance(t.Context(), parsed, schema, instance, validate.InstanceOptions{Direction: validate.DirectionResponse})
	if err != nil || !report.Valid() {
		t.Fatal("actual registration response differs from exported schema")
	}
}

func TestDynamicRegistrationHTTPActualRouterDenialSchemas(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		code   string
	}{
		{"unselected host", 421, "misdirected_request"},
		{"canceled", 503, "unavailable"},
		{"wrong method", 405, "method_not_allowed"},
		{"cleartext", 403, "https_required"},
		{"encoded path", 400, "invalid_request"},
		{"selected foreign issuer", 421, "invalid_request"},
		{"native unavailable", 503, "temporarily_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, n := dynamicRegistrationFixture(t, true)
			if tc.name == "selected foreign issuer" {
				c.Network.PublicHosts = append(c.Network.PublicHosts, "other.example")
			}
			h, doc := dynamicRegistrationRouter(t, c)
			r := dynamicRegistrationRequest(t, true)
			switch tc.name {
			case "unselected host":
				r.Host = "unselected.example"
			case "canceled":
				ctx, cancel := context.WithCancel(r.Context())
				cancel()
				r = r.WithContext(ctx)
			case "wrong method":
				r.Method = http.MethodGet
			case "cleartext":
				r.TLS = nil
			case "encoded path":
				r.URL.RawPath = "/oauth2/%72egister"
			case "selected foreign issuer":
				r.Host = "other.example"
			case "native unavailable":
				n.err = oauth.ErrUnavailable
				n.result.Completion.Outcome = identity.CommitOutcomeInvalid
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("status %d, want %d: %s", w.Code, tc.status, w.Body)
			}
			var body map[string]string
			if json.Unmarshal(w.Body.Bytes(), &body) != nil || body["error"] != tc.code || len(body) != 1 {
				t.Fatalf("unexpected denial: %s", w.Body)
			}
			if tc.name != "native unavailable" && n.calls != 0 {
				t.Fatal("transport denial reached native registration")
			}
			if tc.status == 405 && w.Header().Get("Allow") != "POST" {
				t.Fatal("missing supported method")
			}
			dynamicRegistrationSchema(t, doc, w.Code, w.Header().Get("Content-Type"), w.Body.Bytes())
		})
	}
}

func TestDynamicRegistrationHTTPRejectsMissingPublicAndAlternativeCustody(t *testing.T) {
	for _, mode := range []string{"missing public", "null public", "missing bearer", "duplicate bearer", "key", "query", "unknown field"} {
		t.Run(mode, func(t *testing.T) {
			c, n := dynamicRegistrationFixture(t, false)
			h, _ := dynamicRegistrationRouter(t, c)
			r := dynamicRegistrationRequest(t, false)
			switch mode {
			case "missing public", "null public", "unknown field":
				body := `{"redirect_uris":["https://client.example/cb"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"client_secret_basic","scope":"identity:read","client_name":"Example"`
				if mode == "null public" {
					body += `,"public":null`
				}
				if mode == "unknown field" {
					body += `,"public":false,"owner":"other"`
				}
				body += "}"
				r.Body = http.NoBody
				r = r.Clone(r.Context())
				replacement := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/oauth2/register", strings.NewReader(body))
				r.Body, r.ContentLength = replacement.Body, replacement.ContentLength
			case "missing bearer":
				r.Header.Del("Authorization")
			case "duplicate bearer":
				r.Header.Add("Authorization", "Bearer "+strings.Repeat("B", 43))
			case "key":
				r.Header.Set("Idempotency-Key", "client-command")
			case "query":
				r.URL.RawQuery = "owner=other"
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code < 400 || n.calls != 0 {
				t.Fatal("malformed registration reached native owner", w.Code)
			}
		})
	}
}

func TestDynamicRegistrationHTTPNativeFailureAndOwnerMismatch(t *testing.T) {
	for _, mode := range []string{"denied", "scope", "unknown", "foreign owner"} {
		t.Run(mode, func(t *testing.T) {
			c, n := dynamicRegistrationFixture(t, false)
			want := http.StatusServiceUnavailable
			switch mode {
			case "denied":
				n.err = oauth.ErrAccessDenied
				n.result.Completion.Outcome = identity.CommitOutcomeInvalid
				want = http.StatusUnauthorized
			case "scope":
				n.err = oauth.ErrInvalidScope
				n.result.Completion.Outcome = identity.CommitOutcomeInvalid
				want = http.StatusBadRequest
			case "unknown":
				n.result.Completion.Outcome = identity.CommitOutcomeUnknown
				n.err = oauth.ErrUnavailable
			case "foreign owner":
				n.result.Client.Owner, _ = oauth.NewPlatformOwner("other")
			}
			h, _ := dynamicRegistrationRouter(t, c)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, dynamicRegistrationRequest(t, false))
			if w.Code != want || strings.Contains(w.Body.String(), "client_secret") || strings.Contains(w.Body.String(), "client_id") {
				t.Fatal("failure disclosed registration", w.Code)
			}
		})
	}
}

func TestDynamicRegistrationHTTPDisabledByDefault(t *testing.T) {
	c, _ := dynamicRegistrationFixture(t, true)
	c.Enabled = false
	if _, err := NewDynamicRegistrationOperation(c); err == nil {
		t.Fatal("registration enabled without explicit selection")
	}
}

func TestDynamicRegistrationHTTPProtocolRateAdmissionBeforeNative(t *testing.T) {
	c, n := dynamicRegistrationFixture(t, true)
	h, _ := dynamicRegistrationRouter(t, c)
	for attempt := range 241 {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, dynamicRegistrationRequest(t, true))
		if attempt < 240 && w.Code != http.StatusCreated {
			t.Fatalf("early rate denial %d: %d", attempt, w.Code)
		}
		if attempt == 240 && (w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" || n.calls != 240) {
			t.Fatal("registration bypassed shared protocol admission", w.Code, n.calls)
		}
	}
}

func TestDynamicRegistrationHTTPCancellationDoesNotDispatch(t *testing.T) {
	c, n := dynamicRegistrationFixture(t, true)
	h, _ := dynamicRegistrationRouter(t, c)
	r := dynamicRegistrationRequest(t, true)
	ctx, cancel := context.WithCancel(r.Context())
	cancel()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r.WithContext(ctx))
	if w.Code < 400 || n.calls != 0 {
		t.Fatal("canceled registration dispatched to native owner")
	}
}
