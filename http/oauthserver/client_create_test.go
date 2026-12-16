package oauthserverhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

const clientCreateFixturePath = "/v1/oauth-server/client-create"

// Only the native mutation and shared atomic storage ports are substituted.
// These tests prove HTTP custody and projection, not native durable creation.
type clientCreateOwner struct {
	request   oauth.ClientManagementRequest
	result    oauth.ClientManagementResult
	err       error
	calls     int
	unbounded bool
}

func (s *clientCreateOwner) ClientCreate(ctx context.Context, in oauth.ClientManagementRequest) (oauth.ClientManagementResult, error) {
	s.calls++
	s.request = in
	_, bounded := ctx.Deadline()
	s.unbounded = s.unbounded || !bounded
	return s.result, s.err
}

type clientCreateFixture struct {
	config         ClientCreateConfig
	base           consentDeleteFixture
	native         *clientCreateOwner
	expectedSecret string
}

func newClientCreateFixture(t *testing.T, public bool) clientCreateFixture {
	t.Helper()
	f := newConsentDeleteFixture(t)
	owner, err := oauth.NewPlatformOwner("platform")
	if err != nil {
		t.Fatal(err)
	}
	rate, err := organizationhttp.NewAdminRateLimiter(organizationhttp.AdminRateConfig{
		Shared: f.rates, Namespace: "client-create-transport", Key: [32]byte{1}, Now: f.config.Now,
		MaximumDuration: time.Second, Denied: func(context.Context, organizationhttp.AdminRateEvent) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rate.Close() })
	method := "client_secret_basic"
	if public {
		method = "none"
	}
	native := &clientCreateOwner{result: oauth.ClientManagementResult{
		Client: oauth.Client{ID: clientReadFixtureID, Owner: owner, Version: 1, Public: public,
			AuthenticationMethod: method, Resource: "https://api.example", Redirects: []string{"https://client.example/cb"}, Scopes: []string{"identity:read"}},
		Completion: f.owner.result.Completion,
	}}
	expectedSecret := ""
	if !public {
		expectedSecret = strings.Repeat("A", 43)
		native.result.Secret, err = oauth.ParseToken(expectedSecret)
		if err != nil {
			t.Fatal(err)
		}
	}
	return clientCreateFixture{config: ClientCreateConfig{
		Native: native, Owner: owner, Sessions: f.config.Sessions, SessionCookie: f.config.SessionCookie,
		Network: f.config.Network, Origin: f.config.Origin, TenantID: f.config.TenantID,
		AdminRate: rate, Now: f.config.Now, MaximumDuration: time.Second,
	}, base: f, native: native, expectedSecret: expectedSecret}
}

func (f clientCreateFixture) router(t *testing.T) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	op, err := NewClientCreateOperation(f.config)
	if err != nil {
		t.Fatal("cannot select managed-client creation", err)
	}
	h, doc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{
		Network: f.config.Network, HandlerTimeout: time.Second,
		Document: identityhttp.DocumentConfig{Title: "Managed creation", Version: "1"},
	}, []identityhttp.OperationDescriptor{op}, nil)
	if err != nil {
		t.Fatal("creation did not compose with real router/OpenAPI", err)
	}
	if f.native.calls != 0 || len(f.base.rates.requests) != 0 {
		t.Fatal("construction performed IO")
	}
	return h, doc
}

func (f clientCreateFixture) request() *http.Request {
	public := "false"
	if f.native.result.Client.Public {
		public = "true"
	}
	r := f.base.request(`{"public":` + public + `,"redirects":["https://client.example/cb"],"scopes":["identity:read"],"postLogoutRedirects":[]}`)
	r.URL.Path = clientCreateFixturePath
	r.RequestURI = clientCreateFixturePath
	r.Header.Set("Idempotency-Key", "original-client-create")
	return r
}

func clientCreateResponse(t *testing.T, h http.Handler, r *http.Request, status int) (*httptest.ResponseRecorder, map[string]json.RawMessage) {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("creation status = %d, want %d", w.Code, status)
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Location") != "" || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("creation cached, redirected or changed session cookies")
	}
	var body map[string]json.RawMessage
	if json.Unmarshal(w.Body.Bytes(), &body) != nil {
		t.Fatal("creation did not return JSON")
	}
	if strings.Contains(w.Body.String(), "original-client-create") || strings.Contains(w.Body.String(), "198.51.100.7") || strings.Contains(w.Body.String(), "__Host-session") {
		t.Fatal("creation disclosed incidental request custody")
	}
	return w, body
}

func TestClientCreateHTTPBasicPublicAndKeyedReplay(t *testing.T) {
	for _, public := range []bool{false, true} {
		name := "Basic"
		if public {
			name = "public"
		}
		t.Run(name, func(t *testing.T) {
			f := newClientCreateFixture(t, public)
			h, doc := f.router(t)
			before := f.base.reader.observed
			for attempt := range 2 {
				f.native.result.Completion.Replayed = attempt > 0
				w, body := clientCreateResponse(t, h, f.request(), http.StatusOK)
				clientCreateSchema(t, doc, []string{"responses", strconv.Itoa(w.Code), "content", "application/json", "schema"}, w.Body.Bytes(), validate.DirectionResponse)
				var client map[string]json.RawMessage
				var completion consentDeleteCompletion
				if json.Unmarshal(body["client"], &client) != nil || string(client["id"]) != `"`+clientReadFixtureID+`"` ||
					json.Unmarshal(body["completion"], &completion) != nil || completion.CommandID != f.native.result.Completion.CommandID || completion.Replayed != (attempt > 0) || completion.Outcome != "committed" {
					t.Fatal("creation lost native metadata or original completion")
				}
				var secret string
				if raw, present := body["clientSecret"]; present {
					if public || attempt > 0 || json.Unmarshal(raw, &secret) != nil || secret != f.expectedSecret || len(body) != 3 {
						t.Fatal("invalid reveal-once creation projection")
					}
				} else if !public && attempt == 0 || len(body) != 2 {
					t.Fatal("creation omitted fresh secret or added undocumented fields")
				}
				if strings.Contains(w.Body.String(), f.base.browser) || strings.Contains(w.Body.String(), f.base.csrf) {
					t.Fatal("creation disclosed session or synchronizer")
				}
				in := f.native.request
				csrf, err := in.CSRF.Reveal()
				key, keyErr := identity.NewIdempotencyKey([]byte("original-client-create"))
				wantKey, wantKeyErr := key.Digest([32]byte{1})
				gotKey, gotKeyErr := in.RequestKey.Digest([32]byte{1})
				if err != nil || keyErr != nil || wantKeyErr != nil || gotKeyErr != nil || csrf != f.base.csrf || gotKey != wantKey || in.Owner != f.config.Owner || in.TenantID != f.config.TenantID ||
					in.Session.Token() != f.base.browser || in.Origin != string(f.config.Origin) || in.Network != "198.51.100.7" || in.Public != public ||
					len(in.Redirects) != 1 || in.Redirects[0] != "https://client.example/cb" || len(in.Scopes) != 1 || in.Scopes[0] != "identity:read" ||
					in.ClientID != "" || in.Version != 0 || in.Workload != nil || in.SubjectRegistration != nil || f.native.unbounded {
					t.Fatal("creation lost original bounded custody or introduced another registration context")
				}
				if f.native.calls != attempt+1 || len(f.base.rates.requests) != attempt+1 || len(f.base.rates.requests[attempt].Requests) != 3 {
					t.Fatal("creation did not freshly debit shared admin budgets on every attempt")
				}
				if attempt > 0 && f.base.rates.requests[0].CommandID == f.base.rates.requests[1].CommandID {
					t.Fatal("keyed retry reused rate attempt")
				}
				if f.base.reader.observed != before {
					t.Fatal("creation renewed original session")
				}
			}
		})
	}
}

func TestClientCreateHTTPNativeDenialAndUnknownRemainRedacted(t *testing.T) {
	for _, tc := range []struct {
		name    string
		err     error
		outcome identity.CommitOutcome
		status  int
		code    string
	}{
		{"denied", oauth.ErrAccessDenied, identity.CommitOutcomeInvalid, 403, "authorization_denied"},
		{"unavailable", oauth.ErrUnavailable, identity.CommitOutcomeInvalid, 503, "temporarily_unavailable"},
		{"unknown", oauth.ErrUnavailable, identity.CommitOutcomeUnknown, 503, "unknown_completion"},
		{"in progress", nil, identity.CommitOutcomeInProgress, 409, "in_progress"},
		{"conflict", oauth.ErrClientConflict, identity.CommitOutcomeConflict, 409, "conflict"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newClientCreateFixture(t, false)
			f.native.err, f.native.result.Completion.Outcome = tc.err, tc.outcome
			h, _ := f.router(t)
			_, body := clientCreateResponse(t, h, f.request(), tc.status)
			if len(body) != 1 || string(body["error"]) != `"`+tc.code+`"` {
				t.Fatal("failed creation disclosed result or lost completion classification")
			}
			if _, err := f.native.result.Secret.Reveal(); err != nil {
				t.Fatal("failed creation consumed undisclosed native secret")
			}
		})
	}
}

func TestClientCreateHTTPRequiresCurrentCookieSynchronizerAndRequestKey(t *testing.T) {
	for _, mode := range []string{"missing cookie", "inactive session", "stale password", "missing synchronizer", "missing key"} {
		t.Run(mode, func(t *testing.T) {
			f := newClientCreateFixture(t, false)
			h, _ := f.router(t)
			r := f.request()
			status := http.StatusForbidden
			switch mode {
			case "missing cookie":
				r.Header.Del("Cookie")
			case "inactive session":
				f.base.reader.observed.Active = false
			case "stale password":
				bindings, err := f.base.reader.observed.Session.Bindings()
				if err != nil {
					t.Fatal(err)
				}
				bindings.Authentication.Proof.IssuedAt = f.config.Now().Add(-16 * time.Minute)
				bindings.Authentication.Proof.ExpiresAt = f.config.Now().Add(-14 * time.Minute)
				f.base.reader.observed.Session, err = session.NewSession(bindings)
				if err != nil {
					t.Fatal(err)
				}
			case "missing synchronizer":
				r.Header.Del("X-CSRF-Token")
			case "missing key":
				r.Header.Del("Idempotency-Key")
				status = http.StatusBadRequest
			}
			clientCreateResponse(t, h, r, status)
			if f.native.calls != 0 {
				t.Fatal("creation reached native mutation without required original custody")
			}
		})
	}
}

func clientCreateSchema(t *testing.T, document identityhttp.OpenAPIDocument, fields []string, body []byte, direction validate.InstanceDirection) {
	t.Helper()
	parsed, err := openapi.ParseJSON(t.Context(), bytes.NewReader(document.JSON()), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	schema := parsed.Raw()
	for _, name := range append([]string{"paths", clientCreateFixturePath, "post"}, fields...) {
		var found bool
		schema, found = schema.Lookup(name)
		if !found {
			t.Fatal("actual creation payload has no declared schema", name)
		}
	}
	instance, err := parse.JSON(t.Context(), bytes.NewReader(body), parse.DefaultLimits())
	if err != nil {
		t.Fatal("creation payload is not JSON")
	}
	report, err := validate.SchemaInstance(t.Context(), parsed, schema, instance, validate.InstanceOptions{Direction: direction})
	if err != nil || !report.Valid() {
		t.Fatal("creation payload differs from exported OpenAPI")
	}
}
