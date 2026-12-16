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
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

const clientDeleteFixturePath = "/v1/oauth-server/client-delete"
const clientDeleteFixtureBody = `{"clientID":"` + clientReadFixtureID + `","version":7}`

// Native mutation and atomic rate storage are the only substituted ports.
// These tests prove HTTP custody, not durable withdrawal or native replay.
type clientDeleteOwner struct {
	request           oauth.ClientManagementRequest
	result            oauth.ClientManagementResult
	err               error
	rates             *consentDeleteRates
	chargesBeforeCall []int
	unbounded         bool
}

func (s *clientDeleteOwner) ClientDelete(ctx context.Context, in oauth.ClientManagementRequest) (oauth.ClientManagementResult, error) {
	s.request = in
	s.chargesBeforeCall = append(s.chargesBeforeCall, len(s.rates.requests))
	_, bounded := ctx.Deadline()
	s.unbounded = s.unbounded || !bounded
	return s.result, s.err
}

type clientDeleteFixture struct {
	config ClientDeleteConfig
	base   clientCreateFixture
	native *clientDeleteOwner
}

func newClientDeleteFixture(t *testing.T) clientDeleteFixture {
	t.Helper()
	f := newClientCreateFixture(t, true)
	native := &clientDeleteOwner{rates: f.base.rates, result: oauth.ClientManagementResult{
		Client: f.native.result.Client, Completion: f.native.result.Completion,
	}}
	native.result.Client.Version = 7
	return clientDeleteFixture{config: ClientDeleteConfig{
		Native: native, Owner: f.config.Owner, Sessions: f.config.Sessions, SessionCookie: f.config.SessionCookie,
		Network: f.config.Network, Origin: f.config.Origin, TenantID: f.config.TenantID,
		AdminRate: f.config.AdminRate, Now: f.config.Now, MaximumDuration: time.Second,
	}, base: f, native: native}
}

func (f clientDeleteFixture) router(t *testing.T) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	op, err := NewClientDeleteOperation(f.config)
	if err != nil {
		t.Fatal("cannot select managed-client deletion", err)
	}
	h, doc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{
		Network: f.config.Network, HandlerTimeout: time.Second,
		Document: identityhttp.DocumentConfig{Title: "Managed deletion", Version: "1"},
	}, []identityhttp.OperationDescriptor{op}, nil)
	if err != nil {
		t.Fatal("deletion did not compose with real router/OpenAPI", err)
	}
	if len(f.native.chargesBeforeCall) != 0 || len(f.base.base.rates.requests) != 0 {
		t.Fatal("construction performed IO")
	}
	return h, doc
}

func (f clientDeleteFixture) request(body string) *http.Request {
	r := f.base.base.request(body)
	r.URL.Path, r.RequestURI = clientDeleteFixturePath, clientDeleteFixturePath
	r.Header.Set("Idempotency-Key", "original-client-delete")
	return r
}

func clientDeleteResponse(t *testing.T, h http.Handler, r *http.Request, status int) (*httptest.ResponseRecorder, map[string]json.RawMessage) {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("deletion status = %d, want %d", w.Code, status)
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" ||
		w.Header().Get("Location") != "" || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("deletion cached, changed cookies, redirected or omitted JSON representation")
	}
	var body map[string]json.RawMessage
	if json.Unmarshal(w.Body.Bytes(), &body) != nil {
		t.Fatal("deletion did not return JSON")
	}
	for _, sensitive := range []string{"original-client-delete", "198.51.100.7", "__Host-session"} {
		if strings.Contains(w.Body.String(), sensitive) {
			t.Fatal("deletion disclosed incidental request custody")
		}
	}
	return w, body
}

func TestClientDeleteHTTPPreservesExactSelectorAndKeyedTerminalCompletion(t *testing.T) {
	f := newClientDeleteFixture(t)
	h, doc := f.router(t)
	before := f.base.base.reader.observed
	for attempt := range 2 {
		f.native.result.Completion.Replayed = attempt > 0
		w, body := clientDeleteResponse(t, h, f.request(clientDeleteFixtureBody), http.StatusOK)
		var completion consentDeleteCompletion
		if len(body) != 2 || string(body["deleted"]) != "true" || json.Unmarshal(body["completion"], &completion) != nil ||
			completion.Outcome != "committed" || completion.CommandID != f.native.result.Completion.CommandID || completion.Replayed != (attempt > 0) {
			t.Fatal("deletion lost its closed terminal result or original native completion")
		}
		if strings.Contains(w.Body.String(), f.base.base.browser) || strings.Contains(w.Body.String(), f.base.base.csrf) ||
			strings.Contains(w.Body.String(), "clientSecret") || strings.Contains(w.Body.String(), clientReadFixtureID) {
			t.Fatal("deletion disclosed session, synchronizer, secret or unnecessary client metadata")
		}
		in := f.native.request
		csrf, csrfErr := in.CSRF.Reveal()
		key, keyErr := identity.NewIdempotencyKey([]byte("original-client-delete"))
		wantKey, wantKeyErr := key.Digest([32]byte{1})
		gotKey, gotKeyErr := in.RequestKey.Digest([32]byte{1})
		if csrfErr != nil || keyErr != nil || wantKeyErr != nil || gotKeyErr != nil || csrf != f.base.base.csrf || wantKey != gotKey ||
			in.Owner != f.config.Owner || in.TenantID != f.config.TenantID || in.ClientID != clientReadFixtureID || in.Version != 7 ||
			in.Session.Token() != f.base.base.browser || in.Origin != string(f.config.Origin) || in.Network != "198.51.100.7" ||
			in.Public || in.DeviceAuthorization || in.Workload != nil || in.SubjectRegistration != nil ||
			len(in.Redirects) != 0 || len(in.Scopes) != 0 || len(in.PostLogoutRedirects) != 0 || f.native.unbounded {
			t.Fatal("deletion changed original bounded custody, inferred a selector or introduced registration edits")
		}
		debits := f.base.base.rates.requests
		if len(f.native.chargesBeforeCall) != attempt+1 || f.native.chargesBeforeCall[attempt] != attempt+1 ||
			len(debits) != attempt+1 || len(debits[attempt].Requests) != 3 {
			t.Fatal("deletion did not freshly debit shared admin budgets exactly once before each native delivery")
		}
		for i, request := range debits[attempt].Requests {
			if request.Cost != 1 || attempt > 0 && request.Key != debits[0].Requests[i].Key {
				t.Fatal("deletion changed the shared budget or charged more than once")
			}
		}
		if attempt > 0 && debits[0].CommandID == debits[1].CommandID {
			t.Fatal("keyed retry reused rate attempt")
		}
		if f.base.base.reader.observed != before {
			t.Fatal("deletion renewed or changed the original session")
		}
		clientDeleteSchema(t, doc, []string{"responses", strconv.Itoa(w.Code), "content", "application/json", "schema"}, w.Body.Bytes(), validate.DirectionResponse)
	}
	clientDeleteSchema(t, doc, []string{"requestBody", "content", "application/json", "schema"}, []byte(clientDeleteFixtureBody), validate.DirectionRequest)
}

func TestClientDeleteHTTPRequiresCurrentOrdinaryPasswordAndOriginalCustody(t *testing.T) {
	for _, mode := range []string{"missing cookie", "inactive session", "stale password", "missing synchronizer", "missing key", "duplicate key"} {
		t.Run(mode, func(t *testing.T) {
			f := newClientDeleteFixture(t)
			h, _ := f.router(t)
			r := f.request(clientDeleteFixtureBody)
			status := http.StatusForbidden
			switch mode {
			case "missing cookie":
				r.Header.Del("Cookie")
			case "inactive session":
				f.base.base.reader.observed.Active = false
			case "stale password":
				bindings, err := f.base.base.reader.observed.Session.Bindings()
				if err != nil {
					t.Fatal(err)
				}
				bindings.Authentication.Proof.IssuedAt = f.config.Now().Add(-16 * time.Minute)
				bindings.Authentication.Proof.ExpiresAt = f.config.Now().Add(-14 * time.Minute)
				f.base.base.reader.observed.Session, err = session.NewSession(bindings)
				if err != nil {
					t.Fatal(err)
				}
			case "missing synchronizer":
				r.Header.Del("X-CSRF-Token")
			case "missing key":
				r.Header.Del("Idempotency-Key")
				status = http.StatusBadRequest
			case "duplicate key":
				r.Header.Add("Idempotency-Key", "other-client-delete")
				status = http.StatusBadRequest
			}
			clientDeleteResponse(t, h, r, status)
			if len(f.native.chargesBeforeCall) != 0 || len(f.base.base.rates.requests) != 0 {
				t.Fatal("deletion admitted a mutation without original session, proof, synchronizer and key")
			}
		})
	}
}

func TestClientDeleteHTTPRequiresOnlyExactManagedClientAndExplicitVersion(t *testing.T) {
	for _, body := range []string{
		`{"clientID":"` + clientReadFixtureID + `"}`,
		`{"clientID":"` + clientReadFixtureID + `","version":0}`,
		`{"clientID":"` + clientReadFixtureID + `","version":18446744073709551615}`,
		`{"clientID":"` + clientReadFixtureID + `","version":"7"}`,
		`{"clientID":"static-client","version":7}`,
		`{"clientID":"managed.invalid","version":7}`,
		`{"clientID":"` + clientReadFixtureID + `","version":7,"public":true}`,
		`{"clientID":"` + clientReadFixtureID + `","version":7,"owner":"other"}`,
		`{"clientID":"` + clientReadFixtureID + `","version":7,"tenantID":"other"}`,
		`{"clientID":"` + clientReadFixtureID + `","version":7,"redirects":[]}`,
	} {
		t.Run(body, func(t *testing.T) {
			f := newClientDeleteFixture(t)
			h, doc := f.router(t)
			w, result := clientDeleteResponse(t, h, f.request(body), http.StatusBadRequest)
			if len(result) != 1 || string(result["error"]) != `"invalid_request"` || len(f.native.chargesBeforeCall) != 0 || len(f.base.base.rates.requests) != 0 {
				t.Fatal("deletion accepted an inferred selector, registration edit or request-controlled authority")
			}
			clientDeleteSchema(t, doc, []string{"responses", "400", "content", "application/json", "schema"}, w.Body.Bytes(), validate.DirectionResponse)
		})
	}
}

func TestClientDeleteHTTPNativeFailureNeverAcknowledgesDeletion(t *testing.T) {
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
			f := newClientDeleteFixture(t)
			f.native.err, f.native.result.Completion.Outcome = tc.err, tc.outcome
			h, doc := f.router(t)
			w, body := clientDeleteResponse(t, h, f.request(clientDeleteFixtureBody), tc.status)
			if len(body) != 1 || string(body["error"]) != `"`+tc.code+`"` {
				t.Fatal("failed deletion disclosed result or lost completion classification")
			}
			if len(f.native.chargesBeforeCall) != 1 || f.native.chargesBeforeCall[0] != 1 {
				t.Fatal("native failure skipped or doubled administrative admission")
			}
			clientDeleteSchema(t, doc, []string{"responses", strconv.Itoa(w.Code), "content", "application/json", "schema"}, w.Body.Bytes(), validate.DirectionResponse)
		})
	}
}

func TestClientDeleteHTTPIsAbsentWithoutExplicitSelection(t *testing.T) {
	f := newClientDeleteFixture(t)
	h, doc := f.base.router(t)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, f.request(clientDeleteFixtureBody))
	if w.Code != http.StatusNotFound || bytes.Contains(doc.JSON(), []byte(clientDeleteFixturePath)) || len(f.native.chargesBeforeCall) != 0 || len(f.base.base.rates.requests) != 0 {
		t.Fatal("managed creation implicitly selected deletion")
	}
}

func clientDeleteSchema(t *testing.T, document identityhttp.OpenAPIDocument, fields []string, body []byte, direction validate.InstanceDirection) {
	t.Helper()
	parsed, err := openapi.ParseJSON(t.Context(), bytes.NewReader(document.JSON()), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	schema := parsed.Raw()
	for _, name := range append([]string{"paths", clientDeleteFixturePath, "post"}, fields...) {
		var found bool
		schema, found = schema.Lookup(name)
		if !found {
			t.Fatal("actual deletion payload has no declared schema", name)
		}
	}
	instance, err := parse.JSON(t.Context(), bytes.NewReader(body), parse.DefaultLimits())
	if err != nil {
		t.Fatal("deletion payload is not JSON")
	}
	report, err := validate.SchemaInstance(t.Context(), parsed, schema, instance, validate.InstanceOptions{Direction: direction})
	if err != nil || !report.Valid() {
		t.Fatal("deletion payload differs from exported OpenAPI")
	}
}
