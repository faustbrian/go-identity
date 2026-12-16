package oauthserverhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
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

const clientUpdateFixturePath = "/v1/oauth-server/client-update"

// Proposed additive transport contract: NewClientUpdateOperation takes the same
// borrowed browser/session/admin configuration as creation, but Native exposes
// only ClientUpdate(context.Context, oauth.ClientUpdateRequest). Its closed JSON
// body is clientID, version, public, redirects, scopes, postLogoutRedirects.
// Public names the immutable existing class, not a conversion. Replacement sets
// are complete, version is an expected version, and success never carries a
// secret. The catalog selects a required original Idempotency-Key.
//
// Only the native mutation and existing atomic rate-storage port are replaced.
// Session authentication, routing, CSRF, admission and OpenAPI remain real.
// These tests do not prove native authorization, transactions or durable replay.
// Native d622f29a owns existing device capability and explicit OIDC/pairwise
// update selections. HTTP projects safe retained metadata without accepting
// profile edits or enabling issuance flows. Workload updates remain unsupported.
type clientUpdateOwner struct {
	request   oauth.ClientUpdateRequest
	result    oauth.ClientUpdateResult
	err       error
	calls     int
	unbounded bool
}

func (s *clientUpdateOwner) ClientUpdate(ctx context.Context, in oauth.ClientUpdateRequest) (oauth.ClientUpdateResult, error) {
	s.calls++
	s.request = in
	_, bounded := ctx.Deadline()
	s.unbounded = s.unbounded || !bounded
	return s.result, s.err
}

type clientUpdateFixture struct {
	config ClientUpdateConfig
	base   consentDeleteFixture
	native *clientUpdateOwner
}

func newClientUpdateFixture(t *testing.T, public bool) clientUpdateFixture {
	t.Helper()
	creation := newClientCreateFixture(t, public)
	client := creation.native.result.Client
	client.Version = 8
	client.Redirects = []string{"https://client.example/replacement"}
	client.Scopes = []string{"identity:read"}
	client.PostLogoutRedirects = []string{}
	native := &clientUpdateOwner{result: oauth.ClientUpdateResult{Client: client, Completion: creation.native.result.Completion}}
	c := creation.config
	return clientUpdateFixture{config: ClientUpdateConfig{
		Native: native, Owner: c.Owner, Sessions: c.Sessions, SessionCookie: c.SessionCookie,
		Network: c.Network, Origin: c.Origin, TenantID: c.TenantID,
		AdminRate: c.AdminRate, Now: c.Now, MaximumDuration: c.MaximumDuration,
	}, base: creation.base, native: native}
}

func (f clientUpdateFixture) router(t *testing.T) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	op, err := NewClientUpdateOperation(f.config)
	if err != nil {
		t.Fatal("cannot select client metadata replacement", err)
	}
	if op.Record.OperationID != "identity.oauth-server.client-update" {
		t.Fatal("update did not use the canonical catalog operation")
	}
	h, doc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{
		Network: f.config.Network, HandlerTimeout: time.Second,
		Document: identityhttp.DocumentConfig{Title: "Managed replacement", Version: "1"},
	}, []identityhttp.OperationDescriptor{op}, nil)
	if err != nil {
		t.Fatal("replacement did not compose with real router/OpenAPI", err)
	}
	if f.native.calls != 0 || len(f.base.rates.requests) != 0 {
		t.Fatal("construction performed native or rate IO")
	}
	return h, doc
}

func (f clientUpdateFixture) body() string {
	body, _ := json.Marshal(map[string]any{
		"clientID": clientReadFixtureID, "version": 7, "public": f.native.result.Client.Public,
		"redirects": f.native.result.Client.Redirects, "scopes": f.native.result.Client.Scopes,
		"postLogoutRedirects": f.native.result.Client.PostLogoutRedirects,
	})
	return string(body)
}

func (f clientUpdateFixture) request(body string) *http.Request {
	r := f.base.request(body)
	r.URL.Path, r.RequestURI = clientUpdateFixturePath, clientUpdateFixturePath
	r.Header.Set("Idempotency-Key", "original-client-update")
	return r
}

func clientUpdateResponse(t *testing.T, h http.Handler, r *http.Request, status int) (*httptest.ResponseRecorder, map[string]json.RawMessage) {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("replacement status = %d, want %d", w.Code, status)
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Location") != "" || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("replacement cached, redirected or changed session cookies")
	}
	var body map[string]json.RawMessage
	if json.Unmarshal(w.Body.Bytes(), &body) != nil {
		t.Fatal("replacement did not return JSON")
	}
	for _, private := range []string{"clientSecret", "original-client-update", "198.51.100.7", "__Host-session"} {
		if strings.Contains(w.Body.String(), private) {
			t.Fatal("replacement disclosed secret or incidental request custody")
		}
	}
	return w, body
}

func TestClientUpdateHTTPExplicitSelectionLeavesDefaultFeatureUnchanged(t *testing.T) {
	c, _, _ := featureFixture(t)
	before, err := NewFeature(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	f := newClientUpdateFixture(t, false)
	f.router(t)
	after, err := NewFeature(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	var initial, subsequent []string
	for _, op := range before.Operations() {
		initial = append(initial, op.Record.OperationID)
	}
	for _, op := range after.Operations() {
		subsequent = append(subsequent, op.Record.OperationID)
	}
	if !slices.Equal(initial, subsequent) || slices.Contains(subsequent, "identity.oauth-server.client-update") {
		t.Fatal("selecting replacement mutated or expanded the default feature")
	}
}

func TestClientUpdateHTTPPublishesClosedWireAndRequiredOriginalKey(t *testing.T) {
	f := newClientUpdateFixture(t, false)
	_, doc := f.router(t)
	var document map[string]any
	if err := json.Unmarshal(doc.JSON(), &document); err != nil {
		t.Fatal(err)
	}
	objectAt := func(names ...string) map[string]any {
		t.Helper()
		var value any = document
		for _, name := range names {
			object, ok := value.(map[string]any)
			if !ok {
				t.Fatal("wire component is not an object", name)
			}
			value = object[name]
		}
		object, ok := value.(map[string]any)
		if !ok {
			t.Fatal("missing wire object", names)
		}
		return object
	}
	operation := objectAt("paths", clientUpdateFixturePath, "post")
	input := objectAt("paths", clientUpdateFixturePath, "post", "requestBody", "content", "application/json", "schema")
	properties, ok := input["properties"].(map[string]any)
	if !ok || input["additionalProperties"] != false || len(properties) != 6 {
		t.Fatal("replacement request is not a closed six-field object")
	}
	required, ok := input["required"].([]any)
	if !ok || len(required) != 6 {
		t.Fatal("replacement permits a merge patch instead of complete input")
	}
	for _, field := range []string{"clientID", "version", "public", "redirects", "scopes", "postLogoutRedirects"} {
		if properties[field] == nil || !slices.Contains(required, any(field)) {
			t.Fatal("complete replacement field is not declared and required", field)
		}
	}
	parameters, ok := operation["parameters"].([]any)
	if !ok {
		t.Fatal("replacement has no required header parameters")
	}
	keys := 0
	for _, parameter := range parameters {
		p, ok := parameter.(map[string]any)
		if !ok {
			t.Fatal("invalid parameter object")
		}
		if p["name"] == "Idempotency-Key" {
			keys++
			if p["in"] != "header" || p["required"] != true {
				t.Fatal("catalog-keyed replacement does not require the original header")
			}
		}
	}
	if keys != 1 {
		t.Fatal("replacement must declare exactly one original key parameter")
	}
	success := objectAt("paths", clientUpdateFixturePath, "post", "responses", "200", "content", "application/json", "schema")
	output, ok := success["properties"].(map[string]any)
	if !ok || success["additionalProperties"] != false || len(output) != 2 || output["client"] == nil || output["completion"] == nil {
		t.Fatal("success wire promises a secret or an open result")
	}
}

func TestClientUpdateHTTPCompleteReplacementAndOriginalKeyedRetry(t *testing.T) {
	for _, public := range []bool{false, true} {
		for _, oidc := range []bool{false, true} {
			name := "Basic"
			if public {
				name = "public"
			}
			if oidc {
				name += " default-subject OIDC"
			}
			t.Run(name, func(t *testing.T) {
				f := newClientUpdateFixture(t, public)
				if oidc {
					f.native.result.Client.Scopes = []string{"openid"}
					f.native.result.Client.PostLogoutRedirects = []string{"https://client.example/logout"}
				}
				h, doc := f.router(t)
				before := f.base.reader.observed
				for attempt := range 2 {
					f.native.result.Completion.Replayed = attempt > 0
					r := f.request(f.body())
					clientUpdateSchema(t, doc, []string{"requestBody", "content", "application/json", "schema"}, []byte(f.body()), validate.DirectionRequest)
					w, body := clientUpdateResponse(t, h, r, http.StatusOK)
					clientUpdateSchema(t, doc, []string{"responses", strconv.Itoa(w.Code), "content", "application/json", "schema"}, w.Body.Bytes(), validate.DirectionResponse)
					var client map[string]json.RawMessage
					var completion consentDeleteCompletion
					if len(body) != 2 || json.Unmarshal(body["client"], &client) != nil || len(client) != 12 ||
						string(client["id"]) != `"`+clientReadFixtureID+`"` || string(client["version"]) != "8" ||
						json.Unmarshal(body["completion"], &completion) != nil || completion.Outcome != "committed" ||
						completion.CommandID != f.native.result.Completion.CommandID || completion.Replayed != (attempt > 0) {
						t.Fatal("replacement lost exact metadata/version or original completion")
					}
					for field, want := range map[string]any{
						"public": public, "authenticationMethod": f.native.result.Client.AuthenticationMethod,
						"redirects": f.native.result.Client.Redirects, "scopes": f.native.result.Client.Scopes,
						"postLogoutRedirects": f.native.result.Client.PostLogoutRedirects,
					} {
						raw, _ := json.Marshal(want)
						if !bytes.Equal(client[field], raw) {
							t.Fatal("replacement changed or merged native metadata", field)
						}
					}
					in := f.native.request
					m := in.Management
					csrf, csrfErr := m.CSRF.Reveal()
					key, keyErr := identity.NewIdempotencyKey([]byte("original-client-update"))
					wantKey, wantKeyErr := key.Digest([32]byte{1})
					gotKey, gotKeyErr := m.RequestKey.Digest([32]byte{1})
					if csrfErr != nil || keyErr != nil || wantKeyErr != nil || gotKeyErr != nil || csrf != f.base.csrf || wantKey != gotKey ||
						m.Owner != f.config.Owner || m.TenantID != f.config.TenantID || m.Session.Token() != f.base.browser ||
						m.Origin != string(f.config.Origin) || m.Network != "198.51.100.7" || m.ClientID != clientReadFixtureID || m.Version != 7 || m.Public != public ||
						len(m.Redirects)+len(m.PostLogoutRedirects)+len(m.Scopes) != 0 || m.DeviceAuthorization || m.SubjectRegistration != nil || m.Workload != nil ||
						!slices.Equal(in.Redirects, f.native.result.Client.Redirects) || !slices.Equal(in.Scopes, f.native.result.Client.Scopes) ||
						!slices.Equal(in.PostLogoutRedirects, f.native.result.Client.PostLogoutRedirects) || f.native.unbounded {
						t.Fatal("replacement lost original bounded custody, expected version or complete replacement")
					}
					if f.native.calls != attempt+1 || len(f.base.rates.requests) != attempt+1 || len(f.base.rates.requests[attempt].Requests) != 3 {
						t.Fatal("replacement did not freshly debit shared administrative admission")
					}
					if attempt > 0 && f.base.rates.requests[0].CommandID == f.base.rates.requests[1].CommandID {
						t.Fatal("native keyed retry reused rate attempt")
					}
					if f.base.reader.observed != before || strings.Contains(w.Body.String(), f.base.browser) || strings.Contains(w.Body.String(), f.base.csrf) {
						t.Fatal("replacement renewed or disclosed original browser custody")
					}
				}
			})
		}
	}
}

func TestClientUpdateHTTPPreservesNativeAuthorizedExistingProfiles(t *testing.T) {
	for _, profile := range []struct {
		name     string
		public   bool
		device   bool
		pairwise bool
	}{
		{name: "Basic OAuth device capability", device: true},
		{name: "public OAuth device capability", public: true, device: true},
		{name: "confidential pairwise OIDC", pairwise: true},
	} {
		t.Run(profile.name, func(t *testing.T) {
			f := newClientUpdateFixture(t, profile.public)
			f.native.result.Client.DeviceAuthorization = profile.device
			if profile.pairwise {
				registration, err := oauth.NewOIDCSubjectRegistration("pairwise", "client.example", "subjects", 1)
				if err != nil {
					t.Fatal(err)
				}
				f.native.result.Client.SubjectRegistration = &registration
				f.native.result.Client.Scopes = []string{"openid"}
			}
			if _, err := oauth.ValidateClient(f.native.result.Client); err != nil {
				t.Fatal("existing-profile fixture is not valid native client metadata", err)
			}
			h, doc := f.router(t)
			for attempt := range 2 {
				// The native result stands for its authorized immutable profile,
				// not an HTTP request to attach a capability or registration.
				f.native.result.Completion.Replayed = attempt > 0
				w, body := clientUpdateResponse(t, h, f.request(f.body()), http.StatusOK)
				clientUpdateSchema(t, doc, []string{"responses", "200", "content", "application/json", "schema"}, w.Body.Bytes(), validate.DirectionResponse)
				var client clientReadItem
				var completion consentDeleteCompletion
				if json.Unmarshal(body["client"], &client) != nil || json.Unmarshal(body["completion"], &completion) != nil ||
					client.DeviceAuthorization != profile.device || client.ID != clientReadFixtureID || client.Version != 8 ||
					client.Public != profile.public || client.AuthenticationMethod != f.native.result.Client.AuthenticationMethod ||
					completion.Outcome != "committed" || completion.Replayed != (attempt > 0) {
					t.Fatal("authorized native completion lost its retained profile or keyed result")
				}
				if profile.pairwise {
					if client.SubjectRegistration == nil || *client.SubjectRegistration != (clientReadSubject{
						SubjectType: "pairwise", SectorHost: "client.example", PolicyID: "subjects", PolicyVersion: 1,
					}) {
						t.Fatal("authorized native pairwise registration was omitted or changed")
					}
				} else if client.SubjectRegistration != nil {
					t.Fatal("OAuth metadata acquired a subject registration")
				}
				m := f.native.request.Management
				if m.DeviceAuthorization || m.SubjectRegistration != nil || m.Workload != nil || f.native.calls != attempt+1 {
					t.Fatal("safe response projection introduced a request-side profile change")
				}
			}
		})
	}
}

func TestClientUpdateHTTPForwardsValidSynchronizerToNativeAuthorization(t *testing.T) {
	f := newClientUpdateFixture(t, false)
	wrong := strings.Repeat("A", 43)
	if _, err := session.ParseCSRFToken(wrong); err != nil || wrong == f.base.csrf {
		t.Fatal("stored-mismatch case needs a distinct structurally valid synchronizer")
	}
	// This fixture supplies the native authorization denial, not an always-
	// successful mutation. Actual stored-token comparison remains native-owned.
	f.native.err = oauth.ErrAccessDenied
	f.native.result.Completion.Outcome = identity.CommitOutcomeInvalid
	h, doc := f.router(t)
	r := f.request(f.body())
	r.Header.Set("X-CSRF-Token", wrong)
	w, body := clientUpdateResponse(t, h, r, http.StatusForbidden)
	forwarded, err := f.native.request.Management.CSRF.Reveal()
	if err != nil || forwarded != wrong || f.native.calls != 1 || len(f.base.rates.requests) != 1 ||
		len(body) != 1 || string(body["error"]) != `"authorization_denied"` {
		t.Fatal("native synchronizer denial lost exact forwarding or became an acknowledged update")
	}
	clientUpdateSchema(t, doc, []string{"responses", "403", "content", "application/json", "schema"}, w.Body.Bytes(), validate.DirectionResponse)
}

func TestClientUpdateHTTPRequiresFreshOriginalBrowserCustody(t *testing.T) {
	for _, mode := range []string{"missing cookie", "inactive session", "stale password", "missing synchronizer", "malformed synchronizer", "missing key", "duplicate key", "foreign origin"} {
		t.Run(mode, func(t *testing.T) {
			f := newClientUpdateFixture(t, false)
			h, _ := f.router(t)
			r := f.request(f.body())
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
			case "malformed synchronizer":
				r.Header.Set("X-CSRF-Token", "not-a-csrf-token")
			case "missing key":
				r.Header.Del("Idempotency-Key")
				status = http.StatusBadRequest
			case "duplicate key":
				r.Header.Add("Idempotency-Key", "another-update")
				status = http.StatusBadRequest
			case "foreign origin":
				r.Header.Set("Origin", "https://foreign.example")
			}
			// The shared router may use its declared plain-text origin denial.
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != status || f.native.calls != 0 {
				t.Fatal("replacement reached native mutation without required original custody", mode, w.Code)
			}
		})
	}
}

func TestClientUpdateHTTPClosedCompleteReplacementWire(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(map[string]any)
	}{
		{"missing ID", func(b map[string]any) { delete(b, "clientID") }},
		{"missing version", func(b map[string]any) { delete(b, "version") }},
		{"missing redirects", func(b map[string]any) { delete(b, "redirects") }},
		{"missing scopes", func(b map[string]any) { delete(b, "scopes") }},
		{"missing logout", func(b map[string]any) { delete(b, "postLogoutRedirects") }},
		{"missing class", func(b map[string]any) { delete(b, "public") }},
		{"null redirects", func(b map[string]any) { b["redirects"] = nil }},
		{"empty redirects", func(b map[string]any) { b["redirects"] = []string{} }},
		{"null scopes", func(b map[string]any) { b["scopes"] = nil }},
		{"empty scopes", func(b map[string]any) { b["scopes"] = []string{} }},
		{"null logout", func(b map[string]any) { b["postLogoutRedirects"] = nil }},
		{"zero version", func(b map[string]any) { b["version"] = 0 }},
		{"fractional version", func(b map[string]any) { b["version"] = 7.5 }},
		{"static ID", func(b map[string]any) { b["clientID"] = "static-client" }},
		{"owner override", func(b map[string]any) { b["owner"] = map[string]any{"platformID": "other"} }},
		{"tenant override", func(b map[string]any) { b["tenantID"] = "other" }},
		{"secret edit", func(b map[string]any) { b["clientSecret"] = "not-a-secret" }},
		{"subject edit", func(b map[string]any) { b["subjectRegistration"] = map[string]any{} }},
		{"device edit", func(b map[string]any) { b["deviceAuthorization"] = true }},
		{"workload edit", func(b map[string]any) { b["workload"] = map[string]any{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newClientUpdateFixture(t, false)
			h, _ := f.router(t)
			var body map[string]any
			if err := json.Unmarshal([]byte(f.body()), &body); err != nil {
				t.Fatal(err)
			}
			tc.edit(body)
			wire, _ := json.Marshal(body)
			_, out := clientUpdateResponse(t, h, f.request(string(wire)), http.StatusBadRequest)
			if f.native.calls != 0 || len(out) != 1 || string(out["error"]) != `"invalid_request"` {
				t.Fatal("incomplete replacement or unsupported edit reached native owner")
			}
		})
	}
}

func TestClientUpdateHTTPNativeCompletionAndPolicyDenialStayRedacted(t *testing.T) {
	for _, tc := range []struct {
		name    string
		err     error
		outcome identity.CommitOutcome
		status  int
		code    string
	}{
		{"denied including unselected OIDC", oauth.ErrAccessDenied, identity.CommitOutcomeInvalid, 403, "authorization_denied"},
		{"invalid scope", oauth.ErrInvalidScope, identity.CommitOutcomeInvalid, 400, "invalid_scope"},
		{"unavailable", oauth.ErrUnavailable, identity.CommitOutcomeInvalid, 503, "temporarily_unavailable"},
		{"unknown", oauth.ErrUnavailable, identity.CommitOutcomeUnknown, 503, "unknown_completion"},
		{"in progress", nil, identity.CommitOutcomeInProgress, 409, "in_progress"},
		{"conflict", oauth.ErrClientConflict, identity.CommitOutcomeConflict, 409, "conflict"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newClientUpdateFixture(t, true)
			f.native.result.Client.Scopes = []string{"openid"}
			f.native.err, f.native.result.Completion.Outcome = tc.err, tc.outcome
			h, doc := f.router(t)
			w, body := clientUpdateResponse(t, h, f.request(f.body()), tc.status)
			if len(body) != 1 || string(body["error"]) != `"`+tc.code+`"` || f.native.calls != 1 {
				t.Fatal("native denial or uncertain completion became an acknowledged replacement")
			}
			clientUpdateSchema(t, doc, []string{"responses", strconv.Itoa(w.Code), "content", "application/json", "schema"}, w.Body.Bytes(), validate.DirectionResponse)
		})
	}
}

func TestClientUpdateHTTPRejectsMismatchedCommittedProjection(t *testing.T) {
	for _, mismatch := range []string{"id", "version", "class", "redirects", "scopes", "logout", "workload"} {
		t.Run(mismatch, func(t *testing.T) {
			f := newClientUpdateFixture(t, false)
			body := f.body()
			switch mismatch {
			case "id":
				f.native.result.Client.ID = "managed.AAAAAAAAAAAAAAAAAAAAAg"
			case "version":
				f.native.result.Client.Version = 7
			case "class":
				f.native.result.Client.Public = true
				f.native.result.Client.AuthenticationMethod = "none"
			case "redirects":
				f.native.result.Client.Redirects = []string{"https://client.example/old"}
			case "scopes":
				f.native.result.Client.Scopes = []string{"identity:write"}
			case "logout":
				f.native.result.Client.PostLogoutRedirects = []string{"https://client.example/old-logout"}
			case "workload":
				workload, err := oauth.NewWorkload("tenant", "machine", time.Minute)
				if err != nil {
					t.Fatal(err)
				}
				f.native.result.Client.Workload = workload
			}
			h, _ := f.router(t)
			_, out := clientUpdateResponse(t, h, f.request(body), http.StatusServiceUnavailable)
			if len(out) != 1 || string(out["error"]) != `"unknown_completion"` {
				t.Fatal("mismatched committed metadata became acknowledged replacement")
			}
		})
	}
}

func TestClientUpdateHTTPConstructorRejectsMissingBorrowedAuthority(t *testing.T) {
	for _, missing := range []string{"native", "typed nil native", "sessions", "rate", "clock", "duration", "owner", "tenant"} {
		t.Run(missing, func(t *testing.T) {
			f := newClientUpdateFixture(t, false)
			switch missing {
			case "native":
				f.config.Native = nil
			case "typed nil native":
				f.config.Native = (*clientUpdateOwner)(nil)
			case "sessions":
				f.config.Sessions = nil
			case "rate":
				f.config.AdminRate = nil
			case "clock":
				f.config.Now = nil
			case "duration":
				f.config.MaximumDuration = 0
			case "owner":
				f.config.Owner = oauth.Owner{}
			case "tenant":
				f.config.TenantID = "other"
			}
			op, err := NewClientUpdateOperation(f.config)
			if err == nil || !reflect.DeepEqual(op, identityhttp.OperationDescriptor{}) || f.native.calls != 0 {
				t.Fatal("constructor admitted missing authority or returned partial operation", missing)
			}
		})
	}
}

func clientUpdateSchema(t *testing.T, document identityhttp.OpenAPIDocument, fields []string, body []byte, direction validate.InstanceDirection) {
	t.Helper()
	parsed, err := openapi.ParseJSON(t.Context(), bytes.NewReader(document.JSON()), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	schema := parsed.Raw()
	for _, name := range append([]string{"paths", clientUpdateFixturePath, "post"}, fields...) {
		var found bool
		schema, found = schema.Lookup(name)
		if !found {
			t.Fatal("replacement payload has no declared schema", name)
		}
	}
	instance, err := parse.JSON(t.Context(), bytes.NewReader(body), parse.DefaultLimits())
	if err != nil {
		t.Fatal("replacement payload is not JSON")
	}
	report, err := validate.SchemaInstance(t.Context(), parsed, schema, instance, validate.InstanceOptions{Direction: direction})
	if err != nil || !report.Valid() {
		t.Fatal("replacement payload differs from exported OpenAPI")
	}
}
