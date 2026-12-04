package oauthserverhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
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

const consentUpdateFixturePath = "/v1/oauth-server/consent-update"
const consentUpdateFixtureKey = "Original-Consent-Narrowing-Request-01"
const consentUpdateFixtureBody = `{"consentID":"` + consentReadFixtureID + `","version":7,"clientID":"web-client","clientVersion":3,"resource":"https://resource.example","scopes":["identity:read","profile:read"]}`

type consentUpdateOwner struct {
	request           oauth.ConsentUpdateRequest
	result            oauth.ConsentUpdateResult
	err               error
	rates             *consentDeleteRates
	chargesBeforeCall []int
	unbounded         bool
}

func (s *consentUpdateOwner) ConsentUpdate(ctx context.Context, in oauth.ConsentUpdateRequest) (oauth.ConsentUpdateResult, error) {
	s.request = in
	s.chargesBeforeCall = append(s.chargesBeforeCall, len(s.rates.requests))
	_, bounded := ctx.Deadline()
	s.unbounded = s.unbounded || !bounded
	return s.result, s.err
}

type consentUpdateFixture struct {
	consentDeleteFixture
	config ConsentUpdateConfig
	owner  *consentUpdateOwner
}

func newConsentUpdateFixture(t *testing.T) consentUpdateFixture {
	t.Helper()
	base := newConsentDeleteFixture(t)
	owner := &consentUpdateOwner{rates: base.rates, result: oauth.ConsentUpdateResult{
		Updated: true, Completion: base.owner.result.Completion,
	}}
	c := base.config
	return consentUpdateFixture{consentDeleteFixture: base, owner: owner, config: ConsentUpdateConfig{
		Native: owner, Sessions: c.Sessions, SessionCookie: c.SessionCookie, Network: c.Network,
		Origin: c.Origin, TenantID: c.TenantID, Rate: c.Rate, Now: c.Now, MaximumDuration: c.MaximumDuration,
	}}
}

func (f consentUpdateFixture) router(t *testing.T) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	op, err := NewConsentUpdateOperation(f.config)
	if err != nil {
		t.Fatal("cannot select own-consent narrowing", err)
	}
	h, document, err := identityhttp.NewRouter(identityhttp.TransportPolicy{
		Network: f.config.Network, HandlerTimeout: f.config.MaximumDuration,
		Document: identityhttp.DocumentConfig{Title: "Own consent narrowing", Version: "1"},
	}, []identityhttp.OperationDescriptor{op}, nil)
	if err != nil {
		t.Fatal("own-consent narrowing did not compose with the real router and OpenAPI", err)
	}
	if len(f.rates.requests) != 0 || len(f.owner.chargesBeforeCall) != 0 {
		t.Fatal("narrowing construction performed rate or native IO")
	}
	return h, document
}

func (f consentUpdateFixture) request(body string) *http.Request {
	r := f.consentDeleteFixture.request(body)
	r.URL.Path = consentUpdateFixturePath
	r.RequestURI = consentUpdateFixturePath
	r.Header.Set("Idempotency-Key", consentUpdateFixtureKey)
	return r
}

func consentUpdateSchema(t *testing.T, document identityhttp.OpenAPIDocument, fields []string, body []byte, direction validate.InstanceDirection) {
	t.Helper()
	parsed, err := openapi.ParseJSON(t.Context(), bytes.NewReader(document.JSON()), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	schema := parsed.Raw()
	for _, name := range append([]string{"paths", consentUpdateFixturePath, "post"}, fields...) {
		var found bool
		schema, found = schema.Lookup(name)
		if !found {
			t.Fatal("actual narrowing payload has no exported schema", name)
		}
	}
	instance, err := parse.JSON(t.Context(), bytes.NewReader(body), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	report, err := validate.SchemaInstance(t.Context(), parsed, schema, instance, validate.InstanceOptions{Direction: direction})
	if err != nil || !report.Valid() {
		t.Fatal("actual narrowing payload differs from the exported OpenAPI", err)
	}
}

func consentUpdateResponseSchema(t *testing.T, document identityhttp.OpenAPIDocument, w *httptest.ResponseRecorder) {
	t.Helper()
	consentUpdateSchema(t, document, []string{"responses", strconv.Itoa(w.Code), "content", "application/json", "schema"}, w.Body.Bytes(), validate.DirectionResponse)
}

func TestConsentUpdateHTTPPreservesOriginalNarrowingAndRetryCompletion(t *testing.T) {
	f := newConsentUpdateFixture(t)
	h, document := f.router(t)
	before := f.reader.observed
	originalKey, err := identity.NewIdempotencyKey([]byte(consentUpdateFixtureKey))
	if err != nil {
		t.Fatal(err)
	}
	wantKeyDigest, err := originalKey.Digest([32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	for attempt, replayed := range []bool{false, true} {
		f.owner.result.Completion.Replayed = replayed
		r := f.request(consentUpdateFixtureBody)
		w := consentDeleteResponse(t, h, r, http.StatusOK, map[string]any{
			"updated": true, "completion": map[string]any{
				"outcome": "committed", "commandID": string(f.owner.result.Completion.CommandID), "replayed": replayed,
			},
		})
		input := f.owner.request.Consent.Input()
		csrf, csrfErr := input.CSRF.Reveal()
		gotKeyDigest, keyErr := f.owner.request.RequestKey.Digest([32]byte{1})
		if csrfErr != nil || csrf != f.csrf || f.owner.unbounded || keyErr != nil || gotKeyDigest != wantKeyDigest ||
			input.Operation != oauth.ConsentNarrow || input.TenantID != f.config.TenantID || input.Session.Token() != f.browser ||
			input.ID != consentReadFixtureID || input.Version != 7 || input.Origin != string(f.config.Origin) || input.Network != "198.51.100.7" ||
			input.Limit != 0 || input.Cursor.String() != "" || f.owner.request.ClientID != "web-client" || f.owner.request.ClientVersion != 3 ||
			f.owner.request.Resource != "https://resource.example" || !reflect.DeepEqual(f.owner.request.Scopes, []string{"identity:read", "profile:read"}) {
			t.Fatal("narrowing lost the bounded original session, selector, synchronizer, origin, preconditions, scopes or exact request key")
		}
		wantCharges := 2 * (attempt + 1)
		if len(f.owner.chargesBeforeCall) != attempt+1 || f.owner.chargesBeforeCall[attempt] != wantCharges || len(f.rates.requests) != wantCharges {
			t.Fatal("narrowing did not admit both shared buckets before the native mutation on each delivery")
		}
		debits := f.rates.requests[2*attempt : wantCharges]
		for _, debit := range debits {
			if len(debit.Requests) != 1 || debit.CommandID == "" {
				t.Fatal("narrowing did not use separate single-bucket IP and subject debits")
			}
		}
		if debits[0].CommandID == debits[1].CommandID || debits[0].Requests[0].Key == debits[1].Requests[0].Key {
			t.Fatal("narrowing conflated its IP attempt and original subject-command admission")
		}
		if attempt > 0 {
			if debits[0].CommandID == f.rates.requests[0].CommandID || debits[1].CommandID != f.rates.requests[1].CommandID ||
				debits[0].Requests[0].Key != f.rates.requests[0].Requests[0].Key || debits[1].Requests[0].Key != f.rates.requests[1].Requests[0].Key {
				t.Fatal("retry did not retain the original subject-command debit while charging a fresh IP attempt")
			}
		}
		if f.reader.observed != before {
			t.Fatal("narrowing renewed or changed the original session")
		}
		consentUpdateResponseSchema(t, document, w)
	}
	consentUpdateSchema(t, document, []string{"requestBody", "content", "application/json", "schema"}, []byte(consentUpdateFixtureBody), validate.DirectionRequest)
}

func TestConsentUpdateHTTPRequiresOriginalKeyAndEveryPrecondition(t *testing.T) {
	for _, missing := range []string{"Idempotency-Key", "consentID", "version", "clientID", "clientVersion", "resource", "scopes"} {
		t.Run(missing, func(t *testing.T) {
			f := newConsentUpdateFixture(t)
			h, document := f.router(t)
			var fields map[string]json.RawMessage
			if err := json.Unmarshal([]byte(consentUpdateFixtureBody), &fields); err != nil {
				t.Fatal(err)
			}
			delete(fields, missing)
			body, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			r := f.request(string(body))
			if missing == "Idempotency-Key" {
				r.Header.Del(missing)
			}
			w := consentDeleteResponse(t, h, r, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
			if len(f.owner.chargesBeforeCall) != 0 {
				t.Fatal("narrowing inferred a missing request key or immutable precondition")
			}
			consentUpdateResponseSchema(t, document, w)
		})
	}
}

func TestConsentUpdateHTTPRequiresCurrentFreshSessionAndSynchronizer(t *testing.T) {
	for _, state := range []string{"missing session", "inactive session", "stale password proof", "missing synchronizer"} {
		t.Run(state, func(t *testing.T) {
			f := newConsentUpdateFixture(t)
			h, document := f.router(t)
			r := f.request(consentUpdateFixtureBody)
			switch state {
			case "missing session":
				r.Header.Del("Cookie")
			case "inactive session":
				f.reader.observed.Active = false
			case "stale password proof":
				bindings, err := f.reader.observed.Session.Bindings()
				if err != nil {
					t.Fatal(err)
				}
				bindings.Authentication.Proof.IssuedAt = f.config.Now().Add(-16 * time.Minute)
				bindings.Authentication.Proof.ExpiresAt = f.config.Now().Add(-14 * time.Minute)
				f.reader.observed.Session, err = session.NewSession(bindings)
				if err != nil {
					t.Fatal(err)
				}
			case "missing synchronizer":
				r.Header.Del("X-CSRF-Token")
			}
			w := consentDeleteResponse(t, h, r, http.StatusForbidden, map[string]any{"error": "authorization_denied"})
			if len(f.owner.chargesBeforeCall) != 0 {
				t.Fatal("narrowing reached the native mutation without current fresh password-session custody and synchronizer")
			}
			consentUpdateResponseSchema(t, document, w)
		})
	}
}

func TestConsentUpdateHTTPNativeFailuresDiscloseNoCompletionMetadata(t *testing.T) {
	for _, tc := range []struct {
		name    string
		outcome identity.CommitOutcome
		err     error
		status  int
		code    string
	}{
		{"changed narrowing intent", identity.CommitOutcomeConflict, oauth.ErrConsentConflict, http.StatusConflict, "conflict"},
		{"unknown completion", identity.CommitOutcomeUnknown, oauth.ErrUnavailable, http.StatusServiceUnavailable, "unknown_completion"},
		{"current native authority denied", identity.CommitOutcomeInvalid, oauth.ErrAccessDenied, http.StatusForbidden, "authorization_denied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newConsentUpdateFixture(t)
			f.owner.result.Updated = false
			f.owner.result.Completion.Outcome = tc.outcome
			f.owner.result.Completion.Replayed = true
			f.owner.err = tc.err
			h, document := f.router(t)
			w := consentDeleteResponse(t, h, f.request(consentUpdateFixtureBody), tc.status, map[string]any{"error": tc.code})
			if len(f.owner.chargesBeforeCall) != 1 || f.owner.chargesBeforeCall[0] != 2 || f.owner.unbounded {
				t.Fatal("native failure bypassed bounded shared admission")
			}
			consentUpdateResponseSchema(t, document, w)
		})
	}
}
