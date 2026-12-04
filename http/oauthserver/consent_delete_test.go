package oauthserverhttp

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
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
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

const consentDeleteFixturePath = "/v1/oauth-server/consent-delete"
const consentDeleteFixtureBody = `{"consentID":"` + consentReadFixtureID + `","version":7}`

// Only the native mutation and atomic rate-storage ports are substituted.
// Native persistence, authorization and durable replay need their own proof.
type consentDeleteRates struct {
	ratelimit.StrictBackend
	requests []ratelimit.AtomicBatchRequest
}

func (*consentDeleteRates) Name() string { return "consent-delete-transport" }

func (s *consentDeleteRates) AdmitAtomicStrict(_ context.Context, in ratelimit.AtomicBatchRequest) (ratelimit.AtomicBatchDecision, error) {
	s.requests = append(s.requests, in)
	out := ratelimit.AtomicBatchDecision{CommandID: in.CommandID, Allowed: true}
	for _, request := range in.Requests {
		out.Decisions = append(out.Decisions, ratelimit.Decision{
			Allowed: true, Remaining: request.Policy.Limit() - request.Cost,
			Limit: request.Policy.Limit(), Reset: request.Now.Add(request.Policy.Period()), Reason: ratelimit.ReasonAllowed,
		})
	}
	return out, nil
}

type consentDeleteOwner struct {
	request           oauth.ConsentDeleteRequest
	result            oauth.ConsentDeleteResult
	rates             *consentDeleteRates
	chargesBeforeCall []int
	unbounded         bool
}

func (s *consentDeleteOwner) ConsentDelete(ctx context.Context, in oauth.ConsentDeleteRequest) (oauth.ConsentDeleteResult, error) {
	s.request = in
	s.chargesBeforeCall = append(s.chargesBeforeCall, len(s.rates.requests))
	_, bounded := ctx.Deadline()
	s.unbounded = s.unbounded || !bounded
	return s.result, nil
}

type consentDeleteFixture struct {
	config  ConsentDeleteConfig
	owner   *consentDeleteOwner
	reader  *humanSessionReader
	rates   *consentDeleteRates
	browser string
	csrf    string
}

func newConsentDeleteFixture(t *testing.T) consentDeleteFixture {
	t.Helper()
	c, human, store, reader, browser, csrf := humanAuthorizationFixture(t)
	key, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.NewSessionService(reader, session.ServiceConfig{
		Profile: session.StorageStatefulOpaque, Audience: "identity-service", Clock: store.clock,
		MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key},
	})
	if err != nil {
		t.Fatal(err)
	}
	rates := new(consentDeleteRates)
	rate, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{
		Shared: rates, Namespace: "consent-delete-transport", Key: [32]byte{1}, Now: c.Now, MaximumDuration: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rate.Close() })
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	owner := &consentDeleteOwner{rates: rates, result: oauth.ConsentDeleteResult{
		Deleted: true, Completion: oauth.Completion{Outcome: identity.CommitOutcomeCommitted, CommandID: commandID},
	}}
	return consentDeleteFixture{config: ConsentDeleteConfig{
		Native: owner, Sessions: sessions, SessionCookie: human.SessionCookie, Network: c.Network,
		Origin: "https://issuer.example", TenantID: "tenant", Rate: rate, Now: c.Now, MaximumDuration: c.MaximumDuration,
	}, owner: owner, reader: reader, rates: rates, browser: browser, csrf: csrf}
}

func (f consentDeleteFixture) router(t *testing.T) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	op, err := NewConsentDeleteOperation(f.config)
	if err != nil {
		t.Fatal("cannot select own-consent withdrawal", err)
	}
	h, document, err := identityhttp.NewRouter(identityhttp.TransportPolicy{
		Network: f.config.Network, HandlerTimeout: f.config.MaximumDuration,
		Document: identityhttp.DocumentConfig{Title: "Own consent withdrawal", Version: "1"},
	}, []identityhttp.OperationDescriptor{op}, nil)
	if err != nil {
		t.Fatal("own-consent withdrawal did not compose with the real router and OpenAPI", err)
	}
	if len(f.rates.requests) != 0 || len(f.owner.chargesBeforeCall) != 0 {
		t.Fatal("withdrawal construction performed rate or native IO")
	}
	return h, document
}

func (f consentDeleteFixture) request(body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, consentDeleteFixturePath, strings.NewReader(body))
	r.Host, r.RemoteAddr, r.TLS = "issuer.example", "198.51.100.7:1234", &tls.ConnectionState{}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", string(f.config.Origin))
	r.Header.Set("X-CSRF-Token", f.csrf)
	r.AddCookie(&http.Cookie{Name: "__Host-session", Value: f.browser})
	return r
}

func consentDeleteResponse(t *testing.T, h http.Handler, r *http.Request, status int, want map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("withdrawal status = %d, want %d", w.Code, status)
	}
	if w.Header().Get("Cache-Control") != "no-store" || len(w.Header().Values("Set-Cookie")) != 0 || w.Header().Get("Location") != "" {
		t.Fatal("withdrawal enabled caching, changed browser cookies or redirected")
	}
	if w.Header().Get("Content-Type") != "application/json" {
		t.Fatal("withdrawal did not declare its JSON representation")
	}
	var got map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal("withdrawal did not return JSON", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatal("withdrawal changed the closed native completion projection")
	}
	return w
}

func consentDeleteSchema(t *testing.T, document identityhttp.OpenAPIDocument, fields []string, body []byte, direction validate.InstanceDirection) {
	t.Helper()
	parsed, err := openapi.ParseJSON(t.Context(), bytes.NewReader(document.JSON()), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	schema := parsed.Raw()
	for _, name := range append([]string{"paths", consentDeleteFixturePath, "post"}, fields...) {
		var found bool
		schema, found = schema.Lookup(name)
		if !found {
			t.Fatal("actual withdrawal payload has no exported schema", name)
		}
	}
	instance, err := parse.JSON(t.Context(), bytes.NewReader(body), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	report, err := validate.SchemaInstance(t.Context(), parsed, schema, instance, validate.InstanceOptions{Direction: direction})
	if err != nil || !report.Valid() {
		t.Fatal("actual withdrawal payload differs from the exported OpenAPI", err)
	}
}

func consentDeleteResponseSchema(t *testing.T, document identityhttp.OpenAPIDocument, w *httptest.ResponseRecorder) {
	t.Helper()
	consentDeleteSchema(t, document, []string{"responses", strconv.Itoa(w.Code), "content", "application/json", "schema"}, w.Body.Bytes(), validate.DirectionResponse)
}

func TestConsentDeleteHTTPPreservesOriginalCommandAndRepeatCompletion(t *testing.T) {
	f := newConsentDeleteFixture(t)
	h, document := f.router(t)
	before := f.reader.observed
	debitCommands := make(map[string]bool)
	for attempt, replayed := range []bool{false, true} {
		f.owner.result.Completion.Replayed = replayed
		r := f.request(consentDeleteFixtureBody)
		if r.Header.Get("Idempotency-Key") != "" {
			t.Fatal("withdrawal fixture introduced a request key")
		}
		w := consentDeleteResponse(t, h, r, http.StatusOK, map[string]any{
			"deleted": true, "completion": map[string]any{
				"outcome": "committed", "commandID": string(f.owner.result.Completion.CommandID), "replayed": replayed,
			},
		})
		input := f.owner.request.Consent.Input()
		csrf, err := input.CSRF.Reveal()
		if err != nil || csrf != f.csrf || f.owner.unbounded ||
			input.Operation != oauth.ConsentRemove || input.TenantID != f.config.TenantID || input.Session.Token() != f.browser ||
			input.ID != consentReadFixtureID || input.Version != 7 || input.Origin != string(f.config.Origin) || input.Network != "198.51.100.7" ||
			input.Limit != 0 || input.Cursor.String() != "" {
			t.Fatal("withdrawal lost the original bounded tenant, session, selector, synchronizer, origin or network")
		}
		wantCharges := 2 * (attempt + 1)
		if len(f.owner.chargesBeforeCall) != attempt+1 || f.owner.chargesBeforeCall[attempt] != wantCharges || len(f.rates.requests) != wantCharges {
			t.Fatal("withdrawal did not charge both shared buckets before the native mutation on each delivery")
		}
		debits := f.rates.requests[2*attempt : wantCharges]
		for _, debit := range debits {
			if len(debit.Requests) != 1 || debit.CommandID == "" || debitCommands[debit.CommandID] {
				t.Fatal("withdrawal did not retain separate fresh IP and subject admission")
			}
			debitCommands[debit.CommandID] = true
		}
		if debits[0].Requests[0].Key == debits[1].Requests[0].Key {
			t.Fatal("withdrawal did not distinguish its shared IP and authenticated-subject buckets")
		}
		if attempt > 0 {
			if debits[0].Requests[0].Key != f.rates.requests[0].Requests[0].Key || debits[1].Requests[0].Key != f.rates.requests[1].Requests[0].Key {
				t.Fatal("repeat withdrawal changed its original shared IP or authenticated-subject bucket")
			}
		}
		if f.reader.observed != before {
			t.Fatal("withdrawal renewed or changed the original session")
		}
		consentDeleteResponseSchema(t, document, w)
	}
	consentDeleteSchema(t, document, []string{"requestBody", "content", "application/json", "schema"}, []byte(consentDeleteFixtureBody), validate.DirectionRequest)
}

func TestConsentDeleteHTTPRequiresCurrentSessionAndSynchronizer(t *testing.T) {
	for _, state := range []string{"missing session", "inactive session", "missing synchronizer"} {
		t.Run(state, func(t *testing.T) {
			f := newConsentDeleteFixture(t)
			h, document := f.router(t)
			r := f.request(consentDeleteFixtureBody)
			switch state {
			case "missing session":
				r.Header.Del("Cookie")
			case "inactive session":
				f.reader.observed.Active = false
			case "missing synchronizer":
				r.Header.Del("X-CSRF-Token")
			}
			w := consentDeleteResponse(t, h, r, http.StatusForbidden, map[string]any{"error": "authorization_denied"})
			if len(f.owner.chargesBeforeCall) != 0 {
				t.Fatal("withdrawal reached native mutation without a current session and synchronizer")
			}
			consentDeleteResponseSchema(t, document, w)
		})
	}
}

func TestConsentDeleteHTTPRequiresExplicitApprovalVersion(t *testing.T) {
	f := newConsentDeleteFixture(t)
	h, document := f.router(t)
	r := f.request(`{"consentID":"` + consentReadFixtureID + `"}`)
	w := consentDeleteResponse(t, h, r, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
	if len(f.owner.chargesBeforeCall) != 0 {
		t.Fatal("withdrawal inferred an approval version instead of requiring the original explicit comparison")
	}
	consentDeleteResponseSchema(t, document, w)
}
