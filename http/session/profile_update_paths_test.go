package sessionhttp_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

type profileUpdateScripted struct {
	calls  int
	input  session.ProfileUpdateRequest
	result func(session.ProfileUpdateRequest) (identity.ProfileUpdateResult, error)
}

func (n *profileUpdateScripted) ProfileUpdate(_ context.Context, input session.ProfileUpdateRequest) (identity.ProfileUpdateResult, error) {
	n.calls++
	n.input = input
	return n.result(input)
}

func profileUpdateCommitted(input session.ProfileUpdateRequest) (identity.ProfileUpdateResult, error) {
	return identity.ProfileUpdateResult{CommandID: input.CommandID, CommitOutcome: identity.CommitOutcomeCommitted,
		User:                identity.UserProfile{ID: "user-a", TenantID: input.TenantID, Name: input.Name, Version: input.ExpectedVersion + 1},
		InvalidationVersion: input.ExpectedVersion + 1}, nil
}

func profileUpdatePathsHandler(t *testing.T, native *profileUpdateScripted) (*fixture, http.Handler) {
	t.Helper()
	f := newFixture(t, session.CredentialCookie)
	feature, err := sessionhttp.NewProfileUpdateFeature(sessionhttp.ProfileUpdateConfig{
		Network: f.config.Network, TrustedOrigins: []identityhttp.Origin{"https://tenant.example"},
		Sessions: f.config.Sessions, Native: native, Rate: f.config.Rate,
		Cookie: f.config.Cookie, Now: f.config.Now, MaximumDuration: f.config.MaximumDuration,
	})
	if err != nil {
		t.Fatal(err)
	}
	return f, feature.Operations()[0].Handler
}

func profileUpdatePathsRequest(t testing.TB, f *fixture, body string) *http.Request {
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/profile/update", strings.NewReader(body))
	baseline := request(f, true)
	r.Host, r.RemoteAddr, r.TLS = baseline.Host, baseline.RemoteAddr, baseline.TLS
	r.Header = baseline.Header.Clone()
	r.Header.Set("Origin", "https://tenant.example")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", strings.Repeat("A", 43))
	r.Header.Set("Idempotency-Key", adminStatusCommand)
	return r
}

// Every malformed route, envelope or body is refused with its exact status
// and code before the session read and the native mutation.
func TestProfileUpdateRefusesMalformedRequestsBeforeNative(t *testing.T) {
	base := `{"expectedVersion":"2","name":"Updated"}`
	for _, tc := range []struct {
		name   string
		body   string
		mutate func(*http.Request)
		status int
		code   string
		allow  string
	}{
		{"other path", base, func(r *http.Request) { r.URL.Path = "/v1/profile/updates" }, 404, "not_found", ""},
		{"other method", base, func(r *http.Request) { r.Method = http.MethodPut }, 405, "method_not_allowed", "POST"},
		{"query", base, func(r *http.Request) { r.URL.RawQuery = "a=b" }, 400, "invalid_request", ""},
		{"missing idempotency key", base, func(r *http.Request) { r.Header.Del("Idempotency-Key") }, 400, "invalid_request", ""},
		{"idempotency key not a command", base, func(r *http.Request) { r.Header.Set("Idempotency-Key", "not-a-command") }, 400, "invalid_request", ""},
		{"foreign origin", base, func(r *http.Request) { r.Header.Set("Origin", "https://foreign.example") }, 403, "denied", ""},
		{"missing synchronizer", base, func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 403, "denied", ""},
		{"unknown field", `{"expectedVersion":"2","role":"admin"}`, nil, 400, "invalid_request", ""},
		{"zero version", `{"expectedVersion":"0"}`, nil, 400, "invalid_request", ""},
		{"missing version", `{"name":"Updated"}`, nil, 400, "invalid_request", ""},
		{"maximum version", `{"expectedVersion":"18446744073709551615"}`, nil, 400, "invalid_request", ""},
		{"non-string name", `{"expectedVersion":"2","name":7}`, nil, 400, "invalid_request", ""},
		{"non-string image", `{"expectedVersion":"2","image":7}`, nil, 400, "invalid_request", ""},
		{"null fields", `{"expectedVersion":"2","additionalFields":null}`, nil, 400, "invalid_request", ""},
		{"fields not a list", `{"expectedVersion":"2","additionalFields":{}}`, nil, 400, "invalid_request", ""},
		{"too many fields", `{"expectedVersion":"2","additionalFields":[` + strings.TrimSuffix(strings.Repeat(`{"name":"a","kind":"bool","value":true},`, 65), ",") + `]}`, nil, 400, "invalid_request", ""},
		{"field extra key", `{"expectedVersion":"2","additionalFields":[{"name":"a","kind":"bool","value":true,"x":1}]}`, nil, 400, "invalid_request", ""},
		{"field null value", `{"expectedVersion":"2","additionalFields":[{"name":"a","kind":"bool","value":null}]}`, nil, 400, "invalid_request", ""},
		{"field unknown kind", `{"expectedVersion":"2","additionalFields":[{"name":"a","kind":"float","value":"1"}]}`, nil, 400, "invalid_request", ""},
		{"int64 not canonical", `{"expectedVersion":"2","additionalFields":[{"name":"a","kind":"int64","value":"007"}]}`, nil, 400, "invalid_request", ""},
		{"int64 as number", `{"expectedVersion":"2","additionalFields":[{"name":"a","kind":"int64","value":7}]}`, nil, 400, "invalid_request", ""},
		{"time not RFC3339", `{"expectedVersion":"2","additionalFields":[{"name":"a","kind":"time","value":"yesterday"}]}`, nil, 400, "invalid_request", ""},
		{"string list too long", `{"expectedVersion":"2","additionalFields":[{"name":"a","kind":"string-list","value":[` + strings.TrimSuffix(strings.Repeat(`"x",`, 65), ",") + `]}]}`, nil, 400, "invalid_request", ""},
		{"bool as string", `{"expectedVersion":"2","additionalFields":[{"name":"a","kind":"bool","value":"true"}]}`, nil, 400, "invalid_request", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			native := &profileUpdateScripted{result: profileUpdateCommitted}
			f, h := profileUpdatePathsHandler(t, native)
			r := profileUpdatePathsRequest(t, f, tc.body)
			if tc.mutate != nil {
				tc.mutate(r)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || w.Body.String() != `{"error":"`+tc.code+`"}` && w.Body.String() != `{"error":"`+tc.code+`"}`+"\n" || w.Header().Get("Allow") != tc.allow || native.calls != 0 {
				t.Fatalf("status=%d allow=%q calls=%d body=%s", w.Code, w.Header().Get("Allow"), native.calls, w.Body.String())
			}
		})
	}
}

// Each additional field kind decodes to its exact typed update.
func TestProfileUpdateDecodesEveryAdditionalFieldKind(t *testing.T) {
	native := &profileUpdateScripted{result: profileUpdateCommitted}
	f, h := profileUpdatePathsHandler(t, native)
	body := `{"expectedVersion":"2","image":"https://img.example/a.png","additionalFields":[` +
		`{"name":"nick","kind":"string","value":"Ann"},` +
		`{"name":"opt_in","kind":"bool","value":true},` +
		`{"name":"shoe","kind":"int64","value":"-42"},` +
		`{"name":"born","kind":"time","value":"2000-01-02T03:04:05.5+02:00"},` +
		`{"name":"tags","kind":"string-list","value":["a","b"]}]}`
	w := httptest.NewRecorder()
	h.ServeHTTP(w, profileUpdatePathsRequest(t, f, body))
	if w.Code != http.StatusOK || native.calls != 1 {
		t.Fatal("well-formed typed fields were refused", w.Code, w.Body.String())
	}
	str := identity.AttributeString
	want := []identity.AttributeUpdate{
		{Name: "nick", Value: identity.AttributeValue{Kind: str, Scalar: identity.AttributeScalar{Kind: str, String: "Ann"}}},
		{Name: "opt_in", Value: identity.AttributeValue{Kind: identity.AttributeBool, Scalar: identity.AttributeScalar{Kind: identity.AttributeBool, Bool: true}}},
		{Name: "shoe", Value: identity.AttributeValue{Kind: identity.AttributeInt64, Scalar: identity.AttributeScalar{Kind: identity.AttributeInt64, Int64: -42}}},
		{Name: "born", Value: identity.AttributeValue{Kind: identity.AttributeTime, Scalar: identity.AttributeScalar{Kind: identity.AttributeTime, Time: time.Date(2000, 1, 2, 1, 4, 5, 500000000, time.UTC)}}},
		{Name: "tags", Value: identity.AttributeValue{Kind: identity.AttributeStringList, List: []identity.AttributeScalar{{Kind: str, String: "a"}, {Kind: str, String: "b"}}}},
	}
	if native.input.Image != "https://img.example/a.png" || !reflect.DeepEqual(native.input.AdditionalFields, want) {
		t.Fatalf("typed fields decoded as %+v", native.input.AdditionalFields)
	}
}

// A native refusal keeps its category, and a result that does not prove the
// original command committed at the next version is an unknown outcome.
func TestProfileUpdateMapsNativeOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		result func(session.ProfileUpdateRequest) (identity.ProfileUpdateResult, error)
		status int
		code   string
	}{
		{"forbidden", func(session.ProfileUpdateRequest) (identity.ProfileUpdateResult, error) {
			return identity.ProfileUpdateResult{}, identity.ForbiddenError{}
		}, 403, "denied"},
		{"csrf denied", func(session.ProfileUpdateRequest) (identity.ProfileUpdateResult, error) {
			return identity.ProfileUpdateResult{}, session.ErrCSRFDenied
		}, 403, "denied"},
		{"conflict", func(session.ProfileUpdateRequest) (identity.ProfileUpdateResult, error) {
			return identity.ProfileUpdateResult{}, identity.ConflictError{}
		}, 409, "conflict"},
		{"unknown commit", func(session.ProfileUpdateRequest) (identity.ProfileUpdateResult, error) {
			return identity.ProfileUpdateResult{}, identity.UnknownCommitError{CommandID: adminStatusCommand}
		}, 503, "outcome_unknown"},
		{"other command", func(in session.ProfileUpdateRequest) (identity.ProfileUpdateResult, error) {
			out, err := profileUpdateCommitted(in)
			out.CommandID = "AAAAAAAAAAAAAAAAAAAAAA"
			return out, err
		}, 503, "outcome_unknown"},
		{"not committed", func(in session.ProfileUpdateRequest) (identity.ProfileUpdateResult, error) {
			out, err := profileUpdateCommitted(in)
			out.CommitOutcome = identity.CommitOutcomeNotCommitted
			return out, err
		}, 503, "outcome_unknown"},
		{"skipped version", func(in session.ProfileUpdateRequest) (identity.ProfileUpdateResult, error) {
			out, err := profileUpdateCommitted(in)
			out.InvalidationVersion++
			return out, err
		}, 503, "outcome_unknown"},
		{"foreign user", func(in session.ProfileUpdateRequest) (identity.ProfileUpdateResult, error) {
			out, err := profileUpdateCommitted(in)
			out.User.ID = "user-b"
			return out, err
		}, 503, "outcome_unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			native := &profileUpdateScripted{result: tc.result}
			f, h := profileUpdatePathsHandler(t, native)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, profileUpdatePathsRequest(t, f, `{"expectedVersion":"2","name":"Updated"}`))
			if w.Code != tc.status || strings.TrimSuffix(w.Body.String(), "\n") != `{"error":"`+tc.code+`"}` || native.calls != 1 || len(w.Header().Values("Set-Cookie")) != 0 {
				t.Fatalf("status=%d calls=%d body=%s", w.Code, native.calls, w.Body.String())
			}
		})
	}
}

// Construction refuses every missing dependency and out-of-range bound
// without I/O, and propagates an invalid cookie or network configuration.
func TestProfileUpdateFeatureRefusesIncompleteConfiguration(t *testing.T) {
	f := newFixture(t, session.CredentialCookie)
	valid := sessionhttp.ProfileUpdateConfig{
		Network: f.config.Network, TrustedOrigins: []identityhttp.Origin{"https://tenant.example"},
		Sessions: f.config.Sessions, Native: &profileUpdateScripted{result: profileUpdateCommitted}, Rate: f.config.Rate,
		Cookie: f.config.Cookie, Now: f.config.Now, MaximumDuration: f.config.MaximumDuration,
	}
	if _, err := sessionhttp.NewProfileUpdateFeature(valid); err != nil {
		t.Fatal("valid configuration refused", err)
	}
	for _, tc := range []struct {
		name    string
		mutate  func(*sessionhttp.ProfileUpdateConfig)
		invalid bool
	}{
		{"no sessions", func(c *sessionhttp.ProfileUpdateConfig) { c.Sessions = nil }, true},
		{"no native", func(c *sessionhttp.ProfileUpdateConfig) { c.Native = nil }, true},
		{"no rate", func(c *sessionhttp.ProfileUpdateConfig) { c.Rate = nil }, true},
		{"no clock", func(c *sessionhttp.ProfileUpdateConfig) { c.Now = nil }, true},
		{"sub-millisecond duration", func(c *sessionhttp.ProfileUpdateConfig) { c.MaximumDuration = time.Microsecond }, true},
		{"over 30s duration", func(c *sessionhttp.ProfileUpdateConfig) { c.MaximumDuration = 31 * time.Second }, true},
		{"zero cookie", func(c *sessionhttp.ProfileUpdateConfig) { c.Cookie = session.CookiePolicy{} }, false},
		{"zero network", func(c *sessionhttp.ProfileUpdateConfig) { c.Network = identityhttp.NetworkConfig{} }, false},
		{"no trusted origin", func(c *sessionhttp.ProfileUpdateConfig) { c.TrustedOrigins = nil }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := valid
			tc.mutate(&c)
			feature, err := sessionhttp.NewProfileUpdateFeature(c)
			if err == nil || len(feature.Operations()) != 0 || tc.invalid && !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("incomplete configuration was accepted or mis-classified", err)
			}
		})
	}
}
