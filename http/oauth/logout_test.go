package oauthhttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-rate-limit/v2/memory"
)

const (
	logoutTestFinal    = "https://app.example/signed-out"
	logoutTestProvider = "https://provider.example/logout?client_id=c&state=s"
)

type logoutTestService struct {
	finals      []string
	start       LogoutStartInput
	starts      int
	completes   int
	sources     int
	startResult LogoutResult
	startErr    error
	result      LogoutResult
	resultErr   error
	sourceErr   error
}

func (s *logoutTestService) StartLogout(_ context.Context, in LogoutStartInput) (LogoutResult, error) {
	s.starts++
	s.start = in
	return s.startResult, s.startErr
}

func (s *logoutTestService) LogoutRateSource(context.Context, LogoutCompleteInput) (LogoutRateSource, error) {
	s.sources++
	// A fresh transaction per call keeps the 5-per-transaction callback
	// budget out of tests that are not about it.
	return LogoutRateSource{ProviderID: "generic", TransactionID: fmt.Sprintf("transaction-%011d", s.sources), Lifetime: 5 * time.Minute}, s.sourceErr
}

func (s *logoutTestService) CompleteLogout(context.Context, LogoutCompleteInput) (LogoutResult, error) {
	s.completes++
	return s.result, s.resultErr
}

func (s *logoutTestService) FinalRedirectAllowlist() []string { return s.finals }

func logoutTestConfig(t *testing.T, service *logoutTestService) LogoutConfig {
	t.Helper()
	store, err := memory.New(memory.Options{MaxKeys: 128, Shards: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	order := []string{}
	clock := &accessTokenResponseClock{now: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
	rate, err := identityhttp.NewAuthRateLimiter(identityhttp.AuthRateConfig{Shared: &providerAccessTokenTestRate{Store: store, order: &order}, Namespace: "logout-test", IdentifierKey: [32]byte{1}, Now: clock.Now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rate.Close() })
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	return LogoutConfig{Network: identityhttp.NetworkConfig{Limits: identityhttp.Limits{MaximumHeaderBytes: 16384, MaximumURLBytes: 8192, MaximumBodyBytes: 16384, MaximumDecodedBytes: 16384, MaximumFields: 80, MaximumDepth: 8}, MaximumForwardedHops: 1, TenantHosts: []identityhttp.TenantHost{{Host: "app.example", TenantID: "tenant-a"}}},
		Service: service, Rate: rate, Cookie: cookie, Origin: "https://app.example", FinalRedirectAllowlist: []string{logoutTestFinal}, MaximumDuration: time.Second}
}

func logoutRouter(t *testing.T, c LogoutConfig) http.Handler {
	t.Helper()
	feature, err := NewLogoutFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	h, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: c.MaximumDuration,
		Document: identityhttp.DocumentConfig{Title: "Logout", Version: "1"}}, feature.Operations(), nil)
	if err != nil {
		t.Fatal("documented logout composition", err)
	}
	return h
}

func logoutStartRequest(body string) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), "POST", "https://app.example/v1/oauth/logout-start", strings.NewReader(body))
	r.RequestURI = r.URL.RequestURI()
	r.RemoteAddr = "192.0.2.1:1234"
	r.Header.Set("Origin", "https://app.example")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", strings.Repeat("A", 43))
	r.Header.Set("Idempotency-Key", "logout-retry")
	r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("A", 43)})
	return r
}

func logoutCompleteRequest(query string) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), "GET", "https://app.example/v1/oauth/logout-complete?"+query, nil)
	r.RequestURI = r.URL.RequestURI()
	r.RemoteAddr = "192.0.2.1:1234"
	return r
}

func TestLogoutFeatureRefusesAnOwnerAllowlistItDoesNotContain(t *testing.T) {
	service := &logoutTestService{finals: []string{logoutTestFinal, "https://app.example/other"}}
	if _, err := NewLogoutFeature(logoutTestConfig(t, service)); err == nil {
		t.Fatal("transport allowlist missing an owner target was accepted")
	}
	service.finals = []string{logoutTestFinal}
	if _, err := NewLogoutFeature(logoutTestConfig(t, service)); err != nil {
		t.Fatal(err)
	}
}

func TestLogoutStartReturnsTheOwnerOutcomeAndClearsTheCookie(t *testing.T) {
	service := &logoutTestService{finals: []string{logoutTestFinal}, startResult: LogoutResult{Outcome: LogoutProviderRedirect, Redirect: logoutTestProvider}}
	h := logoutRouter(t, logoutTestConfig(t, service))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, logoutStartRequest(`{"provider":"generic","finalRedirect":"`+logoutTestFinal+`"}`))
	var out map[string]string
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil || out["outcome"] != "provider_redirect" || out["redirect"] != logoutTestProvider || len(out) != 2 {
		t.Fatal("provider redirect", w.Code, w.Body.String())
	}
	if !strings.HasPrefix(w.Header().Get("Set-Cookie"), "__Host-identity_session=;") || w.Header().Get("Location") != "" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("start delivery headers", w.Header())
	}
	in := service.start
	if in.TenantID != "tenant-a" || in.ProviderID != "generic" || in.FinalRedirect != logoutTestFinal || in.Origin != "https://app.example" || in.Session.Token() != strings.Repeat("A", 43) {
		t.Fatal("owner input", in.ProviderID, in.FinalRedirect)
	}
	service.startResult = LogoutResult{Outcome: LogoutLocalOnly}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, logoutStartRequest(`{"provider":"generic"}`))
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"outcome":"local_only"}` || service.start.FinalRedirect != "" {
		t.Fatal("local only", w.Code, w.Body.String())
	}
}

func TestLogoutStartRefusesBeforeTheOwnerAndNeverDeliversABadRedirect(t *testing.T) {
	service := &logoutTestService{finals: []string{logoutTestFinal}}
	h := logoutRouter(t, logoutTestConfig(t, service))
	for _, body := range []string{
		`{"provider":"generic","finalRedirect":"https://evil.example/signed-out"}`,
		`{"provider":"generic","finalRedirect":"` + logoutTestFinal + `/"}`,
		`{"provider":"generic","extra":true}`, `{}`, `{"provider":""}`,
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, logoutStartRequest(body))
		if w.Code != http.StatusBadRequest || service.starts != 0 || w.Header().Get("Set-Cookie") != "" {
			t.Fatal("refused start reached the owner", body, w.Code)
		}
	}
	for _, result := range []LogoutResult{
		{Outcome: LogoutProviderRedirect, Redirect: "http://provider.example/logout"},
		{Outcome: LogoutProviderRedirect, Redirect: "https://provider.example/logout#frag"},
		{Outcome: LogoutLocalOnly, Redirect: logoutTestProvider},
		{Outcome: LogoutRedirect, Redirect: logoutTestFinal},
	} {
		service.startResult = result
		w := httptest.NewRecorder()
		h.ServeHTTP(w, logoutStartRequest(`{"provider":"generic"}`))
		if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "provider.example") || w.Header().Get("Set-Cookie") != "" {
			t.Fatal("bad owner result delivered", w.Code, w.Body.String())
		}
	}
	service.startResult, service.startErr = LogoutResult{}, identity.UnknownCommitError{CommandID: "AAAAAAAAAAAAAAAAAAAAAQ"}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, logoutStartRequest(`{"provider":"generic"}`))
	if w.Code != http.StatusServiceUnavailable || strings.TrimSpace(w.Body.String()) != `{"error":"unknown","commandID":"AAAAAAAAAAAAAAAAAAAAAQ"}` {
		t.Fatal("unknown start", w.Code, w.Body.String())
	}
}

func TestLogoutCompleteRedirectsOnlyToAnAllowlistedFinalPage(t *testing.T) {
	service := &logoutTestService{finals: []string{logoutTestFinal}, result: LogoutResult{Outcome: LogoutRedirect, Redirect: logoutTestFinal}}
	h := logoutRouter(t, logoutTestConfig(t, service))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, logoutCompleteRequest("state=s"))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != logoutTestFinal || service.sources != 1 || service.completes != 1 {
		t.Fatal("completion redirect", w.Code, w.Header().Get("Location"))
	}
	// A target outside the transport allowlist is never a Location.
	service.result = LogoutResult{Outcome: LogoutRedirect, Redirect: "https://evil.example/"}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, logoutCompleteRequest("state=s"))
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Location") != "" {
		t.Fatal("unlisted completion redirect", w.Code, w.Header().Get("Location"))
	}
	for _, outcome := range []LogoutOutcome{LogoutProviderComplete, LogoutProviderError, LogoutTimeout} {
		service.result = LogoutResult{Outcome: outcome}
		w = httptest.NewRecorder()
		h.ServeHTTP(w, logoutCompleteRequest("state=s&error=x&error_description=%3Cb%3Ehello%3C%2Fb%3E"))
		if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"outcome":"`+string(outcome)+`"}` || w.Header().Get("Location") != "" {
			t.Fatal("non-redirect completion", outcome, w.Code, w.Body.String())
		}
	}
	service.result = LogoutResult{Outcome: LogoutTimeout, Redirect: logoutTestFinal}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, logoutCompleteRequest("state=s"))
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Location") != "" {
		t.Fatal("timeout with a redirect was delivered", w.Code)
	}
}

func TestLogoutCompleteRefusedSourceNeverReachesCompletion(t *testing.T) {
	service := &logoutTestService{finals: []string{logoutTestFinal}, sourceErr: identity.ForbiddenError{}}
	h := logoutRouter(t, logoutTestConfig(t, service))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, logoutCompleteRequest("state=s"))
	if w.Code != http.StatusForbidden || service.completes != 0 || w.Header().Get("Location") != "" {
		t.Fatal("refused source", w.Code, service.completes)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, logoutCompleteRequest(""))
	if w.Code != http.StatusBadRequest || service.sources != 1 {
		t.Fatal("empty query", w.Code)
	}
}

func TestLogoutCompleteAppliesTheTransactionCallbackBudget(t *testing.T) {
	service := &logoutTestService{finals: []string{logoutTestFinal}, result: LogoutResult{Outcome: LogoutProviderComplete}}
	c := logoutTestConfig(t, service)
	c.Service = &fixedLogoutSource{logoutTestService: service}
	h := logoutRouter(t, c)
	for i := range 6 {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, logoutCompleteRequest("state=s"))
		want := http.StatusOK
		if i == 5 {
			want = http.StatusTooManyRequests
		}
		if w.Code != want {
			t.Fatal("callback budget", i, w.Code)
		}
	}
	if service.completes != 5 {
		t.Fatal("rate-limited completion reached the owner", service.completes)
	}
}

type fixedLogoutSource struct{ *logoutTestService }

func (s *fixedLogoutSource) LogoutRateSource(context.Context, LogoutCompleteInput) (LogoutRateSource, error) {
	return LogoutRateSource{ProviderID: "generic", TransactionID: "AAAAAAAAAAAAAAAAAAAAAQ", Lifetime: 5 * time.Minute}, nil
}

// logoutWireSchema returns the documented JSON schema of one response.
func logoutWireSchema(t *testing.T, c LogoutConfig, operation, status string) map[string]any {
	t.Helper()
	feature, err := NewLogoutFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range feature.Operations() {
		if op.Record.OperationID != operation {
			continue
		}
		var definition struct {
			Responses map[string]struct {
				Content map[string]struct {
					Schema map[string]any `json:"schema"`
				} `json:"content"`
			} `json:"responses"`
		}
		if err := json.Unmarshal(op.Wire.Definition, &definition); err != nil {
			t.Fatal(err)
		}
		if schema := definition.Responses[status].Content["application/json"].Schema; schema != nil {
			return schema
		}
	}
	t.Fatalf("%s documents no %s JSON response", operation, status)
	return nil
}

// logoutSchemaValid checks the closed subset of JSON Schema the logout wire
// uses: objects without extra properties, const, enum, bounded strings and oneOf.
func logoutSchemaValid(schema map[string]any, value any) bool {
	if alternatives, ok := schema["oneOf"].([]any); ok {
		matched := 0
		for _, alternative := range alternatives {
			if logoutSchemaValid(alternative.(map[string]any), value) {
				matched++
			}
		}
		return matched == 1
	}
	if want, ok := schema["const"]; ok && value != want {
		return false
	}
	if allowed, ok := schema["enum"].([]any); ok && !slices.Contains(allowed, value) {
		return false
	}
	switch schema["type"] {
	case "object":
		object, ok := value.(map[string]any)
		if !ok {
			return false
		}
		properties, _ := schema["properties"].(map[string]any)
		for _, name := range schema["required"].([]any) {
			if _, present := object[name.(string)]; !present {
				return false
			}
		}
		for name, field := range object {
			property, declared := properties[name]
			if !declared || !logoutSchemaValid(property.(map[string]any), field) {
				return false
			}
		}
	case "string":
		text, ok := value.(string)
		if !ok {
			return false
		}
		if minimum, ok := schema["minLength"].(float64); ok && float64(len(text)) < minimum {
			return false
		}
		if maximum, ok := schema["maxLength"].(float64); ok && float64(len(text)) > maximum {
			return false
		}
	}
	return true
}

func TestLogoutUnknownAndConflictResponsesMatchTheWire(t *testing.T) {
	service := &logoutTestService{finals: []string{logoutTestFinal}}
	c := logoutTestConfig(t, service)
	h := logoutRouter(t, c)
	for _, tc := range []struct {
		name, operation, status string
		code                    int
		run                     func() *httptest.ResponseRecorder
		set                     func()
	}{
		{"start unknown", logoutStartOperation, "503", http.StatusServiceUnavailable, func() *httptest.ResponseRecorder {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, logoutStartRequest(`{"provider":"generic"}`))
			return w
		}, func() { service.startErr = identity.UnknownCommitError{CommandID: "AAAAAAAAAAAAAAAAAAAAAQ"} }},
		{"complete unknown", logoutCompleteOperation, "503", http.StatusServiceUnavailable, func() *httptest.ResponseRecorder {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, logoutCompleteRequest("state=s"))
			return w
		}, func() { service.resultErr = identity.UnknownCommitError{CommandID: "AAAAAAAAAAAAAAAAAAAAAg"} }},
		{"complete conflict", logoutCompleteOperation, "409", http.StatusConflict, func() *httptest.ResponseRecorder {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, logoutCompleteRequest("state=s&error=x"))
			return w
		}, func() { service.resultErr = identity.ConflictError{} }},
		{"complete unavailable", logoutCompleteOperation, "503", http.StatusServiceUnavailable, func() *httptest.ResponseRecorder {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, logoutCompleteRequest("state=s"))
			return w
		}, func() { service.resultErr = identity.UnavailableError{} }},
	} {
		tc.set()
		w := tc.run()
		var body any
		if w.Code != tc.code || json.Unmarshal(w.Body.Bytes(), &body) != nil || w.Header().Get("Location") != "" {
			t.Fatal(tc.name, w.Code, w.Body.String())
		}
		if !logoutSchemaValid(logoutWireSchema(t, c, tc.operation, tc.status), body) {
			t.Fatal(tc.name, "response does not match its documented schema", w.Body.String())
		}
	}
	// The checker itself refuses an undocumented shape.
	if logoutSchemaValid(logoutWireSchema(t, c, logoutCompleteOperation, "503"), map[string]any{"error": "unknown"}) {
		t.Fatal("unknown without commandID validated")
	}
}
