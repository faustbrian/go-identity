package oauthhttp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

// Logout refuses an incomplete configuration or a final redirect outside
// the application.
func TestLogoutFeatureRefusesIncompleteConfiguration(t *testing.T) {
	for name, edit := range map[string]func(*LogoutConfig){
		"no service":      func(c *LogoutConfig) { c.Service = nil },
		"no rate":         func(c *LogoutConfig) { c.Rate = nil },
		"too many finals": func(c *LogoutConfig) { c.FinalRedirectAllowlist = logoutFinals(65) },
		"bad final":       func(c *LogoutConfig) { c.FinalRedirectAllowlist = []string{"not a url"} },
		"unnamed cookie":  func(c *LogoutConfig) { c.Cookie = session.CookiePolicy{} },
		"no network":      func(c *LogoutConfig) { c.Network = identityhttp.NetworkConfig{} },
		"no duration":     func(c *LogoutConfig) { c.MaximumDuration = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			service := &logoutTestService{finals: []string{logoutTestFinal}}
			c := logoutTestConfig(t, service)
			edit(&c)
			if _, err := NewLogoutFeature(c); err == nil {
				t.Fatal("an incomplete logout was admitted")
			}
		})
	}
	// The count bound admits exactly 64 distinct finals.
	service := &logoutTestService{finals: []string{logoutTestFinal}}
	c := logoutTestConfig(t, service)
	c.FinalRedirectAllowlist = logoutFinals(64)
	if _, err := NewLogoutFeature(c); err != nil {
		t.Fatal("64 distinct finals were refused", err)
	}
}

// logoutFinals returns n distinct valid finals, the first the test final.
func logoutFinals(n int) []string {
	finals := []string{logoutTestFinal}
	for i := 1; i < n; i++ {
		finals = append(finals, logoutTestFinal+"-"+strconv.Itoa(i))
	}
	return finals
}

// Logout start refuses open requests before the owner.
func TestLogoutStartRefusesOpenRequests(t *testing.T) {
	valid := `{"provider":"generic","finalRedirect":"` + logoutTestFinal + `"}`
	for _, tc := range []struct {
		name   string
		body   string
		mutate func(*http.Request)
		status int
	}{
		{"get", valid, func(r *http.Request) { r.Method = http.MethodGet }, 400},
		{"foreign host", valid, func(r *http.Request) { r.Host = "other.example" }, 403},
		{"no idempotency key", valid, func(r *http.Request) { r.Header.Del("Idempotency-Key") }, 400},
		{"bearer header", valid, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+strings.Repeat("A", 43)) }, 400},
		{"duplicate cookie", valid, func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("A", 43)})
		}, 400},
		{"no cookie", valid, func(r *http.Request) { r.Header.Del("Cookie") }, 403},
		{"no csrf", valid, func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 403},
		{"empty final", `{"provider":"generic","finalRedirect":""}`, nil, 400},
		{"unknown final", `{"provider":"generic","finalRedirect":"https://app.example/elsewhere"}`, nil, 400},
		{"other member", `{"provider":"generic","x":1}`, nil, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service := &logoutTestService{finals: []string{logoutTestFinal}}
			h := logoutOperation(t, logoutTestConfig(t, service), logoutStartOperation)
			r := logoutStartRequest(tc.body)
			if tc.mutate != nil {
				tc.mutate(r)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || service.starts != 0 {
				t.Fatal("the logout start was not refused before the owner", w.Code, w.Body.String())
			}
		})
	}
}

// Logout completion refuses open requests before the owner and answers only
// completion outcomes.
func TestLogoutCompleteRefusalsAndOutcomes(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(*http.Request)
		status int
		code   string
	}{
		"foreign host":    {func(r *http.Request) { r.Host = "other.example" }, http.StatusForbidden, "denied"},
		"idempotency key": {func(r *http.Request) { r.Header.Set("Idempotency-Key", "k") }, http.StatusBadRequest, "invalid_request"},
		"bearer header":   {func(r *http.Request) { r.Header.Set("Authorization", "Bearer x") }, http.StatusBadRequest, "invalid_request"},
		"foreign origin":  {func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }, http.StatusForbidden, "denied"},
	} {
		t.Run(name, func(t *testing.T) {
			service := &logoutTestService{finals: []string{logoutTestFinal}}
			h := logoutOperation(t, logoutTestConfig(t, service), logoutCompleteOperation)
			r := logoutCompleteRequest("state=x")
			tc.mutate(r)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			var body struct{ Error string }
			if w.Code != tc.status || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Error != tc.code || service.sources != 0 {
				t.Fatal("the completion was not the pinned refusal", w.Code, w.Body.String())
			}
		})
	}
	for name, tc := range map[string]struct {
		result LogoutResult
		status int
	}{
		"start outcome":            {LogoutResult{Outcome: LogoutLocalOnly}, http.StatusServiceUnavailable},
		"unknown outcome":          {LogoutResult{Outcome: "other"}, http.StatusServiceUnavailable},
		"redirect not allowlisted": {LogoutResult{Outcome: LogoutRedirect, Redirect: "https://app.example/elsewhere"}, http.StatusServiceUnavailable},
		"terminal with redirect":   {LogoutResult{Outcome: LogoutProviderComplete, Redirect: logoutTestFinal}, http.StatusServiceUnavailable},
		"timeout":                  {LogoutResult{Outcome: LogoutTimeout}, http.StatusOK},
	} {
		t.Run(name, func(t *testing.T) {
			service := &logoutTestService{finals: []string{logoutTestFinal}, result: tc.result}
			h := logoutRouter(t, logoutTestConfig(t, service))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, logoutCompleteRequest("state=x"))
			if w.Code != tc.status || w.Header().Get("Location") != "" {
				t.Fatal("the completion outcome was not answered exactly", w.Code, w.Body.String())
			}
		})
	}
}

// logoutOperation returns one logout operation's handler without the
// router, so transport checks the router also makes are reached directly.
func logoutOperation(t *testing.T, c LogoutConfig, id string) http.Handler {
	t.Helper()
	feature, err := NewLogoutFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range feature.Operations() {
		if op.Record.OperationID == id {
			return op.Handler
		}
	}
	t.Fatal("no logout operation", id)
	return nil
}
