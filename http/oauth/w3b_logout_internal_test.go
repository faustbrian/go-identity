package oauthhttp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// A non-canonical origin is refused at construction.
func TestW3bLogoutRefusesANonCanonicalOrigin(t *testing.T) {
	c := logoutTestConfig(t, &logoutTestService{finals: []string{logoutTestFinal}})
	c.Origin = "https://App.example"
	if _, err := NewLogoutFeature(c); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("a non-canonical origin was admitted", err)
	}
}

// Logout start and completion refuse a limited or unavailable budget at
// each stage before the owner.
func TestW3bLogoutRateRefusals(t *testing.T) {
	now := func() time.Time { return time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC) }
	start := `{"provider":"generic","finalRedirect":"` + logoutTestFinal + `"}`
	for name, tc := range map[string]struct {
		operation, retry string
		plan             []string
		status           int
		code             string
		sources          int
	}{
		"start limited":               {logoutStartOperation, "20", []string{"reject"}, http.StatusTooManyRequests, "rate_limited", 0},
		"start unavailable":           {logoutStartOperation, "", []string{"fail"}, http.StatusServiceUnavailable, "unavailable", 0},
		"completion IP limited":       {logoutCompleteOperation, "20", []string{"reject"}, http.StatusTooManyRequests, "rate_limited", 0},
		"completion IP unavailable":   {logoutCompleteOperation, "", []string{"fail"}, http.StatusServiceUnavailable, "unavailable", 0},
		"completion flow unavailable": {logoutCompleteOperation, "", []string{"allow", "fail"}, http.StatusServiceUnavailable, "unavailable", 1},
	} {
		t.Run(name, func(t *testing.T) {
			service := &logoutTestService{finals: []string{logoutTestFinal}, startResult: LogoutResult{Outcome: LogoutLocalOnly}}
			c := logoutTestConfig(t, service)
			c.Rate, _ = w3bAuthRate(t, now, tc.plan...)
			h := logoutOperation(t, c, tc.operation)
			r := logoutStartRequest(start)
			if tc.operation == logoutCompleteOperation {
				r = logoutCompleteRequest("state=x")
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			w3bRequireRefusal(t, w, tc.status, tc.code, tc.retry)
			if service.starts != 0 || service.completes != 0 || service.sources != tc.sources {
				t.Fatal("a refused budget reached the owner", service.starts, service.completes, service.sources)
			}
		})
	}
}

// A cancellation arriving after the credential envelope but before the
// query is read refuses the completion before the budget and the owner.
func TestW3bLogoutCompletionRefusesACancellationBeforeTheQuery(t *testing.T) {
	service := &logoutTestService{finals: []string{logoutTestFinal}}
	h := logoutOperation(t, logoutTestConfig(t, service), logoutCompleteOperation)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	reached := false
	logoutQueryCheckpoint = func(context.Context) { reached = true; cancel() }
	t.Cleanup(func() { logoutQueryCheckpoint = func(context.Context) {} })
	w := httptest.NewRecorder()
	h.ServeHTTP(w, logoutCompleteRequest("state=x").WithContext(ctx))
	w3bRequireRefusal(t, w, http.StatusBadRequest, "invalid_request", "")
	if !reached || service.sources != 0 {
		t.Fatal("the cancelled completion reached the owner", reached, service.sources)
	}
}
