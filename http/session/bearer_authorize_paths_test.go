package sessionhttp_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
)

// The constructor passes on the network resolver's and the operation
// pipeline's own refusals.
func TestBearerAuthorizeHTTPRefusesInvalidNetworkAndDuration(t *testing.T) {
	for name, change := range map[string]func(*sessionhttp.BearerAuthorizeConfig){
		"invalid-network": func(c *sessionhttp.BearerAuthorizeConfig) { c.Network.Limits.MaximumHeaderBytes = 0 },
		"zero-duration":   func(c *sessionhttp.BearerAuthorizeConfig) { c.MaximumDuration = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := bearerAuthorizeConfig(t)
			change(&c)
			if _, err := sessionhttp.NewBearerAuthorizeOperation(c); !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("an invalid configuration was accepted", err)
			}
		})
	}
}

// A quota that fails, or answers without allowing, withholds the owner with
// 503 and no Retry-After.
func TestBearerAuthorizeHTTPQuotaFailureWithholdsOwner(t *testing.T) {
	for name, set := range map[string]func(*bearerAuthorizeRate){
		"unavailable": func(r *bearerAuthorizeRate) { r.err = errors.New("private diagnostic") },
		"not-allowed": func(r *bearerAuthorizeRate) { r.result = identityhttp.AuthRateResult{} },
	} {
		t.Run(name, func(t *testing.T) {
			c, rate := bearerAuthorizeConfig(t)
			set(rate)
			calls := 0
			c.Authorize = func(context.Context, sessionhttp.BearerAuthorizeInput) (sessionhttp.BearerAuthorization, error) {
				calls++
				return sessionhttp.BearerAuthorization{}, nil
			}
			w := httptest.NewRecorder()
			bearerAuthorizeHandler(t, c).ServeHTTP(w, bearerAuthorizeRequest(bearerAuthorizeBody))
			assertBearerIssueProtected(t, w)
			if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "" || calls != 0 || rate.calls != 1 || strings.Contains(w.Body.String(), "private") {
				t.Fatal("a failed quota reached the owner", w.Code, w.Header(), calls, rate.calls)
			}
		})
	}
}

// Malformed hosts and source cookies are refused before the quota: a host
// the resolver cannot read is misdirected, and a source cookie the decoder
// or token parser refuses is an invalid request.
func TestBearerAuthorizeHTTPRefusesMalformedHostAndSourceBeforeQuota(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*http.Request)
		status int
	}{
		{"malformed-host", func(r *http.Request) { r.Host = "tenant.example:bad" }, http.StatusMisdirectedRequest},
		{"duplicate-source", func(r *http.Request) {
			r.Header.Set("Cookie", "__Host-identity_session="+strings.Repeat("A", 43)+"; __Host-identity_session="+strings.Repeat("B", 43))
		}, http.StatusBadRequest},
		{"unparsable-source", func(r *http.Request) { r.Header.Set("Cookie", "__Host-identity_session="+strings.Repeat("A", 42)) }, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, rate := bearerAuthorizeConfig(t)
			r := bearerAuthorizeRequest(bearerAuthorizeBody)
			tc.change(r)
			w := httptest.NewRecorder()
			bearerAuthorizeHandler(t, c).ServeHTTP(w, r)
			assertBearerIssueProtected(t, w)
			if w.Code != tc.status || rate.calls != 0 {
				t.Fatal("a malformed request answered", w.Code, rate.calls, w.Body.String())
			}
		})
	}
}

// Served without the response owner that installs its delivery state, the
// pipeline refuses as unavailable instead of authorizing an undeliverable
// continuation.
func TestBearerAuthorizeHTTPRefusesWithoutDeliveryCustody(t *testing.T) {
	c, rate := bearerAuthorizeConfig(t)
	calls := 0
	c.Authorize = func(context.Context, sessionhttp.BearerAuthorizeInput) (sessionhttp.BearerAuthorization, error) {
		calls++
		return sessionhttp.BearerAuthorization{}, nil
	}
	w := httptest.NewRecorder()
	sessionhttp.UnprotectedPipeline(bearerAuthorizeHandler(t, c)).ServeHTTP(w, bearerAuthorizeRequest(bearerAuthorizeBody))
	if w.Code != http.StatusServiceUnavailable || calls != 0 || rate.calls != 0 {
		t.Fatal("a request without delivery custody reached the owner", w.Code, calls, rate.calls, w.Body.String())
	}
}
