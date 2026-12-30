package otphttp_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
)

// cancelingCheckOwner cancels the request after the native owner answers.
type cancelingCheckOwner struct {
	*checkOwner
	cancel context.CancelFunc
}

func (s *cancelingCheckOwner) Check(ctx context.Context, r otp.CheckRequest) (otp.CheckResult, error) {
	defer s.cancel()
	return s.checkOwner.Check(ctx, r)
}

func TestCheckHTTPRefusesMalformedTransportExactly(t *testing.T) {
	rows := []struct {
		name   string
		query  string
		edit   func(*http.Request)
		status int
		code   string
	}{
		{"path", "", func(r *http.Request) { r.URL.Path += "/x" }, 404, "not_found"},
		{"method", "", func(r *http.Request) { r.Method = http.MethodPost }, 405, "method_not_allowed"},
		{"idempotency", "", func(r *http.Request) { r.Header.Set("Idempotency-Key", "forbidden") }, 400, "invalid_request"},
		{"authorization", "", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+strings.Repeat("A", 43)) }, 400, "invalid_request"},
		{"unknown host", "", func(r *http.Request) { r.Host = "other.example" }, 421, "misdirected_request"},
		{"plain http", "", func(r *http.Request) { r.TLS = nil }, 400, "invalid_request"},
		{"foreign origin", "", func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }, 403, "origin_denied"},
		{"flow id", "flowID=not+a+flow&sendCommandID=AQEBAQEBAQEBAQEBAQEBAQ", nil, 400, "invalid_request"},
		{"send command", "flowID=AQEBAQEBAQEBAQEBAQEBAQ&sendCommandID=not-a-command", nil, 400, "invalid_request"},
		{"unparsable flow", "", func(r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_flow", Value: strings.Repeat("A", 22)})
		}, 400, "invalid_request"},
		{"code", "", func(r *http.Request) { r.Header.Set(otphttp.CheckCodeHeader, "1") }, 400, "invalid_request"},
	}
	for _, row := range rows {
		c, owner, build := checkFixture(t)
		r := build(row.query)
		if row.edit != nil {
			row.edit(r)
		}
		status, out, header := serveCheck(t, c, r)
		if status != row.status || out.Error != row.code || out.CommitOutcome != "none" || out.Valid || owner.calls != 0 {
			t.Fatal("malformed check transport was not refused exactly", row.name, status, out)
		}
		if row.status == 405 && header.Get("Allow") != http.MethodGet {
			t.Fatal("check method refusal lost Allow")
		}
	}
}

func TestCheckHTTPReportsOwnerOutcomesExactly(t *testing.T) {
	command, _ := identity.NewCommandID()
	rows := []struct {
		name    string
		result  otp.CheckResult
		status  int
		code    string
		outcome string
		retry   string
	}{
		{"in progress with wait", otp.CheckResult{CommandID: command, Outcome: identity.CommitOutcomeInProgress, RetryAfter: 1500 * time.Millisecond}, 409, "in_progress", "in_progress", "2"},
		{"in progress without wait", otp.CheckResult{CommandID: command, Outcome: identity.CommitOutcomeInProgress}, 409, "in_progress", "in_progress", ""},
	}
	for _, row := range rows {
		c, owner, build := checkFixture(t)
		owner.result = row.result
		status, out, header := serveCheck(t, c, build(""))
		if status != row.status || out.Error != row.code || out.CommitOutcome != row.outcome || header.Get("Retry-After") != row.retry || out.Valid || owner.calls != 1 {
			t.Fatal("check owner outcome was not reported exactly", row.name, status, out, header.Get("Retry-After"))
		}
	}
	c, owner, build := checkFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c.Service = &cancelingCheckOwner{checkOwner: owner, cancel: cancel}
	status, out, _ := serveCheck(t, c, build("").WithContext(ctx))
	if status != 503 || out.Error != "unavailable" || out.CommitOutcome != "committed" || out.Valid || owner.calls != 1 {
		t.Fatal("a cancelled valid check did not report its committed outcome as unavailable", status, out)
	}
}

func TestCheckHTTPConstructorsRefuseIncompleteConfiguration(t *testing.T) {
	c, _, _ := checkFixture(t)
	other, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
	for name, edit := range map[string]func(*otphttp.CheckConfig){
		"service":        func(c *otphttp.CheckConfig) { c.Service = nil },
		"rate":           func(c *otphttp.CheckConfig) { c.Rate = nil },
		"revision":       func(c *otphttp.CheckConfig) { c.PolicyRevision = 0 },
		"short duration": func(c *otphttp.CheckConfig) { c.MaximumDuration = 0 },
		"long duration":  func(c *otphttp.CheckConfig) { c.MaximumDuration = time.Minute },
		"network":        func(c *otphttp.CheckConfig) { c.Network.TenantHosts = nil },
		"origin":         func(c *otphttp.CheckConfig) { c.Origin = "http://tenant.example" },
		"zero cookie":    func(c *otphttp.CheckConfig) { c.FlowCookie = session.CookiePolicy{} },
		"other cookie":   func(c *otphttp.CheckConfig) { c.FlowCookie = other },
		"actor":          func(c *otphttp.CheckConfig) { c.ActorID = "" },
	} {
		next := c
		edit(&next)
		if h, err := otphttp.NewCheckHandler(next); h != nil || err == nil {
			t.Fatal("incomplete check configuration was constructed", name)
		}
		if _, err := otphttp.NewCheckFeature(next); err == nil {
			t.Fatal("an incomplete check feature was selected", name)
		}
	}
}

func TestCheckHTTPMiddlewareBindingKeepsTheRoute(t *testing.T) {
	c, owner, build := checkFixture(t)
	h, err := otphttp.NewCheckHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	binder := h.(interface {
		WithOperationMiddleware([]identityhttp.MiddlewareDescriptor) (http.Handler, error)
	})
	if bound, err := binder.WithOperationMiddleware([]identityhttp.MiddlewareDescriptor{{}}); bound != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("an invalid middleware descriptor bound the check route", err)
	}
	bound, err := binder.WithOperationMiddleware(nil)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	bound.ServeHTTP(w, build(""))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"valid":true`) || !strings.Contains(w.Body.String(), `"commitOutcome":"committed"`) || owner.calls != 1 {
		t.Fatal("the bound check route lost its exact answer", w.Code, w.Body.String())
	}
}
