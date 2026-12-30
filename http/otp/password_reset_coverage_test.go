package otphttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
)

// resetSourceOverride answers the original-source read with exact values
// and runs hook first, so a row can change the clock or the owner mid-request.
type resetSourceOverride struct {
	*resetOwner
	user      identity.UserID
	challenge string
	lifetime  time.Duration
	hook      func()
}

func (s *resetSourceOverride) PasswordResetCompletionRateSource(ctx context.Context, tenant identity.TenantID, flow otp.SendFlow, source identity.CommandID, caller authorization.DecisionContext) (identity.UserID, string, time.Duration, error) {
	if s.hook != nil {
		s.hook()
	}
	user, challenge, lifetime, err := s.resetOwner.PasswordResetCompletionRateSource(ctx, tenant, flow, source, caller)
	if s.user != "" || s.challenge != "" || s.lifetime != 0 {
		return s.user, s.challenge, s.lifetime, err
	}
	return user, challenge, lifetime, err
}

// cancelingResetOwner cancels the request after the native owner answers.
type cancelingResetOwner struct {
	*resetOwner
	cancel context.CancelFunc
}

func (s *cancelingResetOwner) PasswordReset(ctx context.Context, r otp.PasswordResetRequest) (otp.PasswordResetResult, error) {
	defer s.cancel()
	return s.resetOwner.PasswordReset(ctx, r)
}

func serveReset(t *testing.T, h http.Handler, r *http.Request) (int, otphttp.PasswordResetResponse, http.Header) {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out otphttp.PasswordResetResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal("non-JSON reset response", w.Code, w.Body.String())
	}
	if len(w.Result().Cookies()) != 0 || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "synthetic replacement") || strings.Contains(w.Body.String(), "original-user") {
		t.Fatal("reset response set a cookie, was cacheable or leaked custody", w.Body.String())
	}
	return w.Code, out, w.Header()
}

func resetHandler(t *testing.T, c otphttp.PasswordResetConfig, recover bool) http.Handler {
	t.Helper()
	factory := otphttp.NewPasswordResetHandler
	if recover {
		factory = otphttp.NewPasswordResetRecoveryHandler
	}
	h, err := factory(c)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func setBody(r *http.Request, text string) {
	r.Body, r.ContentLength = io.NopCloser(strings.NewReader(text)), int64(len(text))
}

func TestPasswordResetRefusesMalformedTransportExactly(t *testing.T) {
	type row struct {
		name    string
		recover []bool
		edit    func(*http.Request)
		status  int
		code    string
	}
	both := []bool{false, true}
	completion := []bool{false}
	recovery := []bool{true}
	completionBody := func(fields string) func(*http.Request) {
		return func(r *http.Request) { setBody(r, fields) }
	}
	rows := []row{
		{"path", both, func(r *http.Request) { r.URL.Path += "/x" }, 404, "not_found"},
		{"method", both, func(r *http.Request) { r.Method = http.MethodPut }, 405, "method_not_allowed"},
		{"query", both, func(r *http.Request) { r.URL.RawQuery = "a=b" }, 400, "invalid_request"},
		{"authorization", both, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+strings.Repeat("A", 43)) }, 400, "invalid_request"},
		{"synchronizer", both, func(r *http.Request) { r.Header.Set("X-CSRF-Token", strings.Repeat("A", 43)) }, 400, "invalid_request"},
		{"idempotency", both, func(r *http.Request) { r.Header.Set("Idempotency-Key", "forbidden") }, 400, "invalid_request"},
		{"unknown host", both, func(r *http.Request) { r.Host = "other.example" }, 421, "misdirected_request"},
		{"plain http", both, func(r *http.Request) { r.TLS = nil }, 400, "invalid_request"},
		{"foreign origin", both, func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }, 403, "origin_denied"},
		{"missing flow", both, func(r *http.Request) {
			cookies := r.Cookies()
			r.Header.Del("Cookie")
			for _, c := range cookies {
				if c.Name != "__Host-identity_flow" {
					r.AddCookie(c)
				}
			}
		}, 403, "denied"},
		{"unparsable flow", both, func(r *http.Request) {
			cookies := r.Cookies()
			r.Header.Del("Cookie")
			for _, c := range cookies {
				if c.Name == "__Host-identity_flow" {
					c.Value = strings.Repeat("A", 22)
				}
				r.AddCookie(c)
			}
		}, 400, "invalid_request"},
		{"json", both, completionBody(`[`), 400, "invalid_request"},
		{"fields", both, completionBody(`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ"}`), 400, "invalid_request"},
		{"empty password", completion, completionBody(`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","sendCommandID":"AQEBAQEBAQEBAQEBAQEBAQ","code":"123456","newPassword":""}`), 400, "invalid_request"},
		{"send command", completion, completionBody(`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","sendCommandID":"not-a-command","code":"123456","newPassword":"x"}`), 400, "invalid_request"},
		{"code", completion, completionBody(`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","sendCommandID":"AQEBAQEBAQEBAQEBAQEBAQ","code":"","newPassword":"x"}`), 400, "invalid_request"},
		{"flow id", completion, completionBody(`{"flowID":"not a flow","sendCommandID":"AQEBAQEBAQEBAQEBAQEBAQ","code":"123456","newPassword":"x"}`), 400, "invalid_request"},
		{"missing device", completion, func(r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_flow", Value: strings.Repeat("A", 43)})
		}, 400, "invalid_request"},
		{"forged device", completion, func(r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_flow", Value: strings.Repeat("A", 43)})
			r.AddCookie(&http.Cookie{Name: "__Host-identity_device", Value: strings.Repeat("A", 43)})
		}, 400, "invalid_request"},
		{"recovery shape", recovery, completionBody(`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","recovery":{}}`), 400, "invalid_request"},
	}
	for _, row := range rows {
		for _, recover := range row.recover {
			c, s, base := resetFixture(t)
			r := resetRequest(c, s, base, recover)
			row.edit(r)
			status, out, header := serveReset(t, resetHandler(t, c, recover), r)
			if status != row.status || out.Error != row.code || out.CommitOutcome != "none" || out.CommandID != "" || out.Recovery != nil || out.Completed || s.sources != 0 || s.completed != 0 || s.recovered != 0 {
				t.Fatal("malformed reset transport was not refused exactly", row.name, recover, status, out)
			}
			if row.status == 405 && header.Get("Allow") != http.MethodPost {
				t.Fatal("method refusal lost Allow", recover)
			}
		}
	}
}

func TestPasswordResetRecoveryRefusesForeignCorrelation(t *testing.T) {
	for name, edit := range map[string]func(*otphttp.SigninRecovery){
		"foreign tenant":  func(w *otphttp.SigninRecovery) { w.Attempt.TenantID = "tenant-b" },
		"send as attempt": func(w *otphttp.SigninRecovery) { w.Attempt.CommandID = w.SendCommandID },
	} {
		c, s, base := resetFixture(t)
		b, _ := s.result.Recovery.Bindings()
		wire := otphttp.SigninRecovery{SendCommandID: b.SendCommandID, Attempt: otphttp.SigninAttempt{CommandID: b.Attempt.CommandID, TenantID: b.Attempt.TenantID, AttemptID: string(b.Attempt.AttemptID), Fingerprint: string(b.Attempt.Fingerprint), FingerprintKeyVersion: b.Attempt.FingerprintKeyVersion}, ExpectedVersion: b.ExpectedVersion, DigestKeyVersion: b.DigestKeyVersion, ScopeDigest: b.ScopeDigest}
		edit(&wire)
		body, _ := json.Marshal(map[string]any{"flowID": "AQEBAQEBAQEBAQEBAQEBAQ", "recovery": wire})
		r := resetRequest(c, s, base, true)
		setBody(r, string(body))
		status, out, _ := serveReset(t, resetHandler(t, c, true), r)
		if status != 400 || out.Error != "invalid_request" || out.CommitOutcome != "none" || s.recovered != 0 {
			t.Fatal("foreign reset recovery correlation was admitted", name, status, out)
		}
	}
}

func TestPasswordResetSourceRefusalsStopBeforeConsumption(t *testing.T) {
	rows := []struct {
		name   string
		edit   func(*resetSourceOverride)
		status int
		code   string
	}{
		{"denied", func(s *resetSourceOverride) { s.sourceErr = identity.ForbiddenError{} }, 403, "denied"},
		{"conflict", func(s *resetSourceOverride) { s.sourceErr = identity.ConflictError{} }, 409, "conflict"},
		{"invalid", func(s *resetSourceOverride) { s.sourceErr = otp.ErrInvalidAttempt }, 400, "invalid_request"},
		{"outage", func(s *resetSourceOverride) { s.sourceErr = errors.New("outage") }, 503, "unavailable"},
		{"no user", func(s *resetSourceOverride) { s.challenge, s.lifetime = "x", time.Minute }, 503, "unavailable"},
		{"other challenge", func(s *resetSourceOverride) {
			s.user, s.challenge, s.lifetime = "original-user", "AQEBAQEBAQEBAQEBAQEBAQ", time.Minute
		}, 503, "unavailable"},
		{"short lifetime", func(s *resetSourceOverride) { s.user, s.lifetime = "original-user", time.Millisecond }, 503, "unavailable"},
		{"long lifetime", func(s *resetSourceOverride) { s.user, s.lifetime = "original-user", 11*time.Minute }, 503, "unavailable"},
		{"sub-microsecond lifetime", func(s *resetSourceOverride) { s.user, s.lifetime = "original-user", time.Minute+time.Nanosecond }, 503, "unavailable"},
	}
	for _, row := range rows {
		c, s, base := resetFixture(t)
		source := &resetSourceOverride{resetOwner: s}
		row.edit(source)
		if source.user != "" && source.challenge == "" {
			source.challenge = string(s.sendOwner.result.CommandID)
		}
		c.Source = source
		status, out, _ := serveReset(t, resetHandler(t, c, false), resetRequest(c, s, base, false))
		if status != row.status || out.Error != row.code || out.CommitOutcome != "none" || out.CommandID != "" || s.sources != 1 || s.completed != 0 {
			t.Fatal("reset source refusal was not exact", row.name, status, out, s.sources, s.completed)
		}
	}
}

func TestPasswordResetRefusesADeviceThatExpiresBeforeConsumption(t *testing.T) {
	c, s, base := resetFixture(t)
	var late atomic.Bool
	now := c.Now
	c.Now = func() time.Time {
		if late.Load() {
			return now().Add(48 * time.Hour)
		}
		return now()
	}
	c.Source = &resetSourceOverride{resetOwner: s, hook: func() { late.Store(true) }}
	status, out, _ := serveReset(t, resetHandler(t, c, false), resetRequest(c, s, base, false))
	if status != 400 || out.Error != "invalid_request" || out.CommitOutcome != "unknown" || out.CommandID != "" || s.completed != 0 {
		t.Fatal("an expired device reached the native reset", status, out)
	}
}

func TestPasswordResetCancellationAfterTheOwnerReportsUnavailable(t *testing.T) {
	c, s, base := resetFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c.Service = &cancelingResetOwner{resetOwner: s, cancel: cancel}
	r := resetRequest(c, s, base, false).WithContext(ctx)
	status, out, _ := serveReset(t, resetHandler(t, c, false), r)
	if status != 503 || out.Error != "unavailable" || out.CommitOutcome != "committed" || out.CommandID != s.result.CommandID || out.Recovery == nil || out.Completed || out.SessionsRevoked || out.CredentialVersion != 0 || s.completed != 1 {
		t.Fatal("a cancelled reset did not keep its committed correlation", status, out)
	}
}

func TestPasswordResetReportsOwnerOutcomesExactly(t *testing.T) {
	rows := []struct {
		name    string
		recover bool
		edit    func(*resetOwner)
		status  int
		code    string
		outcome string
		retry   string
		command bool
	}{
		{"conflict error", false, func(s *resetOwner) {
			s.result.Outcome, s.err = identity.CommitOutcomeConflict, identity.ConflictError{}
		}, 409, "conflict", "conflict", "", true},
		{"conflict outcome", false, func(s *resetOwner) { s.result.Outcome = identity.CommitOutcomeConflict }, 409, "conflict", "conflict", "", true},
		{"in progress", false, func(s *resetOwner) {
			s.result.Outcome, s.result.RetryAfter = identity.CommitOutcomeInProgress, 1500*time.Millisecond
		}, 409, "in_progress", "in_progress", "2", true},
		{"recovered not committed", true, func(s *resetOwner) { s.result.Outcome = identity.CommitOutcomeNotCommitted }, 200, "", "not_committed", "", true},
		{"no correlation", false, func(s *resetOwner) {
			s.result, s.err = otp.PasswordResetResult{}, identity.ForbiddenError{}
		}, 503, "unavailable", "unknown", "", false},
		{"not revoked", false, func(s *resetOwner) { s.result.SessionsRevoked = false }, 503, "unavailable", "committed", "", true},
	}
	for _, row := range rows {
		c, s, base := resetFixture(t)
		row.edit(s)
		status, out, header := serveReset(t, resetHandler(t, c, row.recover), resetRequest(c, s, base, row.recover))
		if status != row.status || out.Error != row.code || out.CommitOutcome != row.outcome || header.Get("Retry-After") != row.retry || (out.CommandID != "") != row.command || (out.Recovery != nil) != row.command || out.Completed || out.SessionsRevoked {
			t.Fatal("reset owner outcome was not reported exactly", row.name, status, out, header.Get("Retry-After"))
		}
	}
}

func TestPasswordResetConstructorsRefuseIncompleteConfiguration(t *testing.T) {
	c, _, _ := resetFixture(t)
	if h, err := otphttp.NewPasswordResetSendHandler(otphttp.PasswordResetConfig{}); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("a reset send without an owner was constructed", err)
	}
	session, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
	rows := []struct {
		name     string
		edit     func(*otphttp.PasswordResetConfig)
		recovery bool
	}{
		{"service", func(c *otphttp.PasswordResetConfig) { c.Service = nil }, false},
		{"source", func(c *otphttp.PasswordResetConfig) { c.Source = nil }, true},
		{"rate", func(c *otphttp.PasswordResetConfig) { c.CompletionRate = nil }, false},
		{"revision", func(c *otphttp.PasswordResetConfig) { c.PolicyRevision = 0 }, false},
		{"actor", func(c *otphttp.PasswordResetConfig) { c.ActorID = "" }, false},
		{"clock", func(c *otphttp.PasswordResetConfig) { c.Now = nil }, false},
		{"short duration", func(c *otphttp.PasswordResetConfig) { c.MaximumDuration = 0 }, false},
		{"long duration", func(c *otphttp.PasswordResetConfig) { c.MaximumDuration = time.Minute }, false},
		{"zero cookie", func(c *otphttp.PasswordResetConfig) { c.Cookie = session0() }, false},
		{"other cookie", func(c *otphttp.PasswordResetConfig) { c.Cookie = session }, false},
		{"network", func(c *otphttp.PasswordResetConfig) { c.Network.TenantHosts = nil }, false},
		{"origin", func(c *otphttp.PasswordResetConfig) { c.Origin = "http://tenant.example" }, false},
		{"device", func(c *otphttp.PasswordResetConfig) { c.Device = otphttpDeviceZero() }, true},
	}
	for _, row := range rows {
		for _, recover := range []bool{false, true} {
			next := c
			row.edit(&next)
			factory := otphttp.NewPasswordResetHandler
			if recover {
				factory = otphttp.NewPasswordResetRecoveryHandler
			}
			h, err := factory(next)
			// Recovery reads no live source and resolves no device.
			admitted := recover && row.recovery
			if admitted != (err == nil) || !admitted && h != nil {
				t.Fatal("incomplete reset configuration was not refused exactly", row.name, recover, err)
			}
		}
		next := c
		row.edit(&next)
		if _, err := otphttp.NewPasswordResetFeature(next); err == nil {
			t.Fatal("an incomplete reset feature was selected", row.name)
		}
	}
}

func session0() session.CookiePolicy                 { return session.CookiePolicy{} }
func otphttpDeviceZero() session.BrowserDeviceConfig { return session.BrowserDeviceConfig{} }

func TestPasswordResetMiddlewareBindingKeepsCustody(t *testing.T) {
	c, s, base := resetFixture(t)
	type binder interface {
		WithOperationMiddleware([]identityhttp.MiddlewareDescriptor) (http.Handler, error)
	}
	for _, recover := range []bool{false, true} {
		h := resetHandler(t, c, recover).(binder)
		if bound, err := h.WithOperationMiddleware([]identityhttp.MiddlewareDescriptor{{}}); bound != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("an invalid middleware descriptor bound a reset route", recover, err)
		}
		bound, err := h.WithOperationMiddleware(nil)
		if err != nil {
			t.Fatal(err)
		}
		s.err, s.result = identity.ForbiddenError{}, otp.PasswordResetResult{}
		r := resetRequest(c, s, base, recover)
		r.Method = http.MethodPut
		status, out, header := serveReset(t, bound, r)
		if status != 405 || out.Error != "method_not_allowed" || out.CommitOutcome != "none" || header.Get("Allow") != http.MethodPost {
			t.Fatal("a bound reset route lost its response custody", recover, status, out)
		}
	}
}
