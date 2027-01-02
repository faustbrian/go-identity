package otphttp_test

import (
	"context"
	"encoding/json"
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
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

// serveRecovery runs one signin recovery request and decodes its reply.
func serveRecovery(t *testing.T, c otphttp.SigninRecoveryConfig, r *http.Request) (int, otphttp.SigninResponse, http.Header) {
	t.Helper()
	h, err := otphttp.NewSigninRecoveryHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out otphttp.SigninResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal("non-JSON recovery response", w.Code, w.Body.String())
	}
	if len(w.Result().Cookies()) != 0 || w.Header().Get("X-CSRF-Token") != "" || w.Header().Get("X-MFA-Token") != "" {
		t.Fatal("recovery delivered a credential")
	}
	return w.Code, out, w.Header()
}

func TestSigninRecoveryConstructorAdmitsItsExactBounds(t *testing.T) {
	for _, duration := range []time.Duration{time.Millisecond, 30 * time.Second} {
		c, _, _, _ := recoveryFixture(t)
		c.MaximumDuration = duration
		if h, err := otphttp.NewSigninRecoveryHandler(c); h == nil || err != nil {
			t.Fatal("a recovery duration at its exact bound was refused", duration, err)
		}
	}
}

func TestSigninRecoveryRefusesEachTransportExtraAlone(t *testing.T) {
	for name, edit := range map[string]func(*http.Request){
		"query":       func(r *http.Request) { r.URL.RawQuery = "a=b" },
		"empty query": func(r *http.Request) { r.URL.ForceQuery = true },
		"trailer":     func(r *http.Request) { r.Trailer = http.Header{"X-Trailer": {"v"}} },
	} {
		c, owner, body, _ := recoveryFixture(t)
		r := recoveryRequest(body)
		edit(r)
		// The envelope refuses a RequestURI that disagrees with the URL, so
		// keep them equal to reach the route's own check.
		r.RequestURI = r.URL.RequestURI()
		status, out, header := serveRecovery(t, c, r)
		if status != http.StatusBadRequest || out.Error != "invalid_request" || out.CommitOutcome != "none" || header.Get("Allow") != "" || header.Get("Retry-After") != "" || owner.calls != 0 {
			t.Fatal("a recovery transport extra was admitted", name, status, out, header)
		}
	}
	c, owner, body, _ := recoveryFixture(t)
	r := recoveryRequest(body)
	r.Method = http.MethodPut
	status, out, header := serveRecovery(t, c, r)
	if status != http.StatusMethodNotAllowed || out.Error != "method_not_allowed" || header.Get("Allow") != http.MethodPost || header.Get("Retry-After") != "" || owner.calls != 0 {
		t.Fatal("a wrong recovery method was not refused exactly", status, out, header)
	}
}

func TestSigninRecoveryRefusesAPublicHost(t *testing.T) {
	c, owner, body, _ := recoveryFixture(t)
	c.Network.PublicHosts = []string{"login.example"}
	r := recoveryRequest(body)
	r.Host = "login.example"
	status, out, _ := serveRecovery(t, c, r)
	if status != http.StatusMisdirectedRequest || out.Error != "misdirected_request" || out.CommitOutcome != "none" || owner.calls != 0 {
		t.Fatal("a public host reached tenant recovery", status, out)
	}
}

// limitedAuthRate refuses every strict admission with a one-minute wait.
type limitedAuthRate struct{ *shared }

func (*limitedAuthRate) AdmitStrict(_ context.Context, r ratelimit.Request) (ratelimit.Decision, error) {
	return ratelimit.Decision{Limit: r.Policy.Limit(), Reset: r.Now.Add(time.Minute), RetryAfter: time.Minute, Reason: ratelimit.ReasonLimited}, ratelimit.ErrRejected
}

func TestSigninRecoveryRateLimitNamesItsExactWait(t *testing.T) {
	c, owner, body, _ := recoveryFixture(t)
	_, ordinary, _ := fixture(t)
	rate, err := identityhttp.NewAuthRateLimiter(identityhttp.AuthRateConfig{Shared: &limitedAuthRate{&shared{ordinary.backend}}, Namespace: "recovery-limited", Now: time.Now, IdentifierKey: [32]byte{6}, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rate.Close() })
	c.Rate = rate
	status, out, header := serveRecovery(t, c, recoveryRequest(body))
	if status != http.StatusTooManyRequests || out.Error != "rate_limited" || header.Get("Retry-After") != "60" || owner.calls != 0 {
		t.Fatal("a refused recovery budget named the wrong wait", status, out, header.Get("Retry-After"))
	}
}

func TestSigninRecoveryRefusesAnotherOriginalCorrelation(t *testing.T) {
	c, owner, body, result := recoveryFixture(t)
	b, _ := result.Recovery.Bindings()
	b.ExpectedVersion++
	other, err := otp.NewSigninRecovery(b)
	if err != nil {
		t.Fatal(err)
	}
	owner.result = result
	owner.result.Recovery = other
	status, out, _ := serveRecovery(t, c, recoveryRequest(body))
	if status != http.StatusServiceUnavailable || out.Error != "unavailable" || out.CommitOutcome != "unknown" || out.CommandID != "" || out.SessionID != "" || owner.calls != 1 {
		t.Fatal("recovery reported another original's history", status, out)
	}
}

func TestSigninRecoveryPendingNamesOnlyAPositiveWait(t *testing.T) {
	for _, row := range []struct {
		outcome identity.CommitOutcome
		retry   time.Duration
		header  string
		code    string
	}{
		{identity.CommitOutcomeInProgress, 2 * time.Second, "2", "in_progress"},
		{identity.CommitOutcomeInProgress, 0, "", "in_progress"},
		{identity.CommitOutcomeUnknown, 0, "", "unknown"},
	} {
		c, owner, body, result := recoveryFixture(t)
		owner.result = result
		owner.result.Issuance.CommitOutcome, owner.result.Issuance.RetryAfter = row.outcome, row.retry
		status, out, header := serveRecovery(t, c, recoveryRequest(body))
		if status != http.StatusAccepted || out.Error != row.code || out.CommitOutcome != row.code || header.Get("Retry-After") != row.header || out.SessionID != "" || owner.calls != 1 {
			t.Fatal("a pending recovery named the wrong wait", row.outcome, row.retry, status, out, header.Get("Retry-After"))
		}
	}
}

func TestSigninRecoveryHistoricalSessionIDBound(t *testing.T) {
	for _, row := range []struct {
		id string
		ok bool
	}{
		{strings.Repeat("!", 64) + strings.Repeat("~", 64), true},
		{strings.Repeat("a", 129), false},
		{"session\x20id", false},
		{"session\x7fid", false},
	} {
		c, owner, body, result := recoveryFixture(t)
		owner.result = result
		owner.result.SessionID = row.id
		status, out, _ := serveRecovery(t, c, recoveryRequest(body))
		if row.ok && (status != http.StatusOK || out.SessionID != row.id || out.CommitOutcome != "committed" || out.Error != "") ||
			!row.ok && (status != http.StatusServiceUnavailable || out.SessionID != "" || out.Error != "unavailable") {
			t.Fatal("a recovered session ID was bounded wrongly", len(row.id), status, out)
		}
	}
}

func TestRecoveryFieldsRefuseANullField(t *testing.T) {
	h := newEmailOTPHarness(t)
	h.body[0] = `{"flowID":"session-a","addressID":null,"addressVersion":1}`
	h.owner.sessionErr = errors.New("a null field must refuse before the session read")
	status, out, _ := h.serve(false, 0, nil)
	if status != http.StatusBadRequest || out.Error != "invalid_request" || out.CommitOutcome != "none" || h.owner.calls != 0 {
		t.Fatal("a null field was admitted as its zero value", status, out)
	}
}
