package otphttp_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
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

// Transport-only double; native metering is proved by the Reference journey.
type checkOwner struct {
	calls  int
	result otp.CheckResult
	err    error
}

func (s *checkOwner) Check(context.Context, otp.CheckRequest) (otp.CheckResult, error) {
	s.calls++
	return s.result, s.err
}
func (s *checkOwner) RecoverCheck(context.Context, otp.CheckRecoveryRequest) (otp.CheckResult, error) {
	return otp.CheckResult{}, otp.ErrInvalidAttempt
}

func checkFixture(t *testing.T) (otphttp.CheckConfig, *checkOwner, func(string) *http.Request) {
	t.Helper()
	c, _, _ := resetFixture(t)
	command, _ := identity.NewCommandID()
	owner := &checkOwner{result: otp.CheckResult{CommandID: command, Outcome: identity.CommitOutcomeCommitted, Valid: true}}
	send, _ := identity.NewCommandID()
	build := func(query string) *http.Request {
		if query == "" {
			query = "flowID=AQEBAQEBAQEBAQEBAQEBAQ&sendCommandID=" + string(send)
		}
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/otp/check?"+query, nil)
		r.Host = "tenant.example"
		r.RemoteAddr = "198.51.100.7:1234"
		r.TLS = &tls.ConnectionState{}
		r.AddCookie(&http.Cookie{Name: "__Host-identity_flow", Value: strings.Repeat("A", 43)})
		r.Header.Set(otphttp.CheckCodeHeader, "123456")
		return r
	}
	return otphttp.CheckConfig{Network: c.Network, Service: owner, Rate: c.CompletionRate, Origin: c.Origin, FlowCookie: c.Cookie, ActorID: c.ActorID, PolicyRevision: c.PolicyRevision, MaximumDuration: c.MaximumDuration}, owner, build
}

func serveCheck(t *testing.T, c otphttp.CheckConfig, r *http.Request) (int, otphttp.CheckResponse, http.Header) {
	t.Helper()
	h, err := otphttp.NewCheckHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out otphttp.CheckResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal("closed check response", w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" || len(w.Result().Cookies()) != 0 || strings.Contains(w.Body.String(), "123456") {
		t.Fatal("check response is cacheable or carries authority")
	}
	// The check route has no command of its own and no recovery, so no
	// response, success or failure, ever names one.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &fields); err != nil || fields["commandID"] != nil {
		t.Fatal("check response named a command", w.Body.String())
	}
	return w.Code, out, w.Header()
}

func TestCheckHTTPHeaderOnlyCode(t *testing.T) {
	c, owner, build := checkFixture(t)
	status, out, _ := serveCheck(t, c, build(""))
	if status != 200 || !out.Valid || out.CommitOutcome != "committed" || owner.calls != 1 {
		t.Fatal("valid check", status, out)
	}
	for name, r := range map[string]*http.Request{
		"code-in-query": build("flowID=AQEBAQEBAQEBAQEBAQEBAQ&sendCommandID=AAAAAAAAAAAAAAAAAAAAAQ&code=123456"),
		"no-header": func() *http.Request {
			r := build("")
			r.Header.Del(otphttp.CheckCodeHeader)
			return r
		}(),
		"two-headers": func() *http.Request {
			r := build("")
			r.Header.Add(otphttp.CheckCodeHeader, "654321")
			return r
		}(),
		"extra-key": build("flowID=AQEBAQEBAQEBAQEBAQEBAQ&sendCommandID=AAAAAAAAAAAAAAAAAAAAAQ&userID=other"),
		"no-flow-cookie": func() *http.Request {
			r := build("")
			r.Header.Del("Cookie")
			return r
		}(),
	} {
		c, owner, _ := checkFixture(t)
		if status, out, _ := serveCheck(t, c, r); status != 400 || out.Valid || owner.calls != 0 {
			t.Fatal("refused check reached the native owner", name, status)
		}
	}
	r := build("")
	r.Header.Set("Origin", "https://foreign.example")
	c, owner, _ = checkFixture(t)
	if status, out, _ := serveCheck(t, c, r); status != 403 || out.Valid || owner.calls != 0 {
		t.Fatal("foreign Origin reached the native owner", status)
	}
	r = build("")
	r.Method = http.MethodPost
	if status, _, header := serveCheck(t, c, r); status != 405 || header.Get("Allow") != http.MethodGet || owner.calls != 0 {
		t.Fatal("non-GET check", status)
	}
}

func TestCheckHTTPWrongCodeIsDefiniteDenial(t *testing.T) {
	c, owner, build := checkFixture(t)
	owner.result.Outcome, owner.result.Valid, owner.err = identity.CommitOutcomeNotCommitted, false, otp.ErrInvalidAttempt
	if status, out, _ := serveCheck(t, c, build("")); status != 403 || out.Valid || out.Error != "invalid_code" || out.CommitOutcome != "not_committed" {
		t.Fatal("wrong code disposition", status, out)
	}
	// A not-committed result without a well-formed command is no definite
	// denial: it may not have been counted.
	owner.result, owner.err = otp.CheckResult{CommandID: "not-a-command", Outcome: identity.CommitOutcomeNotCommitted}, otp.ErrInvalidAttempt
	if status, out, _ := serveCheck(t, c, build("")); status != 503 || out.Valid || out.CommitOutcome != "none" {
		t.Fatal("a not-committed result without a command was a definite denial", status, out)
	}
	// An outage without any commit outcome reports none.
	owner.result, owner.err = otp.CheckResult{}, identity.UnavailableError{}
	if status, out, _ := serveCheck(t, c, build("")); status != 503 || out.Valid || out.CommitOutcome != "none" {
		t.Fatal("an outage without an outcome claimed a possible commit", status, out)
	}
	// A possibly committed answer reports unknown, never none, whatever
	// command the owner reports: this check's own, a foreign one, a malformed
	// one or none. serveCheck refuses any response that names a command.
	own, _ := identity.NewCommandID()
	foreign, _ := identity.NewCommandID()
	for _, command := range []identity.CommandID{own, foreign, "not-a-command", ""} {
		for name, result := range map[string]struct {
			result otp.CheckResult
			err    error
		}{
			"committed with an error": {otp.CheckResult{CommandID: command, Outcome: identity.CommitOutcomeCommitted, Valid: true}, identity.UnavailableError{}},
			"committed but not valid": {otp.CheckResult{CommandID: command, Outcome: identity.CommitOutcomeCommitted}, nil},
			"unknown":                 {otp.CheckResult{CommandID: command, Outcome: identity.CommitOutcomeUnknown}, identity.UnavailableError{}},
		} {
			owner.result, owner.err = result.result, result.err
			if status, out, _ := serveCheck(t, c, build("")); status != 503 || out.Valid || out.Error != "unavailable" || out.CommitOutcome != "unknown" {
				t.Fatal(name, "with command", command, "did not report unknown", status, out)
			}
		}
	}
	// A valid committed check answers committed whatever command the owner
	// reports, as its schema promises.
	for _, command := range []identity.CommandID{foreign, "not-a-command", ""} {
		owner.result, owner.err = otp.CheckResult{CommandID: command, Outcome: identity.CommitOutcomeCommitted, Valid: true}, nil
		if status, out, _ := serveCheck(t, c, build("")); status != 200 || !out.Valid || out.CommitOutcome != "committed" {
			t.Fatal("a valid committed check with command", command, "did not answer committed", status, out)
		}
	}
	// In progress names no command either.
	owner.result, owner.err = otp.CheckResult{CommandID: foreign, Outcome: identity.CommitOutcomeInProgress}, nil
	if status, out, _ := serveCheck(t, c, build("")); status != 409 || out.Error != "in_progress" {
		t.Fatal("in-progress disposition", status, out)
	}
	if _, err := otphttp.NewCheckHandler(otphttp.CheckConfig{}); err == nil {
		t.Fatal("absent owners selected check")
	}
	if _, err := otphttp.NewCheckFeature(c); err != nil {
		t.Fatal(err)
	}
	_ = identityhttp.ErrInvalidInput
}

// limitedCheckRate rejects every atomic admission as an exhausted bucket.
type limitedCheckRate struct{ *shared }

func (*limitedCheckRate) AdmitAtomicStrict(_ context.Context, r ratelimit.AtomicBatchRequest) (ratelimit.AtomicBatchDecision, error) {
	out := ratelimit.AtomicBatchDecision{CommandID: r.CommandID, Decisions: make([]ratelimit.Decision, len(r.Requests))}
	for n, request := range r.Requests {
		out.Decisions[n] = ratelimit.Decision{Limit: request.Policy.Limit(), Reset: request.Now.Add(time.Minute), RetryAfter: time.Minute, Reason: ratelimit.ReasonLimited}
	}
	return out, ratelimit.ErrRejected
}

func TestCheckHTTPRateLimitChargesNothing(t *testing.T) {
	c, owner, build := checkFixture(t)
	_, ordinary, _ := fixture(t)
	rate, err := identityhttp.NewChallengeVerificationRateLimiter(identityhttp.ChallengeVerificationRateConfig{Shared: &limitedCheckRate{&shared{ordinary.backend}}, Namespace: "check-http", Key: [32]byte{4}, Now: time.Now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rate.Close() })
	c.Rate = rate
	status, out, header := serveCheck(t, c, build(""))
	if status != 429 || out.Error != "rate_limited" || out.Valid || header.Get("Retry-After") == "" || owner.calls != 0 {
		t.Fatal("rate-limited check", status, out.Error, header.Get("Retry-After"), owner.calls)
	}
}
