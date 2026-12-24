package mfahttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

const securityKeyTestVerifyCommand identity.CommandID = "AAAAAAAAAAAAAAAAAAAAAg"

const (
	securityKeyTestCeremony = "AAAAAAAAAAAAAAAAAAAABA"
	securityKeyTestResponse = `{"id":"credential","response":{"clientDataJSON":"e30"}}`
)

// This port tests transport conservation, not WebAuthn or SQL atomicity.
type securityKeyVerifyOwner struct {
	last   mfa.SecurityKeyVerifyRequest
	result mfa.SecurityKeyVerifyResult
	err    error
	calls  int
}

func (*securityKeyVerifyOwner) BeginEnrollment(context.Context, mfa.SecurityKeyOptionsRequest) (mfa.SecurityKeyOptionsResult, error) {
	panic("unused")
}

func (o *securityKeyVerifyOwner) VerifyEnrollment(ctx context.Context, r mfa.SecurityKeyVerifyRequest) (mfa.SecurityKeyVerifyResult, error) {
	o.calls++
	if _, ok := ctx.Deadline(); !ok {
		panic("unbounded verify")
	}
	o.last = r
	return o.result, o.err
}

func securityKeyVerifyFixture(t *testing.T) (SecurityKeyVerifyConfig, *securityKeyVerifyOwner, *enableReader, *enableClock, *http.Request) {
	t.Helper()
	base, _, reader, clock, r := enableFixture(t)
	rate, err := identityhttp.NewChallengeVerificationRateLimiter(identityhttp.ChallengeVerificationRateConfig{Shared: &strictRate{}, Namespace: "security-key-verify-test", Key: [32]byte{5}, Now: clock.Now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rate.Close() })
	owner := &securityKeyVerifyOwner{result: mfa.SecurityKeyVerifyResult{CommandID: securityKeyTestVerifyCommand, Outcome: identity.CommitOutcomeCommitted, FactorID: "factor-a", Activated: true}}
	c := SecurityKeyVerifyConfig{Network: base.Network, Sessions: base.Sessions, Enrollment: owner, Rate: rate, Cookie: base.Cookie, Origin: "https://tenant.example", ChallengeLifetime: 5 * time.Minute, PolicyRevision: 1, Now: base.Now, MaximumDuration: time.Second}
	r.URL.Path = "/v1/mfa/security-key-register-verify"
	r.RequestURI = r.URL.RequestURI()
	r.Header.Del("Idempotency-Key")
	payload := `{"commandID":"` + string(securityKeyTestVerifyCommand) + `","ceremonyID":"` + securityKeyTestCeremony + `","response":` + securityKeyTestResponse + `}`
	r.Body, r.ContentLength = ioBody(payload), int64(len(payload))
	return c, owner, reader, clock, r
}

func serveSecurityKeyVerify(t *testing.T, c SecurityKeyVerifyConfig, r *http.Request) (*httptest.ResponseRecorder, map[string]json.RawMessage) {
	t.Helper()
	h, err := NewSecurityKeyVerifyHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	w.Header().Set("Set-Cookie", "injected")
	h.ServeHTTP(w, r)
	if w.Header().Get("Set-Cookie") != "" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("credential or cache boundary escaped")
	}
	var out map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal("response not JSON", w.Body.String())
	}
	return w, out
}

func TestSecurityKeyVerifyHTTPRequiresNativeComposition(t *testing.T) {
	if handler, err := NewSecurityKeyVerifyHandler(SecurityKeyVerifyConfig{}); err == nil || handler != nil {
		t.Fatal("unconfigured security-key verify acquired mutation authority")
	}
	c, _, _, _, _ := securityKeyVerifyFixture(t)
	for _, lifetime := range []time.Duration{0, time.Millisecond, 16 * time.Minute} {
		c.ChallengeLifetime = lifetime
		if handler, err := NewSecurityKeyVerifyHandler(c); err == nil || handler != nil {
			t.Fatal("unbounded ceremony lifetime accepted", lifetime)
		}
	}
}

func TestSecurityKeyVerifyHTTPFeatureSharesEnrollmentSession(t *testing.T) {
	c, _, _, _, _ := securityKeyVerifyFixture(t)
	options, _, _, _, _, _ := securityKeyOptionsFixture(t)
	options.Sessions, options.Cookie = c.Sessions, c.Cookie
	f, err := NewFeature(FeatureConfig{SecurityKeyOptions: &options, SecurityKeyVerify: &c})
	if err != nil {
		t.Fatal(err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{f}})
	if err != nil || len(operations) != 2 {
		t.Fatal("selection exposed missing or unrelated routes", err)
	}
}

func TestSecurityKeyVerifyHTTPConservesClientCommand(t *testing.T) {
	for _, mode := range []string{"fresh", "replay", "foreign-command", "both-flags"} {
		t.Run(mode, func(t *testing.T) {
			c, owner, _, _, r := securityKeyVerifyFixture(t)
			switch mode {
			case "replay":
				owner.result.Activated, owner.result.Replayed = false, true
			case "foreign-command":
				owner.result.CommandID = "AAAAAAAAAAAAAAAAAAAACA"
			case "both-flags":
				owner.result.Replayed = true
			}
			w, out := serveSecurityKeyVerify(t, c, r)
			l := owner.last
			if owner.calls != 1 || l.CommandID != securityKeyTestVerifyCommand || l.CeremonyID != securityKeyTestCeremony || string(l.Response) != securityKeyTestResponse || l.TenantID != "tenant-a" || l.Session.Token() == "" || l.CSRFToken == (session.CSRFToken{}) || string(l.Caller.Request.Action) != securityKeyVerifyOperation || string(l.Caller.Request.Subject.ID) != "user-a" || l.Origin != "https://tenant.example" || l.Network != "198.51.100.7" {
				t.Fatal("native cookie custody or client command not conserved")
			}
			switch mode {
			case "fresh":
				if w.Code != http.StatusOK || string(out["activated"]) != "true" || string(out["replayed"]) != "false" || string(out["factorID"]) != `"factor-a"` {
					t.Fatal("fresh confirmation not reported", w.Code, w.Body.String())
				}
			case "replay":
				if w.Code != http.StatusOK || string(out["activated"]) != "false" || string(out["replayed"]) != "true" {
					t.Fatal("replay not reported as metadata", w.Code, w.Body.String())
				}
			default:
				// An inconsistent committed result is an unknown outcome for
				// the client's own command: repeat the same request.
				if w.Code != http.StatusAccepted || string(out["commitOutcome"]) != `"unknown"` || string(out["commandID"]) != `"`+string(securityKeyTestVerifyCommand)+`"` {
					t.Fatal("inconsistent native result not answered unknown", w.Code, w.Body.String())
				}
			}
		})
	}
}

func TestSecurityKeyVerifyHTTPMapsOwnerOutcomes(t *testing.T) {
	id := securityKeyTestVerifyCommand
	for name, tc := range map[string]struct {
		result  mfa.SecurityKeyVerifyResult
		err     error
		status  int
		outcome string
	}{
		"refused":         {err: identity.ForbiddenError{}, status: 403, outcome: "none"},
		"proof denied":    {result: mfa.SecurityKeyVerifyResult{CommandID: id}, err: identity.ProofDeniedError{}, status: 403, outcome: "none"},
		"rate limited":    {result: mfa.SecurityKeyVerifyResult{CommandID: id, Outcome: identity.CommitOutcomeNotCommitted}, err: identity.ForbiddenError{}, status: 403, outcome: "not_committed"},
		"changed request": {result: mfa.SecurityKeyVerifyResult{CommandID: id}, err: identity.ConflictError{CommandID: id}, status: 409, outcome: "conflict"},
		"in progress":     {result: mfa.SecurityKeyVerifyResult{CommandID: id, Outcome: identity.CommitOutcomeInProgress}, err: identity.InProgressError{CommandID: id, RetryAfter: time.Second}, status: 202, outcome: "in_progress"},
		"unknown":         {result: mfa.SecurityKeyVerifyResult{CommandID: id, Outcome: identity.CommitOutcomeUnknown}, err: identity.UnknownCommitError{CommandID: id}, status: 202, outcome: "unknown"},
		"replayed abort":  {result: mfa.SecurityKeyVerifyResult{CommandID: id, Outcome: identity.CommitOutcomeNotCommitted, Replayed: true}, err: identity.NotCommittedError{CommandID: id}, status: 503, outcome: "not_committed"},
		"invalid":         {err: identity.InvalidInputError{Field: "security_key_response"}, status: 400, outcome: "none"},
		"digest outage":   {result: mfa.SecurityKeyVerifyResult{CommandID: id, Outcome: identity.CommitOutcomeUnknown}, err: identity.UnavailableError{}, status: 202, outcome: "unknown"},
	} {
		t.Run(name, func(t *testing.T) {
			c, owner, _, _, r := securityKeyVerifyFixture(t)
			owner.result, owner.err = tc.result, tc.err
			w, out := serveSecurityKeyVerify(t, c, r)
			if w.Code != tc.status || string(out["commitOutcome"]) != `"`+tc.outcome+`"` {
				t.Fatal("owner outcome mapped wrongly", w.Code, w.Body.String())
			}
			if _, has := out["activated"]; has {
				t.Fatal("refused outcome reported activation")
			}
		})
	}
}

func TestSecurityKeyVerifyHTTPRejectsHostileInputBeforeOwners(t *testing.T) {
	body := func(command, ceremony, response string) string {
		return `{"commandID":"` + command + `","ceremonyID":"` + ceremony + `","response":` + response + `}`
	}
	for _, mode := range []string{"origin", "authorization", "idempotency-key", "csrf", "cookie", "unknown-field", "missing-response", "array-response", "same-ids", "bad-command", "query", "method", "tenant", "oversized"} {
		t.Run(mode, func(t *testing.T) {
			c, owner, reader, _, r := securityKeyVerifyFixture(t)
			switch mode {
			case "origin":
				r.Header.Set("Origin", "https://foreign.example")
			case "authorization":
				r.Header.Set("Authorization", "Bearer forbidden")
			case "idempotency-key":
				r.Header.Set("Idempotency-Key", "forbidden-key")
			case "csrf":
				r.Header.Del("X-CSRF-Token")
			case "cookie":
				r.Header.Del("Cookie")
			case "unknown-field":
				setSecurityKeyBody(r, `{"commandID":"`+string(securityKeyTestVerifyCommand)+`","ceremonyID":"`+securityKeyTestCeremony+`","response":{},"userID":"x"}`)
			case "missing-response":
				setSecurityKeyBody(r, `{"commandID":"`+string(securityKeyTestVerifyCommand)+`","ceremonyID":"`+securityKeyTestCeremony+`"}`)
			case "array-response":
				setSecurityKeyBody(r, body(string(securityKeyTestVerifyCommand), securityKeyTestCeremony, `[1]`))
			case "same-ids":
				setSecurityKeyBody(r, body(securityKeyTestCeremony, securityKeyTestCeremony, securityKeyTestResponse))
			case "bad-command":
				setSecurityKeyBody(r, body("not-a-command", securityKeyTestCeremony, securityKeyTestResponse))
			case "query":
				r.URL.RawQuery = "x=1"
			case "method":
				r.Method = http.MethodGet
			case "tenant":
				r.Host = "foreign.example"
			case "oversized":
				setSecurityKeyBody(r, body(string(securityKeyTestVerifyCommand), securityKeyTestCeremony, `{"x":"`+strings.Repeat("a", 8192)+`"}`))
			}
			h, err := NewSecurityKeyVerifyHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code == http.StatusOK || reader.calls != 0 || owner.calls != 0 {
				t.Fatal("hostile input reached owner", mode, w.Code)
			}
		})
	}
}

func setSecurityKeyBody(r *http.Request, payload string) {
	r.Body, r.ContentLength = ioBody(payload), int64(len(payload))
}
