//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
)

type referencePhoneOTPCaptchaJourney struct {
	verifies       atomic.Int32
	flowID, sendID atomic.Value
	proved         atomic.Bool
}

type referencePhoneOTPCaptchaPolicy struct{}

func (referencePhoneOTPCaptchaPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if c.Request.Action == "identity.risk.captcha-issue" {
		operation, _ := c.Request.Attributes["identity.captcha.operation"].String()
		kind, _ := c.Request.Attributes["identity.captcha.flow-kind"].String()
		flow, _ := c.Request.Attributes["identity.captcha.pre-auth"].String()
		if c.PolicyRevision == 9 && c.Request.Tenant == otpTenant && c.Request.Subject.Kind == authorization.SubjectServiceAccount &&
			c.Request.Resource.Type == "identity.anonymous-flow" && string(c.Request.Resource.ID) == flow && flow != "" &&
			kind == string(risk.FlowPreAuth) && operation == "identity.phone.signin" {
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
		return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
	}
	return (referencePhoneSigninPolicy{}).Decide(ctx, c)
}

// Real registration, email confirmation and SMS phone enrollment precede the
// selected SMS-code signin; only the CAPTCHA provider is a synthetic callback.
func TestReferencePostgresPhoneOTPSigninCaptchaHTTPS(t *testing.T) {
	journey := &referencePhoneOTPCaptchaJourney{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, phoneEnrollment: true, phoneOTP: "browser", phoneOTPCaptcha: journey}, true)
	if !journey.proved.Load() {
		t.Fatal("selected phone OTP CAPTCHA consumer was skipped")
	}
}

func (j *referencePhoneOTPCaptchaJourney) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	key, err := risk.NewCaptchaReplayKey(1, bytes.Repeat([]byte{0x91}, 32))
	if err != nil {
		t.Fatal(err)
	}
	c.PhoneOTPSignin.Captcha = &reference.PhoneOTPSigninCaptchaConfiguration{
		ConfigurationID: "phone-otp-captcha-v1", Schema: "phone_otp_captcha",
		Replay:       risk.CaptchaReplayPolicyConfig{Provider: "turnstile", Site: "fixture", APIProfile: "siteverify/v0", ConfigurationVersion: "fixture-v1", MaxTokenBytes: 8192, Keys: []risk.CaptchaReplayKey{key}},
		EnvelopeKeys: map[string][]byte{"wrap": bytes.Repeat([]byte{0x92}, 32)}, CurrentEnvelopeKey: "wrap",
		Issuer: risk.CaptchaEvidenceIssuerConfig{API: "siteverify", Version: "v0", Tier: "free", Capabilities: risk.CaptchaCapabilities{Hostname: true}, Hostnames: []string{"example.invalid"}, Lifetime: time.Minute, Timeout: time.Second, Clock: func() time.Time { return time.Now().UTC() }, Keys: c.OTP.RiskKeys,
			Verify: func(ctx context.Context, r risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
				j.verifies.Add(1)
				flow, err := r.Flow.Bindings()
				flowID, _ := j.flowID.Load().(string)
				sendID, _ := j.sendID.Load().(string)
				if err != nil || ctx.Err() != nil || flow.Operation != "identity.phone.signin" || flow.Tenant != otpTenant || flow.AnonymousFlow != flowID || flow.PreAuthTransaction != flowID || flow.ChallengeID != sendID {
					t.Error("phone OTP CAPTCHA lost the original SMS-code flow")
					return risk.CaptchaObservation{}, risk.ErrInvalidEvidenceRequest
				}
				now := time.Now().UTC()
				observation := risk.CaptchaObservation{Flow: r.Flow, CommandID: r.CommandID, Provider: "turnstile", Site: "fixture", APIProfile: "siteverify/v0", ConfigurationVersion: "fixture-v1", API: "siteverify", Version: "v0", Tier: "free", Outcome: risk.CaptchaSolved, Hostname: risk.CaptchaString{Available: true, Value: "example.invalid"}, ObservedAt: now, ExpiresAt: now.Add(time.Minute)}
				switch string(r.Token) {
				case "rejected-proof":
					observation.Outcome = risk.CaptchaRejected
				case "foreign-proof":
					flow.AnonymousFlow = "foreign"
					observation.Flow, _ = risk.NewFlowContext(flow)
				}
				return observation, nil
			}},
	}
}

func (j *referencePhoneOTPCaptchaJourney) prove(t *testing.T, ctx context.Context, f liveStores, workers reference.WorkerSet, messages <-chan string, client *http.Client, base, origin string, user identity.UserID) {
	t.Helper()
	const number = "+12025550123"
	transport := *client
	transport.Jar = nil
	call := func(path string, body any, cookies []*http.Cookie, key, requestOrigin string) (*http.Response, []byte) {
		t.Helper()
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", requestOrigin)
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		response, err := transport.Do(r)
		if err != nil {
			t.Fatal("phone OTP CAPTCHA HTTPS request", err)
		}
		wire, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		closed := response.Body.Close()
		if err != nil || closed != nil || len(wire) > 16384 || response.Header.Get("Cache-Control") != "no-store" || bytes.Contains(wire, []byte(number)) || bytes.Contains(wire, []byte("solved-proof")) {
			t.Fatal("phone OTP CAPTCHA response bounds, cleanup or redaction")
		}
		return response, wire
	}
	if _, err := f.pool.Raw().Exec(ctx, `DELETE FROM public.rate_limit_states`); err != nil {
		t.Fatal("reset test-owned delivery budget", err)
	}
	r, wire := call("/v1/session/preauth-issue", map[string]any{"method": "phone-otp", "identifier": number, "remember": false}, nil, "", origin)
	var flow sessionhttp.PreAuthResponse
	if r.StatusCode != 200 || json.Unmarshal(wire, &flow) != nil || !flow.Issued || len(r.Cookies()) != 2 {
		t.Fatal("original phone OTP initiation failed", r.StatusCode)
	}
	browser := r.Cookies()
	r, wire = call("/v1/phone/send-signin", map[string]any{"flowID": flow.FlowID, "number": number}, browser, "phone-otp-captcha-send", origin)
	var sent otphttp.SendResponse
	if r.StatusCode != 202 || json.Unmarshal(wire, &sent) != nil || !sent.Accepted || sent.CommitOutcome != "committed" {
		t.Fatal("phone OTP send failed", r.StatusCode, sent.Error)
	}
	j.flowID.Store(string(flow.FlowID))
	j.sendID.Store(string(sent.CommandID))
	if out, err := workers.ProcessDeliveryOne(ctx, 1); err != nil || !out.Claimed {
		t.Fatal("real encrypted SMS delivery failed", err)
	}
	var code string
	select {
	case code = <-messages:
	case <-ctx.Done():
		t.Fatal("phone OTP SMS not delivered")
	}
	facts := func() [5]int {
		t.Helper()
		var out [5]int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT used_attempts FROM otp_store.challenges WHERE challenge_id=$1),(SELECT count(*) FROM otp_store.challenges WHERE state='finalized'),(SELECT count(*) FROM session_store.preauth_transactions WHERE state='consumed'),(SELECT count(*) FROM session_store.session_issuances),(SELECT count(*) FROM phone_otp_captcha.captcha_issued_evidence WHERE state='finalized')`, string(sent.CommandID)).Scan(&out[0], &out[1], &out[2], &out[3], &out[4]); err != nil {
			t.Fatal(err)
		}
		return out
	}
	initial := facts()
	body := map[string]any{"flowID": flow.FlowID, "sendCommandID": sent.CommandID, "code": code}
	// Every admitted signin attempt is counted by the selected velocity
	// profile before the provider is called; malformed and cross-origin
	// requests never reach admission.
	attempts := func() int {
		t.Helper()
		var n int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM risk_store.durable_counter_attempts`).Scan(&n); err != nil {
			t.Fatal("velocity attempts unavailable", err)
		}
		return n
	}
	refused := func(name string, requestOrigin string, verifies int32, want, charged int) {
		t.Helper()
		before := attempts()
		response, payload := call("/v1/phone/signin", body, browser, "", requestOrigin)
		if response.StatusCode != want || attempts() != before+charged {
			t.Fatal("phone OTP CAPTCHA refusal status or velocity charge changed", name, response.StatusCode, attempts()-before)
		}
		if len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" || facts() != initial || bytes.Contains(payload, []byte(code)) || j.verifies.Load() != verifies {
			t.Fatal("phone OTP CAPTCHA refusal changed state, charged the code or reached the provider", name, response.StatusCode, j.verifies.Load())
		}
	}
	// A missing token is malformed and reaches neither provider nor code.
	refused("missing", origin, 0, http.StatusBadRequest, 0)
	body["captchaToken"] = "solved-proof"
	refused("cross-origin", "https://foreign.invalid", 0, http.StatusForbidden, 0)
	// The retained OTP signin contract reports a provider rejection and a
	// foreign-flow observation as 503 with an unknown outcome, exactly as
	// the email OTP CAPTCHA route; each is one counted attempt.
	body["captchaToken"] = "rejected-proof"
	refused("rejected", origin, 1, http.StatusServiceUnavailable, 1)
	body["captchaToken"] = "foreign-proof"
	refused("foreign", origin, 2, http.StatusServiceUnavailable, 1)
	body["captchaToken"] = "solved-proof"
	r, wire = call("/v1/phone/signin", body, browser, "", origin)
	var signed otphttp.SigninResponse
	if r.StatusCode != 200 || json.Unmarshal(wire, &signed) != nil || !signed.SignedIn || signed.CommitOutcome != "committed" || signed.Recovery == nil || len(r.Cookies()) != 1 || r.Header.Get("X-CSRF-Token") == "" {
		t.Fatal("selected phone OTP CAPTCHA signin failed", r.StatusCode, signed.Error)
	}
	committed := [5]int{initial[0] + 1, initial[1] + 1, initial[2] + 1, initial[3] + 1, initial[4] + 1}
	if facts() != committed || j.verifies.Load() != 3 {
		t.Fatal("code, CAPTCHA evidence, original flow and session were not committed exactly once", facts(), committed)
	}
	var purpose, subject string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT purpose,user_id FROM session_store.session_issuances WHERE session_id=$1`, signed.SessionID).Scan(&purpose, &subject); err != nil || purpose != "identity.phone.signin" || subject != string(user) {
		t.Fatal("phone OTP CAPTCHA lost native issuance provenance", err)
	}
	r, wire = call("/v1/phone/signin/recover", map[string]any{"flowID": flow.FlowID, "recovery": signed.Recovery}, browser, "", origin)
	var history otphttp.SigninResponse
	if r.StatusCode != 200 || json.Unmarshal(wire, &history) != nil || history.SignedIn || history.SessionID != signed.SessionID || history.CommitOutcome != "committed" || len(r.Cookies()) != 0 || facts() != committed || j.verifies.Load() != 3 {
		t.Fatal("phone OTP CAPTCHA recovery repeated the provider or changed the outcome", r.StatusCode)
	}
	r, _ = call("/v1/phone/signin", body, browser, "", origin)
	if r.StatusCode == 200 || len(r.Cookies()) != 0 || facts() != committed || j.verifies.Load() != 3 {
		t.Fatal("consumed phone OTP flow repeated the provider or its effects", r.StatusCode)
	}
	if strings.Contains(string(wire), code) {
		t.Fatal("phone OTP CAPTCHA disclosed the code")
	}
	// The consumed provider response cannot sign in through a fresh flow:
	// a new pre-auth transaction, send and code still refuse it.
	r, wire = call("/v1/session/preauth-issue", map[string]any{"method": "phone-otp", "identifier": number, "remember": false}, nil, "", origin)
	var fresh sessionhttp.PreAuthResponse
	if r.StatusCode != 200 || json.Unmarshal(wire, &fresh) != nil || !fresh.Issued {
		t.Fatal("fresh phone OTP initiation failed", r.StatusCode)
	}
	freshBrowser := r.Cookies()
	if _, err := f.pool.Raw().Exec(ctx, `DELETE FROM public.rate_limit_states`); err != nil {
		t.Fatal("reset test-owned delivery budget", err)
	}
	// The same number is inside the code profile's 30s resend interval, which
	// the native owner judges on database time. Move this fixture's recorded
	// send history 31s into the past instead of waiting; the guard that keeps
	// production history monotonic is paused only for this one update.
	tx, err := f.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`ALTER TABLE otp_store.send_families DISABLE TRIGGER otp_send_family_guard`,
		`UPDATE otp_store.send_families SET sent_at=ARRAY(SELECT v-interval '31 seconds' FROM unnest(sent_at) WITH ORDINALITY AS x(v,n) ORDER BY n) WHERE tenant_id='` + string(otpTenant) + `'`,
		`ALTER TABLE otp_store.send_families ENABLE TRIGGER otp_send_family_guard`,
	} {
		if _, err := tx.Exec(ctx, statement); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("advance the fixture send history past the resend interval", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	r, wire = call("/v1/phone/send-signin", map[string]any{"flowID": fresh.FlowID, "number": number}, freshBrowser, "phone-otp-captcha-fresh", origin)
	var freshSent otphttp.SendResponse
	if r.StatusCode != 202 || json.Unmarshal(wire, &freshSent) != nil || !freshSent.Accepted {
		t.Fatal("fresh phone OTP send failed", r.StatusCode)
	}
	j.flowID.Store(string(fresh.FlowID))
	j.sendID.Store(string(freshSent.CommandID))
	if out, err := workers.ProcessDeliveryOne(ctx, 1); err != nil || !out.Claimed {
		t.Fatal("fresh SMS delivery failed", err)
	}
	var freshCode string
	select {
	case freshCode = <-messages:
	case <-ctx.Done():
		t.Fatal("fresh phone OTP SMS not delivered")
	}
	var sessions, evidence int
	count := func() (int, int) {
		t.Helper()
		var a, b int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.session_issuances),(SELECT count(*) FROM phone_otp_captcha.captcha_issued_evidence WHERE state='finalized')`).Scan(&a, &b); err != nil {
			t.Fatal(err)
		}
		return a, b
	}
	sessions, evidence = count()
	freshBody := map[string]any{"flowID": fresh.FlowID, "sendCommandID": freshSent.CommandID, "code": freshCode, "captchaToken": "solved-proof"}
	verifiesBefore, attemptsBefore := j.verifies.Load(), attempts()
	r, _ = call("/v1/phone/signin", freshBody, freshBrowser, "", origin)
	// Today the provider is still asked once before one-use evidence refuses
	// the consumed response (503, one counted attempt); the W3 CAPTCHA item
	// moves that single-use check before Verify.
	if afterSessions, afterEvidence := count(); r.StatusCode != http.StatusServiceUnavailable || j.verifies.Load() != verifiesBefore+1 || attempts() != attemptsBefore+1 || len(r.Cookies()) != 0 || afterSessions != sessions || afterEvidence != evidence {
		t.Fatal("a consumed CAPTCHA response signed in through a fresh flow", r.StatusCode, j.verifies.Load()-verifiesBefore, attempts()-attemptsBefore)
	}
	// Control: on the same fresh flow, send and code, only a new solved
	// response differs, and it signs in exactly once.
	freshBody["captchaToken"] = "solved-proof-2"
	r, wire = call("/v1/phone/signin", freshBody, freshBrowser, "", origin)
	var control otphttp.SigninResponse
	if afterSessions, afterEvidence := count(); r.StatusCode != 200 || json.Unmarshal(wire, &control) != nil || !control.SignedIn || len(r.Cookies()) != 1 || afterSessions != sessions+1 || afterEvidence != evidence+1 {
		t.Fatal("a new solved response did not sign in on the fresh flow", r.StatusCode, control.Error)
	}
	j.proved.Store(true)
}
