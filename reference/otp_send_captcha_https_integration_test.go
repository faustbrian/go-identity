//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	emailhttp "github.com/faustbrian/go-identity/http/email"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
)

type referenceOTPSendCaptchaHTTPSJourney struct {
	verifies atomic.Int32
	// The browser flow currently sending; the provider must see only it.
	flow atomic.Value
	// signin also selects OTP signin CAPTCHA in the same graph; sendID is the
	// send that signin consumes.
	signin bool
	sendID atomic.Value
}

type referenceOTPSendCaptchaHTTPSPolicy struct{}

func (referenceOTPSendCaptchaHTTPSPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if c.Request.Action == "identity.risk.captcha-issue" {
		operation, _ := c.Request.Attributes["identity.captcha.operation"].String()
		kind, _ := c.Request.Attributes["identity.captcha.flow-kind"].String()
		flow, _ := c.Request.Attributes["identity.captcha.pre-auth"].String()
		if c.PolicyRevision == 9 && c.Request.Tenant == otpTenant && c.Request.Subject.Kind == authorization.SubjectServiceAccount &&
			c.Request.Subject.ID == "AAAAAAAAAAAAAAAAAAAAAw" && c.Request.Resource.Type == "identity.anonymous-flow" &&
			string(c.Request.Resource.ID) == flow && flow != "" && kind == string(risk.FlowPreAuth) && (operation == "identity.otp.send" || operation == "identity.otp.signin") {
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
		return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
	}
	return (referenceRegistrationPolicy{}).Decide(ctx, c)
}

func TestReferencePostgresOTPSendCaptchaHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, emailSignin: "captcha", otpSendCaptcha: &referenceOTPSendCaptchaHTTPSJourney{}})
}

// OTP send and OTP signin CAPTCHA composed in one graph on shared storage.
func TestReferencePostgresOTPCaptchaCombinedHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, emailSignin: "captcha", otpSendCaptcha: &referenceOTPSendCaptchaHTTPSJourney{signin: true}})
}

// signinProfile is the OTP signin CAPTCHA profile on the same storage.
func (j *referenceOTPSendCaptchaHTTPSJourney) signinProfile(send reference.OTPSendCaptchaConfiguration) reference.OTPSigninCaptchaConfiguration {
	profile := reference.OTPSigninCaptchaConfiguration(send)
	profile.ConfigurationID = "otp-signin-captcha-https-v1"
	return profile
}

func (j *referenceOTPSendCaptchaHTTPSJourney) configure(t *testing.T, c reference.StoreConfiguration) reference.OTPSendCaptchaConfiguration {
	t.Helper()
	key, err := risk.NewCaptchaReplayKey(1, bytes.Repeat([]byte{0x91}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return reference.OTPSendCaptchaConfiguration{
		ConfigurationID: "otp-send-captcha-https-v1", Schema: "otp_send_captcha",
		Replay:       risk.CaptchaReplayPolicyConfig{Provider: "turnstile", Site: "fixture", APIProfile: "siteverify/v0", ConfigurationVersion: "fixture-v1", MaxTokenBytes: 8192, Keys: []risk.CaptchaReplayKey{key}},
		EnvelopeKeys: map[string][]byte{"wrap": bytes.Repeat([]byte{0x92}, 32)}, CurrentEnvelopeKey: "wrap",
		Issuer: risk.CaptchaEvidenceIssuerConfig{API: "siteverify", Version: "v0", Tier: "free", Capabilities: risk.CaptchaCapabilities{Hostname: true}, Hostnames: []string{"example.invalid"}, Lifetime: time.Minute, Timeout: time.Second, Clock: func() time.Time { return time.Now().UTC() }, Keys: c.OTP.RiskKeys,
			Verify: func(ctx context.Context, r risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
				j.verifies.Add(1)
				flow, err := r.Flow.Bindings()
				current, _ := j.flow.Load().(string)
				challenge := flow.AnonymousFlow
				if j.signin && flow.Operation == "identity.otp.signin" {
					challenge, _ = j.sendID.Load().(string)
				} else if flow.Operation != "identity.otp.send" {
					challenge = ""
				}
				if err != nil || ctx.Err() != nil || flow.Tenant != otpTenant || flow.AnonymousFlow == "" || flow.AnonymousFlow != current ||
					flow.PreAuthTransaction != flow.AnonymousFlow || challenge == "" || flow.ChallengeID != challenge || flow.Subject != "" || flow.Session != "" || flow.Actor != "" {
					t.Error("HTTPS native send CAPTCHA lost the original browser flow")
					return risk.CaptchaObservation{}, risk.ErrInvalidEvidenceRequest
				}
				if string(r.Token) == "outage-proof" {
					return risk.CaptchaObservation{}, context.DeadlineExceeded
				}
				now := time.Now().UTC()
				outcome := risk.CaptchaSolved
				if string(r.Token) == "rejected-proof" {
					outcome = risk.CaptchaRejected
				}
				return risk.CaptchaObservation{Flow: r.Flow, CommandID: r.CommandID, Provider: "turnstile", Site: "fixture", APIProfile: "siteverify/v0", ConfigurationVersion: "fixture-v1", API: "siteverify", Version: "v0", Tier: "free", Outcome: outcome, Hostname: risk.CaptchaString{Available: true, Value: "example.invalid"}, ObservedAt: now, ExpiresAt: now.Add(time.Minute)}, nil
			}},
	}
}

func (j *referenceOTPSendCaptchaHTTPSJourney) prove(t *testing.T, ctx context.Context, f liveStores, workers reference.WorkerSet, client *http.Client, base, origin string, messages <-chan string, server *reference.Server) {
	t.Helper()
	transport := *client
	transport.Jar = nil
	invoke := func(path string, body any, key string, cookies []*http.Cookie) (*http.Response, []byte) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(wire)
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", origin)
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("Reference OTP send CAPTCHA HTTPS exchange", err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(payload) > 16384 || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("unbounded, unverified or cacheable HTTPS response")
		}
		return response, payload
	}
	issue := func(body any) (sessionhttp.PreAuthResponse, []*http.Cookie) {
		t.Helper()
		response, wire := invoke("/v1/session/preauth-issue", body, "", nil)
		var flow sessionhttp.PreAuthResponse
		if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &flow) != nil || !flow.Issued || flow.CommitOutcome != "committed" {
			t.Fatal("native original browser issuance", response.StatusCode)
		}
		return flow, response.Cookies()
	}
	var document struct {
		Paths map[string]struct {
			Post struct {
				RequestBody struct {
					Content map[string]struct {
						Schema struct {
							Required   []string
							Properties map[string]struct{ WriteOnly bool }
						}
					}
				}
			}
		}
	}
	if err := json.Unmarshal(server.OpenAPI().JSON(), &document); err != nil {
		t.Fatal(err)
	}
	requestSchema := document.Paths["/v1/otp/send"].Post.RequestBody.Content["application/json"].Schema
	if !slices.Contains(requestSchema.Required, "captchaToken") || !requestSchema.Properties["captchaToken"].WriteOnly {
		t.Fatal("selected Reference server did not advertise required secret CAPTCHA token")
	}

	registration, registrationCookies := issue(map[string]string{"method": "signup"})
	response, wire := invoke("/v1/password/signup", map[string]any{"flowID": registration.FlowID, "email": "registered@example.invalid", "password": "synthetic-registration-password", "callbackURL": origin + "/confirm"}, "otp-send-captcha-https-signup", registrationCookies)
	var registered passwordhttp.SignupResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &registered) != nil || !registered.VerificationRequired || registered.CommitOutcome != "committed" {
		t.Fatal("genuine native signup", response.StatusCode)
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal(err)
	}
	var link string
	select {
	case link = <-messages:
	case <-ctx.Done():
		t.Fatal("verification delivery absent")
	}
	callback, err := url.Parse(link)
	if err != nil || callback.Query().Get("token") == "" {
		t.Fatal("native verification message malformed")
	}
	response, wire = invoke("/v1/email/verification-confirm", map[string]string{"token": callback.Query().Get("token"), "callback": origin + "/confirm", "commandID": string(commandIDForReference(t))}, "", nil)
	var confirmed emailhttp.ConfirmationResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &confirmed) != nil || !confirmed.Confirmed || confirmed.Address == nil {
		t.Fatal("genuine native verification", response.StatusCode)
	}

	// Real challenges, OTP delivery intents, finalized send CAPTCHA evidence.
	facts := func() [3]int {
		t.Helper()
		var out [3]int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM otp_store.challenges WHERE NOT decoy),(SELECT count(*) FROM identity.delivery_intents WHERE purpose='otp-signin'),
(SELECT count(*) FROM otp_send_captcha.captcha_issued_evidence WHERE state='finalized' AND consumer_purpose='identity.otp.send' AND terminal_at<expires_at)`).Scan(&out[0], &out[1], &out[2]); err != nil {
			t.Fatal(err)
		}
		return out
	}
	// Native velocity attempts for the send: every admission attempt is
	// counted, including a released same-key retry; a committed replay is not.
	attempts := func() int {
		t.Helper()
		var n int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM risk_store.durable_counter_attempts`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	type outcome struct {
		status int
		sent   otphttp.SendResponse
	}
	send := func(flow sessionhttp.PreAuthResponse, browser []*http.Cookie, address, token, key string) outcome {
		t.Helper()
		j.flow.Store(string(flow.FlowID))
		body := map[string]any{"flowID": flow.FlowID, "email": address}
		if token != "" {
			body["captchaToken"] = token
		}
		response, wire := invoke("/v1/otp/send", body, key, browser)
		var sent otphttp.SendResponse
		if json.Unmarshal(wire, &sent) != nil || len(response.Cookies()) != 0 || bytes.Contains(wire, []byte(address)) || token != "" && bytes.Contains(wire, []byte(token)) {
			t.Fatal("send response malformed or disclosed custody", response.StatusCode)
		}
		return outcome{status: response.StatusCode, sent: sent}
	}
	public := func(o outcome) outcome {
		o.sent.CommandID = ""
		return o
	}
	known, knownBrowser := issue(map[string]bool{"remember": false})
	unknown, unknownBrowser := issue(map[string]bool{"remember": false})
	initial := facts()

	// Missing token: rejected by the selected wire before any provider call,
	// identically for a known and an absent recipient.
	missingKnown := send(known, knownBrowser, "registered@example.invalid", "", "otp-send-captcha-missing-known")
	missingUnknown := send(unknown, unknownBrowser, "absent@example.invalid", "", "otp-send-captcha-missing-unknown")
	if missingKnown.status != http.StatusBadRequest || public(missingKnown) != public(missingUnknown) || j.verifies.Load() != 0 || facts() != initial {
		t.Fatal("missing CAPTCHA reached the provider or delivery, or revealed the recipient", missingKnown.status, missingUnknown.status)
	}

	// A provider outage is a retryable failure that keeps its live lease: an
	// immediate same-key attempt is in progress and reaches no provider.
	counted := attempts()
	outageKnown := send(known, knownBrowser, "registered@example.invalid", "outage-proof", "otp-send-captcha-outage-known")
	// Separate absent mailboxes keep each recipient within the shared
	// per-identifier delivery budget across every row.
	outageUnknown := send(unknown, unknownBrowser, "absent-outage@example.invalid", "outage-proof", "otp-send-captcha-outage-unknown")
	if outageKnown.status != http.StatusServiceUnavailable || outageKnown.sent.Accepted || public(outageKnown) != public(outageUnknown) || j.verifies.Load() != 2 || facts() != initial {
		t.Fatal("provider outage was not a retryable effect-free failure, or revealed the recipient", public(outageKnown), public(outageUnknown), j.verifies.Load(), facts(), initial)
	}
	if attempts() != counted+2 {
		t.Fatal("outage attempts were not counted")
	}
	// One held row: the transport delivery budget is ten sends per IP an hour.
	held := send(known, knownBrowser, "registered@example.invalid", "solved-proof-held", "otp-send-captcha-outage-known")
	if held.status != http.StatusConflict || held.sent.CommitOutcome != "in_progress" || j.verifies.Load() != 2 || facts() != initial {
		t.Fatal("provider outage released its lease", public(held))
	}

	// A provider rejection is a definite denial before any send effect that
	// releases its own lease, so the same key succeeds at once with a
	// corrected token. Both recipients behave alike.
	rejectedKnown := send(known, knownBrowser, "registered@example.invalid", "rejected-proof", "otp-send-captcha-known")
	rejectedUnknown := send(unknown, unknownBrowser, "absent@example.invalid", "rejected-proof", "otp-send-captcha-unknown")
	if rejectedKnown.status != http.StatusForbidden || rejectedKnown.sent.Accepted || rejectedKnown.sent.CommitOutcome != "not_committed" || rejectedKnown.sent.Error != "captcha_rejected" ||
		public(rejectedKnown) != public(rejectedUnknown) || j.verifies.Load() != 4 || facts() != initial {
		t.Fatal("rejected CAPTCHA was not a definite effect-free denial, or revealed the recipient", public(rejectedKnown), public(rejectedUnknown), j.verifies.Load(), facts(), initial)
	}
	if attempts() != counted+4 {
		t.Fatal("held or rejected attempts were miscounted", attempts()-counted)
	}

	// Corrected token under the same key: exactly one delivery and one
	// finalized evidence.
	accepted := send(known, knownBrowser, "registered@example.invalid", "solved-proof-known", "otp-send-captcha-known")
	if accepted.status != http.StatusAccepted || !accepted.sent.Accepted || accepted.sent.CommitOutcome != "committed" || accepted.sent.CommandID == "" || j.verifies.Load() != 5 {
		t.Fatal("corrected token under the rejected key did not send at once", accepted.status)
	}
	if attempts() != counted+5 {
		t.Fatal("released same-key retry was not counted by send velocity")
	}
	delivered := facts()
	if delivered != [3]int{initial[0] + 1, initial[1] + 1, initial[2] + 1} {
		t.Fatal("valid CAPTCHA send did not commit one challenge, delivery and evidence", delivered, initial)
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal(err)
	}
	var code string
	select {
	case code = <-messages:
		if code == "" {
			t.Fatal("OTP delivery empty")
		}
	case <-ctx.Done():
		t.Fatal("OTP delivery absent")
	}

	// Same-key retry restores the original outcome without a second provider
	// call, challenge, delivery or evidence, even with another token.
	retry := send(known, knownBrowser, "registered@example.invalid", "different-proof", "otp-send-captcha-known")
	if retry != accepted || j.verifies.Load() != 5 || facts() != delivered || attempts() != counted+5 {
		t.Fatal("same-key retry repeated provider work, effects or velocity", retry.status)
	}

	// A consumed provider response is refused under a fresh key.
	// Another mailbox keeps this row clear of the delivery budget, so the
	// refusal comes from native CAPTCHA replay protection.
	replayed := send(known, knownBrowser, "replayed@example.invalid", "solved-proof-known", "otp-send-captcha-replayed")
	if replayed.status == http.StatusAccepted || replayed.status == http.StatusTooManyRequests || replayed.sent.Accepted || facts() != delivered {
		t.Fatal("replayed CAPTCHA response sent again", replayed.status)
	}
	verified := j.verifies.Load()

	decoys := func() int {
		t.Helper()
		var n int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM otp_store.challenges WHERE decoy`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// Absent recipient: the same wire outcome and the same one finalized
	// evidence, with no real challenge or delivery, only one decoy challenge.
	suppressed := send(unknown, unknownBrowser, "absent@example.invalid", "solved-proof-unknown", "otp-send-captcha-unknown")
	if public(suppressed) != public(accepted) || suppressed.sent.CommandID == "" || j.verifies.Load() != verified+1 || facts() != [3]int{delivered[0], delivered[1], delivered[2] + 1} || decoys() != 1 {
		t.Fatal("suppressed send CAPTCHA behaviour revealed the recipient", suppressed.status, facts(), decoys())
	}
	// The decoy is not yet past expiry and grace, so the purge keeps it.
	if purged, err := workers.PurgeExpiredOTPDecoys(ctx, 256); err != nil || purged != 0 || decoys() != 1 {
		t.Fatal("decoy purge removed a live decoy", purged, err)
	}
	retry = send(unknown, unknownBrowser, "absent@example.invalid", "different-proof", "otp-send-captcha-unknown")
	if retry != suppressed || j.verifies.Load() != verified+1 {
		t.Fatal("suppressed same-key retry repeated provider work", retry.status)
	}
	if attempts() != counted+7 {
		t.Fatal("replayed or suppressed attempts were miscounted", attempts()-counted)
	}

	// The delivered code signs in: the consuming signin reads the CAPTCHA
	// send's challenge through the custody strip path.
	signinBody := map[string]any{"flowID": known.FlowID, "sendCommandID": accepted.sent.CommandID, "code": code}
	if j.signin {
		// The combined graph requires the signin token too; the send's
		// consumed response is refused, a fresh one signs in.
		j.flow.Store(string(known.FlowID))
		j.sendID.Store(string(accepted.sent.CommandID))
		signinBody["captchaToken"] = "solved-proof-known"
		before := j.verifies.Load()
		refused, refusedWire := invoke("/v1/otp/signin", signinBody, "", knownBrowser)
		var denied otphttp.SigninResponse
		_ = json.Unmarshal(refusedWire, &denied)
		// The loopback provider accepts the response again, as no real one
		// would; the single-use evidence store then refuses the reuse at
		// issuance, after that one provider call, with no session. A queued
		// follow-up checks single use before Verify, making this a 403
		// without the provider call.
		if refused.StatusCode != http.StatusServiceUnavailable || denied.Error != "unavailable" || denied.SignedIn || len(refused.Cookies()) != 0 || j.verifies.Load() != before+1 {
			t.Fatal("the send's consumed provider response was not refused without a session", refused.StatusCode, denied.Error, len(refused.Cookies()), j.verifies.Load()-before)
		}
		signinBody["captchaToken"] = "solved-proof-signin"
	}
	response, wire = invoke("/v1/otp/signin", signinBody, "", knownBrowser)
	var signed otphttp.SigninResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &signed) != nil || !signed.SignedIn || signed.CommitOutcome != "committed" || len(response.Cookies()) != 1 {
		t.Fatal("delivered code from the CAPTCHA send did not sign in", response.StatusCode, string(wire))
	}
}
