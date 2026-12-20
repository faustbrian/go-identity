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
	"github.com/faustbrian/go-identity/session"
)

type referenceOTPSigninCaptchaHTTPSJourney struct {
	verifies       atomic.Int32
	flowID, sendID string
}

type referenceOTPSigninCaptchaHTTPSPolicy struct{}

func (referenceOTPSigninCaptchaHTTPSPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if c.Request.Action == "identity.risk.captcha-issue" {
		operation, _ := c.Request.Attributes["identity.captcha.operation"].String()
		kind, _ := c.Request.Attributes["identity.captcha.flow-kind"].String()
		flow, _ := c.Request.Attributes["identity.captcha.pre-auth"].String()
		if c.PolicyRevision == 9 && c.Request.Tenant == otpTenant && c.Request.Subject.Kind == authorization.SubjectServiceAccount &&
			c.Request.Subject.ID == "AAAAAAAAAAAAAAAAAAAAAw" && c.Request.Resource.Type == "identity.anonymous-flow" &&
			string(c.Request.Resource.ID) == flow && flow != "" && kind == string(risk.FlowPreAuth) && operation == "identity.otp.signin" {
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
		return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
	}
	return (referenceRegistrationPolicy{}).Decide(ctx, c)
}

func TestReferencePostgresOTPSigninCaptchaHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, emailSignin: "captcha", otpSigninCaptcha: &referenceOTPSigninCaptchaHTTPSJourney{}})
}

func (j *referenceOTPSigninCaptchaHTTPSJourney) configure(t *testing.T, c reference.StoreConfiguration) reference.OTPSigninCaptchaConfiguration {
	t.Helper()
	key, err := risk.NewCaptchaReplayKey(1, bytes.Repeat([]byte{0x81}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return reference.OTPSigninCaptchaConfiguration{
		ConfigurationID: "otp-captcha-https-v1", Schema: "otp_captcha",
		Replay:       risk.CaptchaReplayPolicyConfig{Provider: "turnstile", Site: "fixture", APIProfile: "siteverify/v0", ConfigurationVersion: "fixture-v1", MaxTokenBytes: 8192, Keys: []risk.CaptchaReplayKey{key}},
		EnvelopeKeys: map[string][]byte{"wrap": bytes.Repeat([]byte{0x82}, 32)}, CurrentEnvelopeKey: "wrap",
		Issuer: risk.CaptchaEvidenceIssuerConfig{API: "siteverify", Version: "v0", Tier: "free", Capabilities: risk.CaptchaCapabilities{Hostname: true}, Hostnames: []string{"example.invalid"}, Lifetime: time.Minute, Timeout: time.Second, Clock: func() time.Time { return time.Now().UTC() }, Keys: c.OTP.RiskKeys,
			Verify: func(ctx context.Context, r risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
				j.verifies.Add(1)
				flow, err := r.Flow.Bindings()
				if err != nil || ctx.Err() != nil || flow.Operation != "identity.otp.signin" || flow.Tenant != otpTenant || flow.AnonymousFlow != j.flowID || flow.PreAuthTransaction != j.flowID || flow.ChallengeID != j.sendID {
					t.Error("HTTPS native CAPTCHA lost the original consuming flow")
					return risk.CaptchaObservation{}, risk.ErrInvalidEvidenceRequest
				}
				now := time.Now().UTC()
				observation := risk.CaptchaObservation{Flow: r.Flow, CommandID: r.CommandID, Provider: "turnstile", Site: "fixture", APIProfile: "siteverify/v0", ConfigurationVersion: "fixture-v1", API: "siteverify", Version: "v0", Tier: "free", Outcome: risk.CaptchaSolved, Hostname: risk.CaptchaString{Available: true, Value: "example.invalid"}, ObservedAt: now, ExpiresAt: now.Add(time.Minute)}
				if string(r.Token) == "foreign-proof" {
					flow.AnonymousFlow = "foreign"
					observation.Flow, _ = risk.NewFlowContext(flow)
				}
				return observation, nil
			}},
	}
}

func (j *referenceOTPSigninCaptchaHTTPSJourney) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, messages <-chan string, server *reference.Server) {
	t.Helper()
	transport := *client
	transport.Jar = nil
	invoke := func(path string, body any, key, requestOrigin string, cookies []*http.Cookie) (*http.Response, []byte) {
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
		request.Header.Set("Origin", requestOrigin)
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("Reference OTP CAPTCHA HTTPS exchange", err)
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
		response, wire := invoke("/v1/session/preauth-issue", body, "", origin, nil)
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
	requestSchema := document.Paths["/v1/otp/signin"].Post.RequestBody.Content["application/json"].Schema
	if !slices.Contains(requestSchema.Required, "captchaToken") || !requestSchema.Properties["captchaToken"].WriteOnly {
		t.Fatal("selected Reference server did not advertise required secret CAPTCHA token")
	}

	registration, registrationCookies := issue(map[string]string{"method": "signup"})
	response, wire := invoke("/v1/password/signup", map[string]any{"flowID": registration.FlowID, "email": "registered@example.invalid", "password": "synthetic-registration-password", "callbackURL": origin + "/confirm"}, "otp-captcha-https-signup", origin, registrationCookies)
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
	response, wire = invoke("/v1/email/verification-confirm", map[string]string{"token": callback.Query().Get("token"), "callback": origin + "/confirm", "commandID": string(commandIDForReference(t))}, "", origin, nil)
	var confirmed emailhttp.ConfirmationResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &confirmed) != nil || !confirmed.Confirmed || confirmed.Address == nil {
		t.Fatal("genuine native verification", response.StatusCode)
	}
	var emptyFactors int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_mfa.factor_authorities WHERE tenant_id=$1 AND user_id=$2 AND active_factors=0 AND version=1`, otpTenant, string(confirmed.Address.UserID)).Scan(&emptyFactors); err != nil || emptyFactors != 1 {
		t.Fatal("native known-empty MFA authority missing", err)
	}

	flow, browser := issue(map[string]bool{"remember": false})
	j.flowID = string(flow.FlowID)
	sendBody := map[string]any{"flowID": flow.FlowID, "email": "registered@example.invalid"}
	response, wire = invoke("/v1/otp/send", sendBody, "otp-captcha-https-send", origin, browser)
	var sent otphttp.SendResponse
	if response.StatusCode != http.StatusAccepted || json.Unmarshal(wire, &sent) != nil || !sent.Accepted || sent.CommitOutcome != "committed" {
		t.Fatal("native HTTPS OTP Send", response.StatusCode)
	}
	j.sendID = string(sent.CommandID)
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal(err)
	}
	var code string
	select {
	case code = <-messages:
	case <-ctx.Done():
		t.Fatal("OTP delivery absent")
	}
	facts := func() [4]int {
		t.Helper()
		var out [4]int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM otp_store.challenges WHERE state='finalized'),(SELECT count(*) FROM session_store.preauth_transactions WHERE state='consumed'),(SELECT count(*) FROM session_store.session_issuances),(SELECT count(*) FROM otp_captcha.captcha_issued_evidence WHERE state='finalized')`).Scan(&out[0], &out[1], &out[2], &out[3]); err != nil {
			t.Fatal(err)
		}
		return out
	}
	initial := facts()
	body := map[string]any{"flowID": flow.FlowID, "sendCommandID": sent.CommandID, "code": code, "captchaToken": "solved-proof"}
	deny := func(origin string) {
		t.Helper()
		response, payload := invoke("/v1/otp/signin", body, "", origin, browser)
		if response.StatusCode == http.StatusOK || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" || facts() != initial || bytes.Contains(payload, []byte(code)) {
			t.Fatal("HTTPS denial mutated effects or exposed credentials", response.StatusCode)
		}
	}
	deny("https://foreign.invalid")
	if j.verifies.Load() != 0 {
		t.Fatal("cross-origin request reached native verifier")
	}
	body["captchaToken"] = "foreign-proof"
	deny(origin)
	if j.verifies.Load() != 1 {
		t.Fatal("foreign signed-flow facts did not reach sole native verifier")
	}
	body["captchaToken"] = "solved-proof"
	response, wire = invoke("/v1/otp/signin", body, "", origin, browser)
	var signed otphttp.SigninResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &signed) != nil || !signed.SignedIn || signed.CommitOutcome != "committed" || signed.Recovery == nil || len(response.Cookies()) != 1 || response.Header.Get("X-CSRF-Token") == "" {
		t.Fatal("selected Reference native CAPTCHA signin failed", response.StatusCode)
	}
	committed := initial
	for i := range committed {
		committed[i]++
	}
	if facts() != committed || j.verifies.Load() != 2 {
		t.Fatal("OTP, CAPTCHA, original flow and session were not committed exactly once")
	}
	cookie := response.Cookies()[0]
	if cookie.Name != "__Host-session" || !cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" || cookie.Domain != "" || bytes.Contains(wire, []byte(cookie.Value)) || bytes.Contains(wire, []byte(code)) || bytes.Contains(wire, []byte(response.Header.Get("X-CSRF-Token"))) {
		t.Fatal("native credential delivery contract changed")
	}
	token, err := session.ParseToken(cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	read, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !read.Authenticated {
		t.Fatal("native session reader denied HTTPS-issued credential", err)
	}
	stored, err := read.Session.Bindings()
	metadata, metadataErr := read.Session.OTPAuthentication().Bindings()
	if err != nil || metadataErr != nil || stored.UserID != confirmed.Address.UserID || stored.SessionID != signed.SessionID || metadata.CommandID != signed.CommandID || metadata.SendCommandID != sent.CommandID {
		t.Fatal("HTTPS response lost authenticated native OTP result")
	}
	response, wire = invoke("/v1/otp/signin/recover", map[string]any{"flowID": flow.FlowID, "recovery": signed.Recovery}, "", origin, browser)
	var recovered otphttp.SigninResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &recovered) != nil || recovered.SignedIn || recovered.SessionID != signed.SessionID || recovered.CommitOutcome != "committed" || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" || facts() != committed {
		t.Fatal("HTTPS outcome-only recovery changed native commitment", response.StatusCode)
	}
	response, _ = invoke("/v1/otp/signin", body, "", origin, browser)
	if response.StatusCode == http.StatusOK || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" || facts() != committed || j.verifies.Load() != 2 {
		t.Fatal("HTTPS replay repeated verifier or protected effects")
	}
}
