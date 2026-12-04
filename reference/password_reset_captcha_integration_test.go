//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
)

type referenceResetCaptchaJourney struct {
	checks, verifies atomic.Int32
	providerCalls    func() int32
}

type referenceResetCaptchaPolicy struct {
	referenceRegistrationPolicy
	checks *atomic.Int32
}

func (p referenceResetCaptchaPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	if r.Action != "identity.risk.captcha-issue" {
		return p.referenceRegistrationPolicy.Decide(ctx, c)
	}
	p.checks.Add(1)
	operation, _ := r.Attributes["identity.captcha.operation"].String()
	kind, _ := r.Attributes["identity.captcha.flow-kind"].String()
	preAuth, _ := r.Attributes["identity.captcha.pre-auth"].String()
	challenge, _ := r.Attributes["identity.captcha.challenge"].String()
	request, _ := r.Attributes["identity.captcha.request"].String()
	digest, digestErr := base64.RawURLEncoding.DecodeString(request)
	_, commandErr := identity.ParseCommandID(preAuth)
	if c.PolicyRevision == 9 && r.Tenant == otpTenant && r.Subject.Kind == authorization.SubjectServiceAccount && r.Subject.ID == "AAAAAAAAAAAAAAAAAAAAAw" &&
		r.Resource.Type == "identity.anonymous-flow" && string(r.Resource.ID) == preAuth && challenge == preAuth &&
		operation == "identity.password.reset-request" && kind == string(risk.FlowPreAuth) && commandErr == nil && digestErr == nil && len(digest) == 32 {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
}

func TestReferencePostgresPasswordResetCaptchaHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, resetCaptcha: &referenceResetCaptchaJourney{}})
}

func assertReferenceResetCaptchaWire(t *testing.T, server *reference.Server) {
	t.Helper()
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
		t.Fatal("selected reset CAPTCHA OpenAPI", err)
	}
	request := document.Paths["/v1/password/reset-request"].Post.RequestBody.Content["application/json"].Schema
	completion := document.Paths["/v1/password/reset-complete"].Post.RequestBody.Content["application/json"].Schema
	if !slices.Contains(request.Required, "captchaToken") || !request.Properties["captchaToken"].WriteOnly || slices.Contains(completion.Required, "captchaToken") {
		t.Fatal("selected reset CAPTCHA request wire or unchanged completion wire")
	}
}

func (j *referenceResetCaptchaJourney) configure(t *testing.T) reference.PasswordResetCaptchaConfiguration {
	t.Helper()
	// Reuse the real hCaptcha adapter and its ordinary loopback siteverify peer.
	// Only the selected consumer and dedicated evidence schema differ from signup.
	fixture := reference.StoreConfiguration{PasswordSignup: &reference.PasswordSignupConfiguration{}}
	j.providerCalls = selectReferenceSignupCaptcha(t, &fixture, &j.verifies, "hcaptcha")
	profile := fixture.PasswordSignup.Captcha
	issuer := profile.Issuer
	verify := issuer.Verify
	issuer.Verify = func(ctx context.Context, request risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
		binding, err := request.Flow.Bindings()
		if err != nil || binding.Kind != risk.FlowPreAuth || binding.Operation != "identity.password.reset-request" ||
			binding.Tenant != otpTenant || binding.AnonymousFlow == "" || binding.PreAuthTransaction != binding.AnonymousFlow ||
			binding.ChallengeID != binding.AnonymousFlow || binding.Subject != "" || binding.Session != "" || binding.Actor != "" {
			t.Error("selected reset did not bind provider verification to its original anonymous command")
			return risk.CaptchaObservation{}, risk.ErrInvalidEvidenceRequest
		}
		return verify(ctx, request)
	}
	return reference.PasswordResetCaptchaConfiguration{
		ConfigurationID: profile.ConfigurationID, Schema: "reset_captcha", Replay: profile.Replay, Issuer: issuer,
		EnvelopeKeys: profile.EnvelopeKeys, CurrentEnvelopeKey: profile.CurrentEnvelopeKey,
	}
}

func (j *referenceResetCaptchaJourney) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	registerReferenceOrganizationHuman(t, ctx, client, base, origin, features, workers, messages, "reset-captcha-recipient")
	invoke := func(path string, body any, key string, cookies []*http.Cookie) (*http.Response, []byte) {
		t.Helper()
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(encoded)
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(encoded))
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
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("reset CAPTCHA HTTPS request", err)
		}
		wire, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		closed := response.Body.Close()
		if err != nil || closed != nil || len(wire) > 16384 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("reset CAPTCHA response bounds or cleanup")
		}
		return response, wire
	}
	response, wire := invoke("/v1/session/preauth-issue", map[string]string{"method": "password"}, "", nil)
	var flow sessionhttp.PreAuthResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &flow) != nil || !flow.Issued {
		t.Fatal("reset CAPTCHA browser-device correlation")
	}
	cookies := response.Cookies()
	type effects struct{ commands, evidence, grants, deliveries int }
	readEffects := func() effects {
		t.Helper()
		var got effects
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.commands),
 (SELECT count(*) FROM reset_captcha.captcha_issued_evidence),
 (SELECT count(*) FROM capability_identity_one_use),
 (SELECT count(*) FROM identity.delivery_intents)`).Scan(&got.commands, &got.evidence, &got.grants, &got.deliveries); err != nil {
			t.Fatal("reset CAPTCHA durable effects", err)
		}
		return got
	}
	beforeMissing := readEffects()
	command := commandIDForReference(t)
	body := map[string]string{"commandID": string(command), "identifier": "reset-captcha-recipient@example.invalid", "callbackURL": origin + "/reset"}
	response, wire = invoke("/v1/password/reset-request", body, "reference-reset-captcha-missing", cookies)
	var denied passwordhttp.ResetRequestResponse
	if response.StatusCode != http.StatusBadRequest || json.Unmarshal(wire, &denied) != nil || denied.Accepted || denied.Error != "invalid_request" ||
		len(response.Cookies()) != 0 || j.providerCalls() != 0 || j.verifies.Load() != 0 || j.checks.Load() != 0 || readEffects() != beforeMissing {
		t.Fatal("missing reset CAPTCHA reached provider, issuance authorization or durable effects", response.StatusCode)
	}
	var suppressed passwordhttp.ResetRequestResponse
	for index, mode := range []string{"suppressed", "eligible"} {
		if !t.Run(mode, func(t *testing.T) {
			command := commandIDForReference(t)
			address, token := "missing-reset-captcha@example.invalid", referenceFreshCaptchaToken
			if mode == "eligible" {
				address, token = "reset-captcha-recipient@example.invalid", referenceSignupCaptchaToken
			}
			body := map[string]string{"commandID": string(command), "identifier": address, "callbackURL": origin + "/reset", "captchaToken": token}
			key := "reference-reset-captcha-" + mode
			before := readEffects()
			checks := j.checks.Load()
			response, first := invoke("/v1/password/reset-request", body, key, cookies)
			var accepted passwordhttp.ResetRequestResponse
			if response.StatusCode != http.StatusOK || json.Unmarshal(first, &accepted) != nil || !accepted.Accepted || accepted.CommitOutcome != "committed" ||
				accepted.CommandID == command || accepted.Recovery == nil || accepted.Recovery.AttemptID != command || len(response.Cookies()) != 0 {
				t.Fatal("selected reset CAPTCHA did not return the committed keyed receipt", response.StatusCode, accepted.Error)
			}
			if j.providerCalls() != int32(index+1) || j.verifies.Load() != int32(index+1) || j.checks.Load() <= checks {
				t.Fatal("selected reset CAPTCHA did not authorize and verify exactly once at the provider")
			}
			if bytes.Contains(first, []byte(address)) || bytes.Contains(first, []byte(token)) || bytes.Contains(first, []byte(key)) {
				t.Fatal("reset CAPTCHA acknowledgement disclosed request material")
			}
			if mode == "suppressed" {
				suppressed = accepted
			} else if accepted.Accepted != suppressed.Accepted || accepted.CommitOutcome != suppressed.CommitOutcome || accepted.Error != suppressed.Error {
				t.Fatal("eligible reset changed the enumeration-safe acknowledgement shape")
			}
			id, err := base64.RawURLEncoding.DecodeString(string(accepted.CommandID))
			if err != nil {
				t.Fatal(err)
			}
			var finalized, grants, deliveries int
			if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM reset_captcha.captcha_issued_evidence WHERE consumer_command_id=$1 AND consumer_purpose='identity.password.reset-request' AND anonymous_flow_id=$2 AND state='finalized' AND terminal_at<expires_at),
 (SELECT count(*) FROM capability_identity_one_use WHERE origin_command_id=$3),
 (SELECT count(*) FROM identity.delivery_intents WHERE command_id=$1)`, id, string(command), string(accepted.CommandID)).Scan(&finalized, &grants, &deliveries); err != nil {
				t.Fatal("reset CAPTCHA atomic evidence, grant and delivery", err)
			}
			wantDelivery := 0
			if mode == "eligible" {
				wantDelivery = 1
			}
			after := readEffects()
			if finalized != 1 || grants != wantDelivery || deliveries != wantDelivery || after.evidence != before.evidence+1 || after.grants != before.grants+wantDelivery || after.deliveries != before.deliveries+wantDelivery {
				t.Fatal("reset CAPTCHA did not finalize evidence with exactly the selected grant and delivery")
			}
			if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
				t.Fatal("selected reset CAPTCHA delivery", err)
			}
			if mode == "eligible" {
				select {
				case link := <-messages:
					parsed, err := url.Parse(link)
					if err != nil || parsed.Scheme != "https" || parsed.Host != mustResetHost(t, origin) || parsed.Path != "/password/reset" || parsed.Query().Get("token") == "" {
						t.Fatal("selected reset CAPTCHA lost the native grant link")
					}
				case <-ctx.Done():
					t.Fatal("selected reset CAPTCHA message missing")
				}
			}
			replayChecks := j.checks.Load()
			response, repeated := invoke("/v1/password/reset-request", body, key, cookies)
			if response.StatusCode != http.StatusOK || !bytes.Equal(first, repeated) || len(response.Cookies()) != 0 || readEffects() != after ||
				j.providerCalls() != int32(index+1) || j.verifies.Load() != int32(index+1) || j.checks.Load() != replayChecks {
				t.Fatal("exact keyed reset retry changed acknowledgement or repeated verification/effects", response.StatusCode)
			}
			if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
				t.Fatal("reset CAPTCHA retry delivery", err)
			}
			select {
			case <-messages:
				t.Fatal("suppressed reset or keyed retry delivered an additional message")
			default:
			}
		}) {
			return
		}
	}
}
