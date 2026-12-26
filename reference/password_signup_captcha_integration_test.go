//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	clock "github.com/faustbrian/go-clock"
	httpclient "github.com/faustbrian/go-http-client/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/captcha"
	"github.com/faustbrian/go-identity/risk/captcha/captchafox"
	"github.com/faustbrian/go-identity/risk/captcha/hcaptcha"
	"github.com/faustbrian/go-identity/risk/captcha/recaptcha"
	"github.com/faustbrian/go-identity/risk/captcha/turnstile"
)

const (
	referenceSignupCaptchaToken    = "loopback-reference-captcha-response"
	referenceFreshCaptchaToken     = "loopback-reference-fresh-captcha-response"
	referenceLaterCaptchaToken     = "loopback-reference-later-captcha-response"
	referenceWrongActionToken      = "loopback-reference-other-action"
	referenceWrongHostnameToken    = "loopback-reference-other-host"
	referenceLowScoreToken         = "loopback-reference-below-threshold"
	referenceRejectedCaptchaToken  = "loopback-reference-rejected-response"
	referenceSignupCaptchaLifetime = 3 * time.Second
)

type referenceCaptchaRegistrationPolicy struct {
	referenceRegistrationPolicy
	checks, allowed *atomic.Int32
	withdrawn       *atomic.Bool
}

func (p referenceCaptchaRegistrationPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	if r.Action != "identity.risk.captcha-issue" {
		return p.referenceRegistrationPolicy.Decide(ctx, c)
	}
	p.checks.Add(1)
	if p.withdrawn != nil && p.withdrawn.Load() {
		return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
	}
	operation, _ := r.Attributes["identity.captcha.operation"].String()
	kind, _ := r.Attributes["identity.captcha.flow-kind"].String()
	preAuth, _ := r.Attributes["identity.captcha.pre-auth"].String()
	challenge, _ := r.Attributes["identity.captcha.challenge"].String()
	request, _ := r.Attributes["identity.captcha.request"].String()
	digest, err := base64.RawURLEncoding.DecodeString(request)
	if c.PolicyRevision == 9 && r.Tenant == otpTenant && r.Subject.Kind == authorization.SubjectServiceAccount && r.Subject.ID == "AAAAAAAAAAAAAAAAAAAAAw" &&
		r.Resource.Type == "identity.anonymous-flow" && string(r.Resource.ID) == preAuth && preAuth != "" && challenge == preAuth &&
		operation == "identity.password.signup" && kind == string(risk.FlowPreAuth) && err == nil && len(digest) == 32 {
		p.allowed.Add(1)
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
}

// The real adapter builds and parses the canonical provider exchange. Only the
// fixture transport routes that one endpoint to the local TLS peer.
type referenceCaptchaTransport struct {
	endpoint string
	address  *url.URL
	next     http.RoundTripper
}

func (x referenceCaptchaTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.String() != x.endpoint {
		return nil, captcha.ErrProviderUnavailable
	}
	req := r.Clone(r.Context())
	req.URL.Host = x.address.Host
	req.Host = x.address.Host
	response, err := x.next.RoundTrip(req)
	if response != nil {
		// Restore the canonical request observed by the adapter. The loopback
		// connection models that endpoint; it is not a provider redirect.
		response.Request = r
	}
	return response, err
}

type referenceSignupCaptchaAdapter interface {
	Observe(context.Context, risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error)
	Close(context.Context) error
}

func selectReferenceSignupCaptcha(t *testing.T, c *reference.StoreConfiguration, verifies *atomic.Int32, name string) func() int32 {
	t.Helper()
	const host = "signup.example.invalid"
	const action = "signup"
	const credential = "loopback-reference-test-secret"
	const acceptedScore = 0.9
	const rejectedScore = 0.2

	config := captcha.Config{
		Provider: name, SiteKey: "reference-" + name + "-site", ConfigurationVersion: "reference-" + name + "-v1",
		Hostnames: []string{host}, ExpectedAction: action, MaxTokenBytes: 1024, MaxConcurrent: 1,
		Timeout: time.Second, Lifetime: referenceSignupCaptchaLifetime, ChallengeMaxAge: time.Minute,
	}
	var endpoint, path string
	var threshold *float64
	switch name {
	case "turnstile":
		config.API, config.Version, config.Tier = "siteverify", "v0", "free"
		config.APIProfile = "siteverify/v0"
		path, endpoint = "/turnstile/v0/siteverify", "https://challenges.cloudflare.com/turnstile/v0/siteverify"
	case "recaptcha":
		config.API, config.Version, config.Tier = "classic_siteverify", "v3", "standard"
		config.APIProfile = "classic_siteverify/v3"
		path, endpoint = "/recaptcha/api/siteverify", "https://www.google.com/recaptcha/api/siteverify"
		minimum := 0.6
		threshold = &minimum
	case "hcaptcha":
		config.API, config.Version, config.Tier = "siteverify", "2026-08-11", "publisher_pro"
		config.APIProfile, config.ExpectedAction = "siteverify/publisher_pro", ""
		path, endpoint = "/siteverify", "https://api.hcaptcha.com/siteverify"
	case "captchafox":
		config.API, config.Version, config.Tier = "siteverify", "2026-08-11", "free"
		config.APIProfile, config.ExpectedAction = "siteverify/free", ""
		path, endpoint = "/siteverify", "https://api.captchafox.com/siteverify"
	default:
		t.Fatalf("unexpected signup CAPTCHA fixture %q", name)
	}

	var calls atomic.Int32
	issuerEndpoint := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if r.Method != http.MethodPost || r.URL.Path != path || r.ParseForm() != nil ||
			len(r.PostForm["secret"]) != 1 || r.PostForm.Get("secret") != credential ||
			len(r.PostForm["response"]) != 1 || r.PostForm.Has("remoteip") || r.PostForm.Has("remoteIp") {
			t.Error("CAPTCHA adapter sent an unexpected common request shape")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch name {
		case "turnstile":
			if len(r.PostForm) != 3 || len(r.PostForm["idempotency_key"]) != 1 || r.PostForm.Get("idempotency_key") == "" {
				t.Error("Turnstile sent no provider idempotency key or extra fields")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		case "recaptcha":
			if len(r.PostForm) != 2 {
				t.Error("reCAPTCHA sent fields other than secret and response")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		case "hcaptcha", "captchafox":
			if len(r.PostForm) != 3 || len(r.PostForm["sitekey"]) != 1 || r.PostForm.Get("sitekey") != config.SiteKey {
				t.Error("hostname-bound CAPTCHA must send the configured site key and no extra fields")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}
		facts := map[string]any{"success": true, "challenge_ts": time.Now().UTC().Add(-time.Second).Format(time.RFC3339Nano),
			"hostname": host}
		if config.ExpectedAction != "" {
			facts["action"] = config.ExpectedAction
		}
		// The Free CaptchaFox success envelope forbids even empty error codes.
		if name != "captchafox" {
			facts["error-codes"] = []string{}
		}
		token := r.PostForm.Get("response")
		switch {
		case token == referenceSignupCaptchaToken || token == referenceFreshCaptchaToken || token == referenceLaterCaptchaToken:
		case token == referenceWrongActionToken && config.ExpectedAction != "":
			facts["action"] = "signin"
		case token == referenceWrongHostnameToken && config.ExpectedAction == "":
			facts["hostname"] = "other.example.invalid"
		case token == referenceLowScoreToken && threshold != nil:
		case token == referenceRejectedCaptchaToken:
			// The provider's own definite rejection of the response.
			facts["success"] = false
			if name != "captchafox" {
				facts["error-codes"] = []string{"invalid-input-response"}
			}
		default:
			t.Error("CAPTCHA fixture received an unexpected token")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if threshold != nil {
			score := acceptedScore
			if token == referenceLowScoreToken {
				score = rejectedScore
			}
			facts["score"] = score
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(facts)
	}))
	t.Cleanup(issuerEndpoint.Close)
	address, err := url.Parse(issuerEndpoint.URL)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := httpclient.New(httpclient.Config{Transport: referenceCaptchaTransport{
		endpoint: endpoint, address: address, next: issuerEndpoint.Client().Transport,
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = transport.Close() })
	var provider referenceSignupCaptchaAdapter
	switch name {
	case "recaptcha":
		provider, err = recaptcha.New(recaptcha.Config{
			Endpoint: endpoint, UserAgent: "golib-reference-loopback", Secret: []byte(credential), ResponseBytes: 4096, Profile: config,
		}, transport, clock.System{})
	case "hcaptcha":
		provider, err = hcaptcha.New(hcaptcha.Config{
			Endpoint: endpoint, UserAgent: "golib-reference-loopback", Secret: []byte(credential), ResponseBytes: 4096, Profile: config,
		}, transport, clock.System{})
	case "captchafox":
		provider, err = captchafox.New(captchafox.Config{
			Endpoint: endpoint, UserAgent: "golib-reference-loopback", Secret: []byte(credential), ResponseBytes: 4096, Profile: config,
		}, transport, clock.System{})
	case "turnstile":
		provider, err = turnstile.New(turnstile.Config{
			Endpoint: endpoint, UserAgent: "golib-reference-loopback", Secret: []byte(credential), ResponseBytes: 4096, Profile: config,
		}, transport, clock.System{})
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := provider.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	replayMaterial := [32]byte{0x10}
	replayKey, err := risk.NewCaptchaReplayKey(1, replayMaterial[:])
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := risk.NewEvidenceKey(1, bytes.Repeat([]byte{0x21}, 32), bytes.Repeat([]byte{0x34}, 32))
	if err != nil {
		t.Fatal(err)
	}
	c.PasswordSignup.Captcha = &reference.PasswordSignupCaptchaConfiguration{
		ConfigurationID: config.ConfigurationVersion, Schema: "signup_captcha", EnvelopeKeys: map[string][]byte{"fixture": bytes.Repeat([]byte{0x48}, 32)}, CurrentEnvelopeKey: "fixture",
		Replay: risk.CaptchaReplayPolicyConfig{Provider: name, Site: config.SiteKey, APIProfile: config.APIProfile, ConfigurationVersion: config.ConfigurationVersion, MaxTokenBytes: config.MaxTokenBytes, Keys: []risk.CaptchaReplayKey{replayKey}},
		Issuer: risk.CaptchaEvidenceIssuerConfig{API: config.API, Version: config.Version, Tier: config.Tier,
			Capabilities: risk.CaptchaCapabilities{Hostname: true, Action: config.ExpectedAction != "", ChallengeTime: true, Score: threshold != nil},
			Hostnames:    config.Hostnames, ExpectedAction: config.ExpectedAction, ScoreThreshold: threshold, Lifetime: config.Lifetime,
			ChallengeMaxAge: config.ChallengeMaxAge, Timeout: config.Timeout, Clock: time.Now, Keys: []risk.EvidenceKey{evidence}},
	}
	c.PasswordSignup.Captcha.Issuer.Verify = func(ctx context.Context, r risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
		verifies.Add(1)
		facts, err := provider.Observe(ctx, r)
		if config.ExpectedAction == "" && bytes.Equal(r.Token, []byte(referenceSignupCaptchaToken)) &&
			(err != nil || facts.Outcome != risk.CaptchaSolved || !facts.Hostname.Available || facts.Hostname.Value != host ||
				facts.Action.Available || facts.ScoreAvailable || facts.Origin.Available) {
			t.Error("hostname-bound CAPTCHA did not preserve exact facts or fabricated unsupported evidence")
		}
		if bytes.Equal(r.Token, []byte(referenceLowScoreToken)) &&
			(err != nil || facts.Outcome != risk.CaptchaSolved || !facts.ScoreAvailable || facts.Score != rejectedScore) {
			t.Error("reCAPTCHA did not preserve the below-threshold score as a solved provider fact")
		}
		return facts, err
	}
	return calls.Load
}

func assertReferenceSignupCaptchaUse(t *testing.T, ctx context.Context, f liveStores, command identity.CommandID, providerCalls int32) {
	t.Helper()
	id, err := base64.RawURLEncoding.DecodeString(string(command))
	if err != nil {
		t.Fatal(err)
	}
	var issued, finalized int
	err = f.pool.Raw().QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE state='finalized' AND consumer_command_id=$1 AND consumer_purpose='identity.password.signup' AND terminal_at<expires_at) FROM signup_captcha.captcha_issued_evidence`, id).Scan(&issued, &finalized)
	if err != nil || issued != 1 || finalized != 1 || providerCalls != 1 {
		t.Fatal("expected one provider request and one original, finalized CAPTCHA use", err)
	}
}

func waitForReferenceSignupCaptchaExpiry(t *testing.T, ctx context.Context, f liveStores) {
	t.Helper()
	var expiry time.Time
	if err := f.pool.Raw().QueryRow(ctx, `SELECT expires_at FROM signup_captcha.captcha_issued_evidence WHERE state='finalized'`).Scan(&expiry); err != nil {
		t.Fatal(err)
	}
	if remaining := time.Until(expiry); remaining > 0 {
		timer := time.NewTimer(remaining)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}
