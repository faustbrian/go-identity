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
	"github.com/faustbrian/go-identity/risk/captcha/turnstile"
)

const (
	referenceTurnstileToken    = "loopback-reference-captcha-response"
	referenceWrongActionToken  = "loopback-reference-other-action"
	referenceTurnstileLifetime = 3 * time.Second
)

type referenceTurnstileRegistrationPolicy struct {
	referenceRegistrationPolicy
	checks, allowed *atomic.Int32
}

func (p referenceTurnstileRegistrationPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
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
	digest, err := base64.RawURLEncoding.DecodeString(request)
	if c.PolicyRevision == 9 && r.Tenant == otpTenant && r.Subject.Kind == authorization.SubjectServiceAccount && r.Subject.ID == "AAAAAAAAAAAAAAAAAAAAAw" &&
		r.Resource.Type == "identity.anonymous-flow" && string(r.Resource.ID) == preAuth && preAuth != "" && challenge == preAuth &&
		operation == "identity.password.signup" && kind == string(risk.FlowPreAuth) && err == nil && len(digest) == 32 {
		p.allowed.Add(1)
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
}

// The real Turnstile adapter still builds and parses the canonical exchange.
// Only the fixture transport redirects the one canonical endpoint to TLS loopback.
type referenceTurnstileTransport struct {
	address *url.URL
	next    http.RoundTripper
}

func (x referenceTurnstileTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.String() != "https://challenges.cloudflare.com/turnstile/v0/siteverify" {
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

func selectReferenceSignupTurnstile(t *testing.T, c *reference.StoreConfiguration, verifies *atomic.Int32) func() int32 {
	t.Helper()
	const host = "signup.example.invalid"
	const action = "signup"
	const site = "reference-turnstile-site"
	const configuration = "reference-turnstile-v1"
	const credential = "loopback-reference-test-secret"
	var calls atomic.Int32
	issuerEndpoint := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if r.Method != http.MethodPost || r.URL.Path != "/turnstile/v0/siteverify" || r.ParseForm() != nil || len(r.PostForm) != 3 || r.PostForm.Get("secret") != credential || r.PostForm.Get("idempotency_key") == "" || r.PostForm.Has("remoteip") {
			t.Error("Turnstile owner sent an unexpected request shape")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		responseAction := action
		switch r.PostForm.Get("response") {
		case referenceTurnstileToken:
		case referenceWrongActionToken:
			responseAction = "signin"
		default:
			t.Error("Turnstile owner sent an unexpected token fixture")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "challenge_ts": time.Now().UTC().Add(-time.Second).Format(time.RFC3339Nano), "hostname": host, "action": responseAction, "error-codes": []string{}})
	}))
	t.Cleanup(issuerEndpoint.Close)
	address, err := url.Parse(issuerEndpoint.URL)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := httpclient.New(httpclient.Config{Transport: referenceTurnstileTransport{address, issuerEndpoint.Client().Transport}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = transport.Close() })
	provider, err := turnstile.New(turnstile.Config{
		Endpoint: "https://challenges.cloudflare.com/turnstile/v0/siteverify", UserAgent: "golib-reference-loopback", Secret: []byte(credential), ResponseBytes: 4096,
		Profile: captcha.Config{Provider: "turnstile", API: "siteverify", Version: "v0", Tier: "free", APIProfile: "siteverify/v0", SiteKey: site, ConfigurationVersion: configuration, Hostnames: []string{host}, ExpectedAction: action, MaxTokenBytes: 1024, MaxConcurrent: 1, Timeout: time.Second, Lifetime: referenceTurnstileLifetime, ChallengeMaxAge: time.Minute},
	}, transport, clock.System{})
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
		ConfigurationID: configuration, Schema: "signup_captcha", EnvelopeKeys: map[string][]byte{"fixture": bytes.Repeat([]byte{0x48}, 32)}, CurrentEnvelopeKey: "fixture",
		Replay: risk.CaptchaReplayPolicyConfig{Provider: "turnstile", Site: site, APIProfile: "siteverify/v0", ConfigurationVersion: configuration, MaxTokenBytes: 1024, Keys: []risk.CaptchaReplayKey{replayKey}},
		Issuer: risk.CaptchaEvidenceIssuerConfig{API: "siteverify", Version: "v0", Tier: "free", Capabilities: risk.CaptchaCapabilities{Hostname: true, Action: true, ChallengeTime: true}, Hostnames: []string{host}, ExpectedAction: action, Lifetime: referenceTurnstileLifetime, ChallengeMaxAge: time.Minute, Timeout: time.Second, Clock: time.Now, Keys: []risk.EvidenceKey{evidence}},
	}
	c.PasswordSignup.Captcha.Issuer.Verify = func(ctx context.Context, r risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
		verifies.Add(1)
		return provider.Observe(ctx, r)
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
