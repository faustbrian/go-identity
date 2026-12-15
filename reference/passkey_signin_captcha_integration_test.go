//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	webauthn "github.com/faustbrian/go-webauthn"
)

type referencePasskeySigninCaptchaJourney struct {
	provider, deniedToken string
	checks, verifies      atomic.Int32
	originalFlow          atomic.Value
	originalCeremony      atomic.Value
	providerCalls         func() int32
	proved                atomic.Bool
}

type referencePasskeySigninCaptchaPolicy struct{ checks *atomic.Int32 }

func (p referencePasskeySigninCaptchaPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	if r.Action != "identity.risk.captcha-issue" {
		return (referenceRegistrationPolicy{}).Decide(ctx, c)
	}
	p.checks.Add(1)
	operation, _ := r.Attributes["identity.captcha.operation"].String()
	kind, _ := r.Attributes["identity.captcha.flow-kind"].String()
	preAuth, _ := r.Attributes["identity.captcha.pre-auth"].String()
	challenge, _ := r.Attributes["identity.captcha.challenge"].String()
	request, _ := r.Attributes["identity.captcha.request"].String()
	digest, digestErr := base64.RawURLEncoding.DecodeString(request)
	_, flowErr := identity.ParsePreAuthTransactionID(preAuth)
	_, challengeErr := identity.ParseCommandID(challenge)
	if c.PolicyRevision == 9 && r.Tenant == otpTenant && r.Subject.Kind == authorization.SubjectServiceAccount && r.Subject.ID == "AAAAAAAAAAAAAAAAAAAAAw" &&
		r.Resource.Type == "identity.anonymous-flow" && string(r.Resource.ID) == preAuth &&
		operation == "identity.passkey.signin-verify" && kind == string(risk.FlowPreAuth) && flowErr == nil && challengeErr == nil && digestErr == nil && len(digest) == 32 {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
}

func TestReferencePostgresPasskeySigninCaptchaHTTPS(t *testing.T) {
	for _, provider := range []string{"hcaptcha", "recaptcha", "turnstile", "captchafox"} {
		for _, discoverable := range []bool{false, true} {
			t.Run(provider+"/"+map[bool]string{false: "identified", true: "discoverable"}[discoverable], func(t *testing.T) {
				j := &referencePasskeySigninCaptchaJourney{provider: provider}
				proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, passkey: true, passkeyKeyed: true, passkeySessionHTTP: true, passkeyHTTP: true, passkeyDiscovery: discoverable, passkeySigninCaptcha: j}, true)
				if !j.proved.Load() {
					t.Fatal("selected passkey CAPTCHA consumer did not run")
				}
			})
		}
	}
}

func TestReferencePostgresPasskeySigninCaptchaMFAHTTPS(t *testing.T) {
	for _, discoverable := range []bool{false, true} {
		t.Run(map[bool]string{false: "identified", true: "discoverable"}[discoverable], func(t *testing.T) {
			j := &referencePasskeySigninCaptchaJourney{provider: "turnstile"}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, passkey: true, passkeyKeyed: true, passkeySessionHTTP: true, passkeyHTTP: true, passkeyDiscovery: discoverable, passkeyTOTP: true, passkeySigninCaptcha: j}, true)
			if !j.proved.Load() {
				t.Fatal("selected passkey CAPTCHA MFA consumer did not run")
			}
		})
	}
}

func (j *referencePasskeySigninCaptchaJourney) configure(t *testing.T, _ *reference.StoreConfiguration) reference.PasskeySigninCaptchaConfiguration {
	t.Helper()
	fixture := reference.StoreConfiguration{PasswordSignup: &reference.PasswordSignupConfiguration{}}
	j.providerCalls = selectReferenceSignupCaptcha(t, &fixture, &j.verifies, j.provider)
	profile := fixture.PasswordSignup.Captcha
	j.deniedToken = referenceWrongHostnameToken
	if profile.Issuer.ExpectedAction != "" {
		j.deniedToken = referenceWrongActionToken
	}
	issuer := profile.Issuer
	verify := issuer.Verify
	issuer.Verify = func(ctx context.Context, request risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
		binding, err := request.Flow.Bindings()
		flow, _ := j.originalFlow.Load().(string)
		ceremony, _ := j.originalCeremony.Load().(string)
		if err != nil || binding.Kind != risk.FlowPreAuth || binding.Operation != "identity.passkey.signin-verify" || binding.Tenant != otpTenant ||
			flow == "" || ceremony == "" || binding.AnonymousFlow != flow || binding.PreAuthTransaction != flow || binding.ChallengeID != ceremony ||
			binding.Subject != "" || binding.Session != "" || binding.Actor != "" {
			t.Error("passkey CAPTCHA replaced original anonymous flow or signed ceremony")
			return risk.CaptchaObservation{}, risk.ErrInvalidEvidenceRequest
		}
		return verify(ctx, request)
	}
	return reference.PasskeySigninCaptchaConfiguration{ConfigurationID: profile.ConfigurationID, Schema: "passkey_signin_captcha", Replay: profile.Replay, Issuer: issuer, EnvelopeKeys: profile.EnvelopeKeys, CurrentEnvelopeKey: profile.CurrentEnvelopeKey}
}

func (j *referencePasskeySigninCaptchaJourney) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, client *http.Client, base, enrollmentOrigin string, user identity.UserID, cookies []*http.Cookie, csrf string, discoverable bool, handler http.Handler, document []byte) {
	t.Helper()
	// Retain the existing real password proof and resident credential fixture;
	// the optional factor is also enrolled through its original public owner.
	network := httptest.NewTLSServer(handler)
	defer network.Close()
	transport := network.Client().Transport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, networkName, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, networkName, network.Listener.Addr().String())
	}
	client = &http.Client{Transport: passkeyFixtureHostTransport{next: transport}, Timeout: 5 * time.Second}
	defer transport.CloseIdleConnections()
	proveReferencePasskey(t, ctx, features, c, user, cookies, csrf, discoverable, handler, func(credential webauthn.Credential, key *ecdsa.PrivateKey, id []byte) {
		if c.Passkey.TOTP == nil {
			j.proveHTTPS(t, ctx, f, features, c, user, credential, key, id, "", nil, discoverable, handler, document)
			return
		}
		local := f
		local.afterTOTPEnrollment = func(factor mfa.FactorID, secret []byte) {
			j.proveHTTPS(t, ctx, f, features, c, user, credential, key, id, factor, secret, discoverable, handler, document)
		}
		token, err := session.ParseToken(cookies[0].Value)
		if err != nil {
			t.Fatal(err)
		}
		browser, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal(err)
		}
		reader, err := features.Sessions()
		if err != nil {
			t.Fatal(err)
		}
		original, err := reader.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: browser})
		if err != nil || !original.Authenticated {
			t.Fatal("original password session unavailable before TOTP enrollment", err)
		}
		current, err := original.Session.Bindings()
		if err != nil {
			t.Fatal(err)
		}
		proveReferenceMFAEnrollment(t, ctx, local, features, client, base, enrollmentOrigin, cookies, csrf, current.SessionID, false)
	})
}

func (j *referencePasskeySigninCaptchaJourney) proveHTTPS(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, user identity.UserID, credential webauthn.Credential, key *ecdsa.PrivateKey, id []byte, factor mfa.FactorID, secret []byte, discoverable bool, handler http.Handler, document []byte) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	client := server.Client()
	client.Timeout = 5 * time.Second
	defer client.CloseIdleConnections()
	origin := c.Passkey.Flow.Origin
	type requestSchema struct {
		Required   []string
		Properties map[string]struct{ WriteOnly bool }
		OneOf      []requestSchema
	}
	var schema struct {
		Paths map[string]struct {
			Post struct {
				RequestBody struct {
					Content map[string]struct {
						Schema requestSchema
					}
				}
			}
		}
	}
	if json.Unmarshal(document, &schema) != nil {
		t.Fatal("selected passkey document unavailable")
	}
	completionSchema := schema.Paths["/v1/passkey/signin-verify"].Post.RequestBody.Content["application/json"].Schema
	optionsSchema := schema.Paths["/v1/passkey/signin-options"].Post.RequestBody.Content["application/json"].Schema
	variants := completionSchema.OneOf
	if len(variants) == 0 {
		variants = []requestSchema{completionSchema}
	}
	for _, variant := range variants {
		if !slices.Contains(variant.Required, "captchaToken") || !variant.Properties["captchaToken"].WriteOnly {
			t.Fatal("CAPTCHA omitted the selected completion mode contract")
		}
	}
	optionsVariants := append(optionsSchema.OneOf, optionsSchema)
	for _, variant := range optionsVariants {
		if slices.Contains(variant.Required, "captchaToken") {
			t.Fatal("CAPTCHA changed the ordinary options contract")
		}
	}
	request := func(method, path string, body any, selected []*http.Cookie, requestKey, variant string) passkeyTOTPHTTPObservation {
		t.Helper()
		var wire []byte
		if body != nil {
			var err error
			wire, err = json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(wire)
		}
		r, err := http.NewRequestWithContext(ctx, method, server.URL+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		r.Host = strings.TrimPrefix(origin, "https://")
		r.Header.Set("Origin", origin)
		if body != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		if requestKey != "" {
			r.Header.Set("Idempotency-Key", requestKey)
		}
		if variant != "" {
			r.Header.Set("X-MFA-Variant", variant)
		}
		for _, cookie := range selected {
			r.AddCookie(cookie)
		}
		out, err := client.Do(r)
		if err != nil {
			t.Fatal("selected passkey CAPTCHA HTTPS request", err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(out.Body, 65537))
		closeErr := out.Body.Close()
		if readErr != nil || closeErr != nil || len(payload) > 65536 || out.TLS == nil || !out.TLS.HandshakeComplete || len(out.TLS.VerifiedChains) == 0 || out.Header.Get("Cache-Control") != "no-store" || out.Header.Get("Location") != "" {
			t.Fatal("passkey CAPTCHA lost TLS, response bounds or cleanup")
		}
		for _, token := range []string{referenceSignupCaptchaToken, referenceWrongActionToken, referenceWrongHostnameToken} {
			if bytes.Contains(payload, []byte(token)) {
				t.Fatal("passkey CAPTCHA response disclosed provider token")
			}
		}
		return passkeyTOTPHTTPObservation{status: out.StatusCode, header: out.Header, body: payload, cookies: out.Cookies()}
	}
	flow := request(http.MethodPost, "/v1/session/preauth-issue", map[string]any{"method": "passkey", "remember": false}, nil, "", "")
	var original struct {
		Issued bool
		FlowID string
	}
	if flow.status != 200 || json.Unmarshal(flow.body, &original) != nil || !original.Issued || original.FlowID == "" {
		t.Fatal("original passkey CAPTCHA HTTP flow", flow.status)
	}
	var cookies []*http.Cookie
	for _, cookie := range flow.cookies {
		if cookie.Name == "__Host-identity_flow" || cookie.Name == "__Host-identity_device" {
			cookies = append(cookies, cookie)
		}
	}
	if len(cookies) != 2 {
		t.Fatal("original passkey browser custody absent")
	}
	body := map[string]any{"mode": "identified", "identifier": "registered@example.invalid", "flowID": original.FlowID}
	if discoverable {
		body["mode"] = "discoverable"
		delete(body, "identifier")
	}
	options := request(http.MethodPost, "/v1/passkey/signin-options", body, cookies, "reference-passkey-captcha-options", "")
	var challenge struct {
		CommandID string
		Options   json.RawMessage
	}
	if options.status != 200 || json.Unmarshal(options.body, &challenge) != nil || challenge.CommandID == "" || j.verifies.Load() != 0 {
		t.Fatal("ordinary options required or called CAPTCHA", options.status)
	}
	var assertion struct{ PublicKey struct{ Challenge string } }
	if json.Unmarshal(challenge.Options, &assertion) != nil || assertion.PublicKey.Challenge == "" {
		t.Fatal("genuine assertion challenge absent")
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	body["commandID"], body["ceremonyID"] = command, challenge.CommandID
	body["response"] = json.RawMessage(referencePasskeyAssertion(t, key, id, credential.UserHandle, assertion.PublicKey.Challenge))
	j.originalFlow.Store(original.FlowID)
	j.originalCeremony.Store(challenge.CommandID)
	defer j.originalFlow.Store("")
	defer j.originalCeremony.Store("")
	type effects struct{ sessions, evidence, winners, aliases int }
	observe := func() effects {
		t.Helper()
		var result effects
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM session_store.session_issuances WHERE purpose IN ('identity.passkey.signin-verify','identity.mfa.totp-verify')),
 (SELECT count(*) FROM passkey_signin_captcha.captcha_issued_evidence),
 (SELECT count(*) FROM passkey_signin_captcha.captcha_replay_winners),
 (SELECT count(*) FROM passkey_signin_captcha.captcha_replay_aliases)`).Scan(&result.sessions, &result.evidence, &result.winners, &result.aliases); err != nil {
			t.Fatal("selected passkey CAPTCHA durable effects unavailable", err)
		}
		return result
	}
	before := observe()
	missing := request(http.MethodPost, "/v1/passkey/signin-verify", body, cookies, "", "")
	if missing.status != 400 || len(missing.cookies) != 0 || missing.header.Get("X-CSRF-Token") != "" || j.verifies.Load() != 0 || observe() != before {
		t.Fatal("missing passkey CAPTCHA fell back or called provider", missing.status)
	}
	body["captchaToken"] = j.deniedToken
	denied := request(http.MethodPost, "/v1/passkey/signin-verify", body, cookies, "", "")
	if denied.status != http.StatusServiceUnavailable || len(denied.cookies) != 0 || denied.header.Get("X-CSRF-Token") != "" || denied.header.Get("X-MFA-Token") != "" || j.verifies.Load() != 1 || observe() != before {
		t.Fatal("mismatched CAPTCHA obtained session or MFA authority", denied.status)
	}
	body["captchaToken"] = referenceSignupCaptchaToken
	signed := request(http.MethodPost, "/v1/passkey/signin-verify", body, cookies, "", "")
	var result struct {
		SignedIn, ChallengeRequired                 bool
		ChallengeID, ChallengeMethod, CommitOutcome string
	}
	if signed.status != 200 || json.Unmarshal(signed.body, &result) != nil || result.CommitOutcome != "committed" || j.verifies.Load() != 2 || j.providerCalls() != 2 {
		t.Fatal("genuine selected passkey CAPTCHA did not commit once", signed.status)
	}
	primaryEffects := observe()
	commandBytes, err := base64.RawURLEncoding.DecodeString(string(command))
	if err != nil {
		t.Fatal(err)
	}
	var finalized int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM passkey_signin_captcha.captcha_issued_evidence WHERE tenant_id=$1 AND anonymous_flow_id=$2 AND consumer_command_id=$3 AND consumer_purpose='identity.passkey.signin-verify' AND state='finalized' AND terminal_at>=reserved_at AND terminal_at<expires_at`, otpTenant, original.FlowID, commandBytes).Scan(&finalized); err != nil || finalized != 1 {
		t.Fatal("CAPTCHA did not finalize with the original passkey command", err)
	}
	retry := request(http.MethodPost, "/v1/passkey/signin-verify", body, cookies, "", "")
	if len(retry.cookies) != 0 || retry.header.Get("X-CSRF-Token") != "" || retry.header.Get("X-MFA-Token") != "" || j.verifies.Load() != 2 || j.providerCalls() != 2 || observe() != primaryEffects {
		t.Fatal("historical passkey retry reverified or redelivered credentials")
	}
	if factor != "" {
		if result.SignedIn || !result.ChallengeRequired || result.ChallengeMethod != "totp" || result.ChallengeID == "" || len(signed.cookies) != 0 || signed.header.Get("X-CSRF-Token") != "" || signed.header.Get("X-MFA-Token") == "" {
			t.Fatal("CAPTCHA bypassed the enrolled independent factor")
		}
		childCommand, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		completion := map[string]any{"commandID": childCommand, "preAuthID": original.FlowID, "challengeID": result.ChallengeID, "factorID": factor, "token": signed.header.Get("X-MFA-Token"), "code": passwordMFAFixtureCode(secret, time.Now().Add(30*time.Second)), "callbackURL": c.Passkey.Flow.CallbackURL, "trustDevice": false}
		signed = request(http.MethodPost, "/v1/mfa/totp-verify", completion, cookies, "", "passkey")
		if signed.status != 200 || json.Unmarshal(signed.body, &result) != nil || !result.SignedIn || result.CommitOutcome != "committed" {
			t.Fatal("selected CAPTCHA primary could not complete real TOTP", signed.status)
		}
		childRetry := request(http.MethodPost, "/v1/mfa/totp-verify", completion, cookies, "", "passkey")
		if childRetry.status != 409 || len(childRetry.cookies) != 0 || childRetry.header.Get("X-CSRF-Token") != "" || j.providerCalls() != 2 {
			t.Fatal("TOTP retry redelivered or reran the primary CAPTCHA")
		}
	} else if !result.SignedIn || result.ChallengeRequired {
		t.Fatal("known-empty selected primary did not issue a session")
	}
	if len(signed.cookies) != 1 || signed.header.Get("X-CSRF-Token") == "" {
		t.Fatal("fresh selected session or synchronizer absent")
	}
	for _, value := range []string{signed.cookies[0].Value, signed.header.Get("X-CSRF-Token")} {
		if bytes.Contains(signed.body, []byte(value)) {
			t.Fatal("selected passkey response disclosed browser credentials in JSON")
		}
	}
	want := effects{sessions: before.sessions + 1, evidence: before.evidence + 1, winners: before.winners + 1, aliases: before.aliases + 1}
	if observe() != want {
		t.Fatal("selected passkey CAPTCHA duplicated or omitted a native effect")
	}
	token, err := session.ParseToken(signed.cookies[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	browser, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := features.Passkeys()
	if err != nil {
		t.Fatal(err)
	}
	current, err := owner.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: browser})
	if err != nil || !current.Authenticated {
		t.Fatal("fresh selected passkey CAPTCHA session is unusable", err)
	}
	bindings, err := current.Session.Bindings()
	if err != nil || bindings.UserID != user || bindings.Authentication.Proof.Method != "passkey" {
		t.Fatal("selected session lost the genuine assertion's user or method", err)
	}
	if factor != "" {
		metadata, err := current.Session.MFAAuthentication().Bindings()
		if err != nil || metadata.Method != "totp" || metadata.PrimaryCommandID != command {
			t.Fatal("selected CAPTCHA session lost its original passkey/TOTP provenance", err)
		}
	}
	var expires time.Time
	if err := f.pool.Raw().QueryRow(ctx, `SELECT expires_at FROM passkey_signin_captcha.captcha_issued_evidence WHERE tenant_id=$1 AND consumer_command_id=$2`, otpTenant, commandBytes).Scan(&expires); err != nil {
		t.Fatal("original finalized evidence expiry unavailable", err)
	}
	if remaining := time.Until(expires); remaining > 0 {
		timer := time.NewTimer(remaining)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	historical := request(http.MethodPost, "/v1/passkey/signin-verify", body, cookies, "", "")
	if len(historical.cookies) != 0 || historical.header.Get("X-CSRF-Token") != "" || historical.header.Get("X-MFA-Token") != "" || j.verifies.Load() != 2 || j.providerCalls() != 2 || observe() != want {
		t.Fatal("expired historical CAPTCHA use was renewed or redelivered authentication")
	}
	j.proved.Store(true)
}
