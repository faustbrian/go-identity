//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	primitive "github.com/faustbrian/go-password/v2"
)

type referencePhoneSigninCaptchaJourney struct {
	// totp enrolls TOTP from a CAPTCHA-verified session and completes the
	// next CAPTCHA-verified challenge with it over HTTPS.
	totp bool
	// lastLogin, when set, proves the CAPTCHA-verified session records the
	// primary's last-login method for a consenting account.
	lastLogin *referenceIdentifierLastLoginFixture
	// mfa continues the CAPTCHA-verified attempt to a security-key MFA
	// challenge; mfaStarted marks that part of the journey.
	mfa        bool
	mfaStarted atomic.Bool
	// deviceUse defers the journey to the remembered-device fixture, which
	// signs in with CAPTCHA and the device.
	deviceUse                     bool
	checks, verifies, comparisons atomic.Int32
	originalFlow                  atomic.Value
	providerCalls                 func() int32
	proved                        atomic.Bool
	native                        passwordpg.SigninConfig
	device                        session.BrowserDeviceConfig
}

type referencePhoneSigninCaptchaPolicy struct {
	checks *atomic.Int32
}

func (p referencePhoneSigninCaptchaPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	if r.Action != "identity.risk.captcha-issue" {
		return (referencePhoneSigninPolicy{}).Decide(ctx, c)
	}
	p.checks.Add(1)
	operation, _ := r.Attributes["identity.captcha.operation"].String()
	kind, _ := r.Attributes["identity.captcha.flow-kind"].String()
	preAuth, _ := r.Attributes["identity.captcha.pre-auth"].String()
	challenge, _ := r.Attributes["identity.captcha.challenge"].String()
	request, _ := r.Attributes["identity.captcha.request"].String()
	digest, digestErr := base64.RawURLEncoding.DecodeString(request)
	_, flowErr := identity.ParsePreAuthTransactionID(preAuth)
	if c.PolicyRevision == 9 && r.Tenant == otpTenant && r.Subject.Kind == authorization.SubjectServiceAccount && r.Subject.ID == "AAAAAAAAAAAAAAAAAAAAAw" &&
		r.Resource.Type == "identity.anonymous-flow" && string(r.Resource.ID) == preAuth && challenge == preAuth &&
		operation == "identity.phone.password-signin" && kind == string(risk.FlowPreAuth) && flowErr == nil && digestErr == nil && len(digest) == 32 {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
}

func TestReferencePostgresPhonePasswordSigninCaptchaHTTPS(t *testing.T) {
	journey := &referencePhoneSigninCaptchaJourney{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, phoneEnrollment: true, phonePassword: true,
		phoneSigninCaptcha: journey,
	}, true)
	if !journey.proved.Load() {
		t.Fatal("selected phone CAPTCHA consumer was skipped")
	}
}

// A CAPTCHA-verified phone/password attempt of an enrolled account continues
// to MFA; the challenge consumes the CAPTCHA use.
// A CAPTCHA-verified verified-phone/password attempt of a TOTP-enrolled
// account continues to a TOTP challenge that its HTTPS TOTP completion
// finishes.
func TestReferencePostgresPhonePasswordSigninCaptchaTOTPHTTPS(t *testing.T) {
	journey := &referencePhoneSigninCaptchaJourney{totp: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, phoneEnrollment: true, phonePassword: true, phoneTOTP: true, phoneTOTPHTTP: true, mfaEnrollment: true,
		phoneSigninCaptcha: journey,
	}, true)
	if !journey.proved.Load() {
		t.Fatal("phone CAPTCHA TOTP journey was skipped")
	}
}

func TestReferencePostgresPhonePasswordSigninCaptchaMFAHTTPS(t *testing.T) {
	journey := &referencePhoneSigninCaptchaJourney{mfa: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, phoneEnrollment: true, phonePassword: true, phoneTOTP: true, mfaEnrollment: true,
		securityKeys: true, phoneSigninCaptcha: journey,
	}, true)
	if !journey.proved.Load() {
		t.Fatal("phone CAPTCHA MFA journey was skipped")
	}
}

func (j *referencePhoneSigninCaptchaJourney) configure(t *testing.T, c *reference.StoreConfiguration) reference.PasswordSigninCaptchaConfiguration {
	t.Helper()
	fixture := reference.StoreConfiguration{PasswordSignup: &reference.PasswordSignupConfiguration{}}
	j.providerCalls = selectReferenceSignupCaptcha(t, &fixture, &j.verifies, "hcaptcha")
	profile := fixture.PasswordSignup.Captcha
	issuer := profile.Issuer
	verify := issuer.Verify
	issuer.Verify = func(ctx context.Context, request risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
		binding, err := request.Flow.Bindings()
		flow, _ := j.originalFlow.Load().(string)
		if err != nil || binding.Kind != risk.FlowPreAuth || binding.Operation != "identity.phone.password-signin" ||
			binding.Tenant != otpTenant || flow == "" || binding.AnonymousFlow != flow || binding.PreAuthTransaction != flow ||
			binding.ChallengeID != flow || binding.Subject != "" || binding.Session != "" || binding.Actor != "" {
			t.Error("phone CAPTCHA lost the exact original phone/password pre-auth flow")
			return risk.CaptchaObservation{}, risk.ErrInvalidEvidenceRequest
		}
		return verify(ctx, request)
	}
	now := c.PasswordSignin.Native.Verifier.Now
	c.PasswordSignin.Native.Verifier.Now = func() time.Time {
		// Enrollment and its later email/password session are real consumers of
		// this shared verifier; only the selected phone attempt is measured.
		if flow, _ := j.originalFlow.Load().(string); flow != "" {
			if !j.mfaStarted.Load() && j.verifies.Load() != 2 {
				t.Error("phone password comparison preceded valid CAPTCHA")
			}
			j.comparisons.Add(1)
		}
		return now()
	}
	j.native, j.device = c.PasswordSignin.Native, *c.HTTPPreAuth.Device
	return reference.PasswordSigninCaptchaConfiguration{
		ConfigurationID: profile.ConfigurationID, Schema: "phone_signin_captcha", Replay: profile.Replay, Issuer: issuer,
		EnvelopeKeys: profile.EnvelopeKeys, CurrentEnvelopeKey: profile.CurrentEnvelopeKey,
	}
}

func assertReferencePhoneSigninCaptchaWire(t *testing.T, server *reference.Server) {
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
		t.Fatal("phone CAPTCHA OpenAPI", err)
	}
	phone := document.Paths["/v1/phone/password-signin"].Post.RequestBody.Content["application/json"].Schema
	email := document.Paths["/v1/password/signin"].Post.RequestBody.Content["application/json"].Schema
	signup := document.Paths["/v1/password/signup"].Post.RequestBody.Content["application/json"].Schema
	if !slices.Contains(phone.Required, "captchaToken") || !phone.Properties["captchaToken"].WriteOnly ||
		slices.Contains(email.Required, "captchaToken") || slices.Contains(signup.Required, "captchaToken") {
		t.Fatal("phone CAPTCHA selection changed the wrong request contract")
	}
}

func (j *referencePhoneSigninCaptchaJourney) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, client *http.Client, base, origin, callback string, user identity.UserID, readSession func([]*http.Cookie) bool) {
	t.Helper()
	const number = "+12025550123"
	const candidate = "synthetic-registration-password"
	if j.deviceUse {
		return
	}
	if j.totp {
		j.mfaStarted.Store(true)
		invoke := referenceCaptchaMFAInvoke(t, ctx, client, base, origin)
		signin := func(token string) referenceCaptchaMFAStarted {
			t.Helper()
			response, wire := invoke(http.MethodPost, "/v1/session/preauth-issue", map[string]any{"method": "phone-password", "identifier": number, "remember": false}, "", "", nil)
			var flow sessionhttp.PreAuthResponse
			if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &flow) != nil || !flow.Issued {
				t.Fatal("phone CAPTCHA TOTP flow", response.StatusCode)
			}
			j.originalFlow.Store(string(flow.FlowID))
			body := map[string]any{"flowID": flow.FlowID, "phoneNumber": number, "password": candidate, "callbackURL": callback, "remember": false, "captchaToken": token}
			cookies := response.Cookies()
			response, wire = invoke(http.MethodPost, "/v1/phone/password-signin", body, "", "", cookies)
			s := referenceCaptchaMFAStarted{flow: flow.FlowID, cookies: cookies, response: response, path: "/v1/phone/password-signin", body: body}
			_ = json.Unmarshal(wire, &s.out)
			return s
		}
		proveReferenceCaptchaTOTPCompletion(t, ctx, f, features, client, base, origin, callback, "phone_signin_captcha", "phone-password", signin)
		j.originalFlow.Store("")
		// The shared journey signs this account in again by email afterwards:
		// return it to known-empty factor authority.
		if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1,active_factors=0 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)); err != nil {
			t.Fatal(err)
		}
		j.proved.Store(true)
		return
	}
	if j.mfa {
		j.mfaStarted.Store(true)
		invoke := referenceCaptchaMFAInvoke(t, ctx, client, base, origin)
		signin := func(token string) referenceCaptchaMFAStarted {
			t.Helper()
			response, wire := invoke(http.MethodPost, "/v1/session/preauth-issue", map[string]any{"method": "phone-password", "identifier": number, "remember": false}, "", "", nil)
			var flow sessionhttp.PreAuthResponse
			if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &flow) != nil || !flow.Issued {
				t.Fatal("phone CAPTCHA MFA flow", response.StatusCode)
			}
			j.originalFlow.Store(string(flow.FlowID))
			body := map[string]any{"flowID": flow.FlowID, "phoneNumber": number, "password": candidate, "callbackURL": callback, "remember": false}
			if token != "" {
				body["captchaToken"] = token
			}
			cookies := response.Cookies()
			response, wire = invoke(http.MethodPost, "/v1/phone/password-signin", body, "", "", cookies)
			s := referenceCaptchaMFAStarted{flow: flow.FlowID, cookies: cookies, response: response, path: "/v1/phone/password-signin", body: body}
			_ = json.Unmarshal(wire, &s.out)
			return s
		}
		proveReferenceCaptchaMFA(t, ctx, f, invoke, origin, user, "phone_signin_captcha", &j.verifies, &j.comparisons, signin)
		j.originalFlow.Store("")
		// The shared journey signs this account in again by email afterwards:
		// return it to known-empty factor authority.
		if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1,active_factors=0 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)); err != nil {
			t.Fatal(err)
		}
		j.proved.Store(true)
		return
	}
	transport := *client
	transport.Jar = nil
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	invoke := func(method, path string, body any, cookies []*http.Cookie, csrf string) (*http.Response, []byte) {
		t.Helper()
		var encoded []byte
		if body != nil {
			var err error
			encoded, err = json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(encoded)
		}
		request, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(encoded))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Origin", origin)
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		if csrf != "" {
			request.Header.Set("X-CSRF-Token", csrf)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("phone CAPTCHA HTTPS request", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(wire) > 16384 || response.TLS == nil || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Location") != "" {
			t.Fatal("phone CAPTCHA HTTPS response violated bounds, cleanup or redirect policy")
		}
		for _, secret := range []string{number, candidate, referenceSignupCaptchaToken, referenceWrongHostnameToken} {
			if bytes.Contains(wire, []byte(secret)) {
				t.Fatal("phone CAPTCHA response disclosed submitted credentials")
			}
		}
		return response, wire
	}
	response, wire := invoke(http.MethodPost, "/v1/session/preauth-issue", map[string]any{"method": "phone-password", "identifier": number, "remember": false}, nil, "")
	var flow sessionhttp.PreAuthResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &flow) != nil || !flow.Issued || flow.CommitOutcome != "committed" || len(response.Cookies()) != 2 {
		t.Fatal("phone CAPTCHA original target-bound pre-auth", response.StatusCode)
	}
	cookies := response.Cookies()
	j.originalFlow.Store(string(flow.FlowID))
	defer j.originalFlow.Store("")
	var flowCookie, deviceCookie *http.Cookie
	for _, cookie := range cookies {
		switch cookie.Name {
		case "__Host-identity_flow":
			flowCookie = cookie
		case "__Host-identity_device":
			deviceCookie = cookie
		}
	}
	if flowCookie == nil || deviceCookie == nil {
		t.Fatal("phone CAPTCHA original browser custody missing")
	}
	codec, err := session.NewBrowserDeviceCodec(j.device)
	if err != nil {
		t.Fatal(err)
	}
	device, err := codec.Resolve(ctx, time.Now(), otpTenant, origin, deviceCookie.Value)
	if err != nil || device.DeviceID() == "" {
		t.Fatal("phone CAPTCHA original browser device", err)
	}
	original, err := sessionpg.ReadPreAuth(ctx, f.pool.Raw(), j.native.Session, otpTenant, flow.FlowID)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := original.Bindings()
	if err != nil || binding.Binding.Intent.Action != "identity.phone.password-signin" || binding.Binding.Intent.Origin != origin || binding.Binding.Intent.CallbackURL != callback || !binding.Binding.IssuedAt.Equal(flow.IssuedAt) || !binding.Binding.ExpiresAt.Equal(flow.ExpiresAt) {
		t.Fatal("phone CAPTCHA replaced the original phone intent", err)
	}
	preauth, err := features.PhoneSigninPreAuth()
	if err != nil {
		t.Fatal(err)
	}
	target, err := preauth.BindPreAuthIdentifier(ctx, otpTenant, number)
	if err != nil || target == ([32]byte{}) || binding.Binding.Intent.IdentifierBinding != target {
		t.Fatal("phone CAPTCHA pre-auth is not bound to the original canonical number", err)
	}
	var originalRecord []byte
	if err := f.pool.Raw().QueryRow(ctx, `SELECT record FROM session_store.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2`, otpTenant, string(flow.FlowID)).Scan(&originalRecord); err != nil {
		t.Fatal(err)
	}
	defer clear(originalRecord)
	assertFlow := func(want string) {
		t.Helper()
		var state string
		var record []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT state,record FROM session_store.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2`, otpTenant, string(flow.FlowID)).Scan(&state, &record); err != nil || state != want || !bytes.Equal(record, originalRecord) {
			t.Fatal("phone CAPTCHA replaced or changed original pre-auth custody", err)
		}
		clear(record)
	}
	type effects struct{ sessions, proofs, evidence, winners, aliases int }
	readEffects := func() effects {
		t.Helper()
		var got effects
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM session_store.sessions),
 (SELECT count(*) FROM identity_password.signin_records),
 (SELECT count(*) FROM phone_signin_captcha.captcha_issued_evidence),
 (SELECT count(*) FROM phone_signin_captcha.captcha_replay_winners),
 (SELECT count(*) FROM phone_signin_captcha.captcha_replay_aliases)`).Scan(&got.sessions, &got.proofs, &got.evidence, &got.winners, &got.aliases); err != nil {
			t.Fatal("phone CAPTCHA durable effects", err)
		}
		return got
	}
	before := readEffects()
	owner, err := features.PhoneSignin()
	if err != nil || owner == nil {
		t.Fatal("phone CAPTCHA selected owner", err)
	}
	secret, err := primitive.NewSecret([]byte(candidate))
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "AAAAAAAAAAAAAAAAAAAAAw"}, Tenant: otpTenant, Action: "identity.phone.password-signin", Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.phone.password-signin"}}}
	ordinaryRequest := password.SigninRequest{TenantID: otpTenant, PreAuthID: flow.FlowID, Cookie: bearerauth.NewBearerCredential(flowCookie.Value), Identifier: number, Password: secret, Remember: binding.Binding.Intent.Remember, Caller: caller, Origin: origin, CallbackURL: callback, Network: "127.0.0.1", Device: device.DeviceID()}
	if ordinaryRequest.Validate() != nil {
		t.Fatal("phone CAPTCHA ordinary fallback request is not structurally valid")
	}
	ordinary, err := owner.Signin(ctx, ordinaryRequest)
	if err == nil || ordinary.State == auth.SignInStateAuthenticated || ordinary.SessionID != "" || ordinary.Issuance.Token != (session.Token{}) || ordinary.CSRFToken != (session.CSRFToken{}) || readEffects() != before || j.verifies.Load() != 0 || j.comparisons.Load() != 0 {
		t.Fatal("phone CAPTCHA owner fell back to ordinary password authentication")
	}
	assertFlow("issued")
	body := map[string]any{"flowID": flow.FlowID, "phoneNumber": number, "password": candidate, "callbackURL": callback, "remember": false}
	response, wire = invoke(http.MethodPost, "/v1/phone/password-signin", body, cookies, "")
	var missing passwordhttp.SigninResponse
	if response.StatusCode != http.StatusBadRequest || json.Unmarshal(wire, &missing) != nil || missing.SignedIn || missing.SessionID != "" || missing.ChallengeRequired || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" || readEffects() != before || j.providerCalls() != 0 || j.verifies.Load() != 0 || j.checks.Load() != 0 || j.comparisons.Load() != 0 {
		t.Fatal("missing phone CAPTCHA reached provider, password or credential delivery", response.StatusCode)
	}
	body["captchaToken"] = referenceWrongHostnameToken
	response, wire = invoke(http.MethodPost, "/v1/phone/password-signin", body, cookies, "")
	var rejected passwordhttp.SigninResponse
	if response.StatusCode != http.StatusServiceUnavailable || json.Unmarshal(wire, &rejected) != nil || rejected.SignedIn || rejected.SessionID != "" || rejected.ChallengeRequired || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" || readEffects() != before || j.providerCalls() != 1 || j.verifies.Load() != 1 || j.comparisons.Load() != 0 {
		t.Fatal("denied phone CAPTCHA reached password, MFA or session effects", response.StatusCode)
	}
	assertFlow("issued")
	if j.lastLogin != nil {
		j.lastLogin.consent(t, ctx, f, user)
	}
	body["captchaToken"] = referenceSignupCaptchaToken
	response, wire = invoke(http.MethodPost, "/v1/phone/password-signin", body, cookies, "")
	var signed passwordhttp.SigninResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &signed) != nil || !signed.SignedIn || signed.SessionID == "" || signed.ChallengeRequired || signed.ChallengeID != "" || signed.CommitOutcome != "committed" || signed.Recovery == nil || signed.Recovery.FlowID != flow.FlowID || j.providerCalls() != 2 || j.verifies.Load() != 2 || j.comparisons.Load() == 0 || j.checks.Load() == 0 {
		t.Fatal("valid phone/password CAPTCHA did not commit native authentication", response.StatusCode, signed.Error)
	}
	sessionCookies, csrf := response.Cookies(), response.Header.Get("X-CSRF-Token")
	if j.lastLogin != nil && j.lastLogin.hint != nil {
		// Beside the one session credential, a selected last-login hint adds
		// exactly its advisory host-only cookie naming the primary's method.
		j.lastLogin.assertHint(t, ctx, response, origin)
		sessionCookies = slices.DeleteFunc(sessionCookies, func(c *http.Cookie) bool { return c.Name == "__Host-identity_last_method" })
	}
	if j.lastLogin != nil {
		if method := j.lastLogin.recorded(t, ctx, f, user); method != string(j.lastLogin.method) {
			t.Fatal("the CAPTCHA-verified phone session did not record its last-login method", method)
		}
		j.lastLogin.proven = true
	}
	attributes, err := j.native.Issuance.Cookie.DeletionAttributes()
	if err != nil || len(sessionCookies) != 1 || sessionCookies[0].Name != attributes.Name || !sessionCookies[0].Secure || !sessionCookies[0].HttpOnly || sessionCookies[0].Path != "/" || sessionCookies[0].Domain != "" || sessionCookies[0].SameSite != attributes.SameSite || sessionCookies[0].MaxAge != 0 || !sessionCookies[0].Expires.IsZero() || csrf == "" || !readSession(sessionCookies) {
		t.Fatal("phone CAPTCHA did not deliver one readable native browser cookie", err)
	}
	for _, value := range []string{flowCookie.Value, deviceCookie.Value, sessionCookies[0].Value, csrf} {
		if bytes.Contains(wire, []byte(value)) {
			t.Fatal("phone CAPTCHA response disclosed browser credentials")
		}
	}
	want := effects{sessions: before.sessions + 1, proofs: before.proofs + 1, evidence: before.evidence + 1, winners: before.winners + 1, aliases: before.aliases + 1}
	if readEffects() != want {
		t.Fatal("phone CAPTCHA duplicated or omitted native durable effects")
	}
	assertFlow("consumed")
	var purpose, subject string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT purpose,user_id FROM identity_password.signin_records WHERE tenant_id=$1 AND proof_id=$2`, otpTenant, string(signed.CommandID)).Scan(&purpose, &subject); err != nil || purpose != "identity.phone.password-signin" || subject != string(user) {
		t.Fatal("phone CAPTCHA lost verified-phone password provenance", err)
	}
	command, err := base64.RawURLEncoding.DecodeString(string(signed.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var finalized int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM phone_signin_captcha.captcha_issued_evidence WHERE tenant_id=$1 AND anonymous_flow_id=$2 AND consumer_command_id=$3 AND consumer_purpose='identity.phone.password-signin' AND state='finalized' AND terminal_at>=reserved_at AND terminal_at<expires_at`, otpTenant, string(flow.FlowID), command).Scan(&finalized); err != nil || finalized != 1 {
		t.Fatal("phone CAPTCHA did not finalize the original phone command", err)
	}
	comparisons := j.comparisons.Load()
	response, wire = invoke(http.MethodPost, "/v1/phone/password-signin", body, cookies, "")
	var repeated passwordhttp.SigninResponse
	if response.StatusCode == http.StatusOK || json.Unmarshal(wire, &repeated) != nil || repeated.SignedIn || repeated.SessionID != "" || repeated.ChallengeRequired || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" || readEffects() != want || j.comparisons.Load() != comparisons {
		t.Fatal("repeated phone CAPTCHA flow redelivered credentials or effects", response.StatusCode)
	}
	assertFlow("consumed")
	response, wire = invoke(http.MethodGet, "/v1/session/get", nil, sessionCookies, "")
	var current sessionhttp.GetResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &current) != nil || !current.Authenticated || current.Session == nil || current.Session.ID != signed.SessionID || current.Principal == nil || current.Principal.UserID != user {
		t.Fatal("phone CAPTCHA native cookie is not readable for its verified user")
	}
	response, wire = invoke(http.MethodPost, "/v1/session/signout", map[string]any{}, sessionCookies, csrf)
	var logout sessionhttp.SignOutResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &logout) != nil || !logout.SignedOut || logout.CommitOutcome != "committed" || readSession(sessionCookies) {
		t.Fatal("phone CAPTCHA native session failed signout", response.StatusCode)
	}
	j.proved.Store(true)
}
