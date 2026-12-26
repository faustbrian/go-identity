//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-identifier/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	emailhttp "github.com/faustbrian/go-identity/http/email"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	primitive "github.com/faustbrian/go-password/v2"
)

type referenceSigninCaptchaJourney struct {
	localized bool
	// lastLogin also records the advisory last-login method of the
	// CAPTCHA-verified session, for an account that consented to it.
	// lastLoginTOTP additionally enrolls TOTP and proves the CAPTCHA-verified
	// challenge's TOTP completion records it.
	lastLogin, lastLoginTOTP bool
	// recovery enrolls TOTP with recovery codes from a CAPTCHA-verified
	// session and completes the next CAPTCHA-verified challenge with a code.
	recovery bool
	// otp enrolls an email OTP factor from a CAPTCHA-verified session and
	// completes the next CAPTCHA-verified challenge with a sent code.
	otp bool
	// mfa selects a security-key MFA continuation after the CAPTCHA-verified
	// comparison; mfaStarted marks the MFA part of the journey.
	mfa                           bool
	mfaStarted                    atomic.Bool
	checks, verifies, comparisons atomic.Int32
	originalFlow                  atomic.Value
	providerCalls                 func() int32
	signin                        passwordpg.SigninConfig
	device                        session.BrowserDeviceConfig
}

type referenceSigninCaptchaPolicy struct {
	referenceRegistrationPolicy
	checks *atomic.Int32
}

func (p referenceSigninCaptchaPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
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
	_, flowErr := identity.ParsePreAuthTransactionID(preAuth)
	if c.PolicyRevision == 9 && r.Tenant == otpTenant && r.Subject.Kind == authorization.SubjectServiceAccount && r.Subject.ID == "AAAAAAAAAAAAAAAAAAAAAw" &&
		r.Resource.Type == "identity.anonymous-flow" && string(r.Resource.ID) == preAuth && challenge == preAuth &&
		operation == "identity.password.signin" && kind == string(risk.FlowPreAuth) && flowErr == nil && digestErr == nil && len(digest) == 32 {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
}

func TestReferencePostgresPasswordSigninCaptchaHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, signinCaptcha: &referenceSigninCaptchaJourney{}})
}

// A CAPTCHA-verified email/password attempt of an enrolled account continues
// to MFA; the challenge consumes the CAPTCHA use and completion needs none.
func TestReferencePostgresPasswordSigninCaptchaMFAHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, securityKeys: true, signinCaptcha: &referenceSigninCaptchaJourney{mfa: true}})
}

// A CAPTCHA-verified email/password session records the advisory last-login
// method for an account that consented to it.
func TestReferencePostgresPasswordSigninCaptchaLastLoginHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, signinCaptcha: &referenceSigninCaptchaJourney{lastLogin: true}})
}

// A CAPTCHA-verified email/password attempt continues to MFA that a recovery
// code completes, asking for no CAPTCHA.
func TestReferencePostgresPasswordSigninCaptchaRecoveryHTTPS(t *testing.T) {
	journey := &referenceSigninCaptchaJourney{recovery: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, passwordRecovery: true, signinCaptcha: journey}, true)
	if !journey.mfaStarted.Load() {
		t.Fatal("the CAPTCHA MFA journey was not reached")
	}
}

// A CAPTCHA-verified email/password attempt continues to MFA that a sent OTP
// completes, asking for no CAPTCHA.
func TestReferencePostgresPasswordSigninCaptchaOTPHTTPS(t *testing.T) {
	journey := &referenceSigninCaptchaJourney{otp: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, mfaOTPEnrollment: true, signinCaptcha: journey}, true)
	if !journey.mfaStarted.Load() {
		t.Fatal("the CAPTCHA MFA journey was not reached")
	}
}

// A CAPTCHA-verified email/password sign-in of a TOTP account continues to a
// challenge that consumes the CAPTCHA use; the TOTP completion records the
// last-login method.
func TestReferencePostgresPasswordSigninCaptchaTOTPLastLoginHTTPS(t *testing.T) {
	journey := &referenceSigninCaptchaJourney{lastLogin: true, lastLoginTOTP: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, signinCaptcha: journey}, true)
	if !journey.mfaStarted.Load() {
		t.Fatal("the CAPTCHA MFA journey was not reached")
	}
}

func TestReferencePostgresLocalizedPasswordSigninCaptchaHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, passwordSigninLocalization: true,
		signinCaptcha: &referenceSigninCaptchaJourney{localized: true},
	})
}

func (j *referenceSigninCaptchaJourney) configure(t *testing.T, c *reference.StoreConfiguration) reference.PasswordSigninCaptchaConfiguration {
	t.Helper()
	fixture := reference.StoreConfiguration{PasswordSignup: &reference.PasswordSignupConfiguration{}}
	j.providerCalls = selectReferenceSignupCaptcha(t, &fixture, &j.verifies, "hcaptcha")
	profile := fixture.PasswordSignup.Captcha
	issuer := profile.Issuer
	verify := issuer.Verify
	issuer.Verify = func(ctx context.Context, request risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
		binding, err := request.Flow.Bindings()
		flow, _ := j.originalFlow.Load().(string)
		if err != nil || binding.Kind != risk.FlowPreAuth || binding.Operation != "identity.password.signin" ||
			binding.Tenant != otpTenant || flow == "" || binding.AnonymousFlow != flow || binding.PreAuthTransaction != flow ||
			binding.ChallengeID != flow || binding.Subject != "" || binding.Session != "" || binding.Actor != "" {
			t.Error("selected signin CAPTCHA lost the exact original pre-auth flow")
			return risk.CaptchaObservation{}, risk.ErrInvalidEvidenceRequest
		}
		return verify(ctx, request)
	}
	now := c.PasswordSignin.Native.Verifier.Now
	c.PasswordSignin.Native.Verifier.Now = func() time.Time {
		if !j.mfaStarted.Load() && j.verifies.Load() != 2 {
			t.Error("password comparison preceded the valid selected CAPTCHA")
		}
		j.comparisons.Add(1)
		return now()
	}
	if j.lastLogin {
		policy, err := session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{
			Namespace: referenceEmailOTPLastLoginNamespace, NoticeVersion: "login-method.explicit.1",
			Methods: j.lastLoginMethods(), Retention: 72 * time.Hour,
		})
		if err != nil {
			t.Fatal(err)
		}
		c.Session.LastLoginMethodHistory = true
		c.Session.LastLoginMethod = &policy
	}
	j.signin, j.device = c.PasswordSignin.Native, *c.HTTPPreAuth.Device
	return reference.PasswordSigninCaptchaConfiguration{
		ConfigurationID: profile.ConfigurationID, Schema: "signin_captcha", Replay: profile.Replay, Issuer: issuer,
		EnvelopeKeys: profile.EnvelopeKeys, CurrentEnvelopeKey: profile.CurrentEnvelopeKey,
	}
}

func assertReferenceSigninCaptchaWire(t *testing.T, server *reference.Server, localized bool) {
	t.Helper()
	var document struct {
		Paths map[string]struct {
			Post struct {
				Responses   map[string]struct{ Headers map[string]json.RawMessage }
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
		t.Fatal("selected signin CAPTCHA OpenAPI", err)
	}
	signin := document.Paths["/v1/password/signin"].Post.RequestBody.Content["application/json"].Schema
	signup := document.Paths["/v1/password/signup"].Post.RequestBody.Content["application/json"].Schema
	if !slices.Contains(signin.Required, "captchaToken") || !signin.Properties["captchaToken"].WriteOnly || slices.Contains(signup.Required, "captchaToken") {
		t.Fatal("selected signin CAPTCHA changed the wrong request wire")
	}
	signinResponses := document.Paths["/v1/password/signin"].Post.Responses
	if (signinResponses["503"].Headers["Content-Language"] != nil) != localized || signinResponses["200"].Headers["Content-Language"] != nil {
		t.Fatal("CAPTCHA sign-in advertised the wrong localization profile")
	}
}

func (j *referenceSigninCaptchaJourney) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	transport := *client
	transport.Jar = nil
	invoke := func(method, path string, body any, key, csrf string, cookies []*http.Cookie) (*http.Response, []byte) {
		t.Helper()
		var encoded []byte
		if body != nil {
			var err error
			encoded, err = json.Marshal(body)
			if err != nil {
				t.Fatal("signin CAPTCHA request encoding", err)
			}
			defer clear(encoded)
		}
		request, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(encoded))
		if err != nil {
			t.Fatal("signin CAPTCHA request", err)
		}
		request.Header.Set("Origin", origin)
		if j.localized && path == "/v1/password/signin" {
			request.Header.Set("Accept-Language", "fi")
		}
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		if csrf != "" {
			request.Header.Set("X-CSRF-Token", csrf)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("signin CAPTCHA HTTPS exchange", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(wire) > 16384 || response.TLS == nil || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("signin CAPTCHA HTTPS response bounds or cleanup")
		}
		return response, wire
	}
	issue := func(method string) (sessionhttp.PreAuthResponse, []*http.Cookie) {
		t.Helper()
		response, wire := invoke(http.MethodPost, "/v1/session/preauth-issue", map[string]string{"method": method}, "", "", nil)
		var flow sessionhttp.PreAuthResponse
		if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &flow) != nil || !flow.Issued || flow.CommitOutcome != "committed" {
			t.Fatal("signin CAPTCHA original browser flow", response.StatusCode)
		}
		return flow, response.Cookies()
	}

	const address = "signin-captcha-recipient@example.invalid"
	const candidate = "synthetic-registration-password"
	registration, registrationCookies := issue("signup")
	response, wire := invoke(http.MethodPost, "/v1/password/signup", map[string]any{"flowID": registration.FlowID, "email": address, "password": candidate, "callbackURL": origin + "/confirm"}, "reference-signin-captcha-signup", "", registrationCookies)
	var registered passwordhttp.SignupResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &registered) != nil || !registered.VerificationRequired || registered.CommitOutcome != "committed" || len(response.Cookies()) != 0 {
		t.Fatal("signin CAPTCHA genuine registration", response.StatusCode)
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal("signin CAPTCHA verification delivery", err)
	}
	var link string
	select {
	case link = <-messages:
	case <-ctx.Done():
		t.Fatal("signin CAPTCHA verification message missing")
	}
	callback, err := url.Parse(link)
	if err != nil || callback.Query().Get("token") == "" {
		t.Fatal("signin CAPTCHA verification link")
	}
	response, wire = invoke(http.MethodPost, "/v1/email/verification-confirm", map[string]string{"token": callback.Query().Get("token"), "callback": origin + "/confirm", "commandID": string(commandIDForReference(t))}, "", "", nil)
	var confirmed emailhttp.ConfirmationResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &confirmed) != nil || !confirmed.Confirmed || confirmed.Address == nil || len(response.Cookies()) != 0 {
		t.Fatal("signin CAPTCHA genuine verified identity", response.StatusCode)
	}
	var emptyFactors int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_mfa.factor_authorities WHERE tenant_id=$1 AND user_id=$2 AND active_factors=0 AND version=1`, otpTenant, string(confirmed.Address.UserID)).Scan(&emptyFactors); err != nil || emptyFactors != 1 {
		t.Fatal("native registration did not establish known-empty factor authority", err)
	}
	if j.lastLogin {
		// The account's explicit consent is the precondition; the durable
		// last-login tests prove the consent workflow itself.
		if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO session_store.last_login_methods(tenant_id,user_id,namespace,notice_version,consented_at) VALUES($1,$2,$3,'login-method.explicit.1',$4)`,
			otpTenant, string(confirmed.Address.UserID), referenceEmailOTPLastLoginNamespace, time.Now().UTC().Add(-time.Minute).Format("2006-01-02T15:04:05.000000000Z")); err != nil {
			t.Fatal("last-login consent precondition", err)
		}
	}
	if j.mfa {
		// The enrolled-account journey keeps the identifier's sign-in budget
		// for its own attempts; the single-factor journey proves the rest.
		j.proveMFA(t, ctx, f, invoke, issue, origin, confirmed.Address.UserID, address, candidate)
		return
	}

	flow, cookies := issue("password")
	j.originalFlow.Store(string(flow.FlowID))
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
		t.Fatal("selected signin lost original flow or device cookie")
	}
	codec, err := session.NewBrowserDeviceCodec(j.device)
	if err != nil {
		t.Fatal(err)
	}
	device, err := codec.Resolve(ctx, time.Now(), otpTenant, origin, deviceCookie.Value)
	if err != nil || device.DeviceID() == "" {
		t.Fatal("selected signin original browser device", err)
	}
	original, err := sessionpg.ReadPreAuth(ctx, f.pool.Raw(), j.signin.Session, otpTenant, flow.FlowID)
	if err != nil {
		t.Fatal("selected signin original pre-auth custody", err)
	}
	binding, err := original.Bindings()
	if err != nil || binding.Binding.Intent.Action != "identity.password.signin" || binding.Binding.Intent.Origin != origin || binding.Binding.Intent.CallbackURL != origin+"/reset" || !binding.Binding.IssuedAt.Equal(flow.IssuedAt) || !binding.Binding.ExpiresAt.Equal(flow.ExpiresAt) {
		t.Fatal("selected signin original intent changed", err)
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
			t.Fatal("selected signin changed or replaced its original pre-auth custody", err)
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
 (SELECT count(*) FROM signin_captcha.captcha_issued_evidence),
 (SELECT count(*) FROM signin_captcha.captcha_replay_winners),
 (SELECT count(*) FROM signin_captcha.captcha_replay_aliases)`).Scan(&got.sessions, &got.proofs, &got.evidence, &got.winners, &got.aliases); err != nil {
			t.Fatal("selected signin durable effects", err)
		}
		return got
	}
	before := readEffects()
	owner, err := features.PasswordSignin()
	if err != nil {
		t.Fatal(err)
	}
	secret, err := primitive.NewSecret([]byte(candidate))
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	input, err := identifier.NewInput(address)
	if err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "AAAAAAAAAAAAAAAAAAAAAw"}, Tenant: otpTenant, Action: "identity.password.signin", Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.password.signin"}}}
	ordinaryRequest := password.SigninRequest{TenantID: otpTenant, PreAuthID: flow.FlowID, Cookie: bearerauth.NewBearerCredential(flowCookie.Value), Identifier: input, Password: secret, Remember: binding.Binding.Intent.Remember, Caller: caller, Origin: origin, CallbackURL: origin + "/reset", Network: "127.0.0.1", Device: device.DeviceID()}
	if ordinaryRequest.Validate() != nil {
		t.Fatal("ordinary fallback fixture is not the genuine valid original request")
	}
	ordinary, err := owner.Signin(ctx, ordinaryRequest)
	if err == nil || ordinary.State == auth.SignInStateAuthenticated || ordinary.Issuance.Token != (session.Token{}) || ordinary.CSRFToken != (session.CSRFToken{}) || readEffects() != before || j.verifies.Load() != 0 || j.comparisons.Load() != 0 {
		t.Fatal("selected Reference owner fell back to ordinary password authentication")
	}
	assertFlow("issued")
	body := map[string]any{"flowID": flow.FlowID, "identifier": address, "password": candidate, "callbackURL": origin + "/reset"}
	response, wire = invoke(http.MethodPost, "/v1/password/signin", body, "", "", cookies)
	var missing passwordhttp.SigninResponse
	if response.StatusCode != http.StatusBadRequest || json.Unmarshal(wire, &missing) != nil || missing.SignedIn || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" || readEffects() != before || j.providerCalls() != 0 || j.verifies.Load() != 0 || j.checks.Load() != 0 || j.comparisons.Load() != 0 {
		t.Fatal("missing signin CAPTCHA reached authentication or provider work", response.StatusCode)
	}
	body["captchaToken"] = referenceWrongHostnameToken
	response, wire = invoke(http.MethodPost, "/v1/password/signin", body, "", "", cookies)
	var rejected passwordhttp.SigninResponse
	if response.StatusCode != http.StatusServiceUnavailable || json.Unmarshal(wire, &rejected) != nil || rejected.SignedIn || rejected.SessionID != "" || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" || j.providerCalls() != 1 || j.verifies.Load() != 1 || j.comparisons.Load() != 0 || readEffects() != before {
		t.Fatal("invalid selected signin CAPTCHA reached password or session effects", response.StatusCode)
	}
	if j.localized {
		var unavailable struct {
			Message string `json:"message"`
		}
		if err := json.Unmarshal(wire, &unavailable); err != nil {
			t.Fatal("localized CAPTCHA rejection was not JSON")
		}
		var varyByLanguage bool
		for _, line := range response.Header.Values("Vary") {
			for _, name := range strings.Split(line, ",") {
				varyByLanguage = varyByLanguage || strings.EqualFold(strings.TrimSpace(name), "Accept-Language")
			}
		}
		if rejected.Error != "unavailable" || unavailable.Message != "Sign-in is temporarily unavailable." ||
			response.Header.Get("Content-Language") != "en" || !varyByLanguage {
			t.Fatalf("CAPTCHA localization lost machine status or fallback (unavailable=%t message=%t language=%t vary=%t)",
				rejected.Error == "unavailable", unavailable.Message == "Sign-in is temporarily unavailable.",
				response.Header.Get("Content-Language") == "en", varyByLanguage)
		}
	}
	assertFlow("issued")
	body["captchaToken"] = referenceSignupCaptchaToken
	response, wire = invoke(http.MethodPost, "/v1/password/signin", body, "", "", cookies)
	var signed passwordhttp.SigninResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &signed) != nil || !signed.SignedIn || signed.SessionID == "" || signed.CommitOutcome != "committed" || signed.Recovery == nil || signed.Recovery.FlowID != flow.FlowID || j.providerCalls() != 2 || j.verifies.Load() != 2 || j.comparisons.Load() == 0 || j.checks.Load() == 0 {
		t.Fatal("selected Reference CAPTCHA signin did not commit genuine authentication", response.StatusCode, signed.Error)
	}
	if j.localized {
		assertReferenceUnlocalizedPasswordSigninSuccess(t, response, wire)
	}
	sessionCookies, csrfWire := response.Cookies(), response.Header.Get("X-CSRF-Token")
	attributes, err := j.signin.Issuance.Cookie.DeletionAttributes()
	if err != nil || len(sessionCookies) != 1 || sessionCookies[0].Name != attributes.Name || !sessionCookies[0].Secure || !sessionCookies[0].HttpOnly || sessionCookies[0].Path != "/" || sessionCookies[0].Domain != "" || sessionCookies[0].SameSite != attributes.SameSite || sessionCookies[0].MaxAge != 0 || !sessionCookies[0].Expires.IsZero() || csrfWire == "" {
		t.Fatal("selected Reference signin lost its native browser-session delivery", err)
	}
	for _, value := range []string{candidate, address, referenceSignupCaptchaToken, referenceWrongHostnameToken, flowCookie.Value, deviceCookie.Value, sessionCookies[0].Value, csrfWire} {
		if bytes.Contains(wire, []byte(value)) {
			t.Fatal("selected signin JSON disclosed submitted or delivered credentials")
		}
	}
	if j.lastLogin {
		var method string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT COALESCE(method,'') FROM session_store.last_login_methods WHERE tenant_id=$1 AND user_id=$2 AND namespace=$3`, otpTenant, string(confirmed.Address.UserID), referenceEmailOTPLastLoginNamespace).Scan(&method); err != nil || method != "password" {
			t.Fatal("the CAPTCHA-verified session did not record the last-login method", method, err)
		}
	}
	want := effects{sessions: before.sessions + 1, proofs: before.proofs + 1, evidence: before.evidence + 1, winners: before.winners + 1, aliases: before.aliases + 1}
	if readEffects() != want {
		t.Fatal("selected Reference signin duplicated or omitted native durable effects")
	}
	assertFlow("consumed")
	command, err := base64.RawURLEncoding.DecodeString(string(signed.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var finalized int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM signin_captcha.captcha_issued_evidence WHERE tenant_id=$1 AND anonymous_flow_id=$2 AND consumer_command_id=$3 AND consumer_purpose='identity.password.signin' AND state='finalized' AND terminal_at>=reserved_at AND terminal_at<expires_at`, otpTenant, string(flow.FlowID), command).Scan(&finalized); err != nil || finalized != 1 {
		t.Fatal("selected Reference signin lost its exact original finalized CAPTCHA use", err)
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	human := organizationHumanFromSession(t, ctx, sessions, sessionCookies, csrfWire)
	if human.user != confirmed.Address.UserID || human.sessionID != signed.SessionID {
		t.Fatal("selected signin cookie authenticated a different primary identity")
	}
	storedOwner, err := sessionpg.NewRepository(f.pool, j.signin.Session)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := storedOwner.Get(ctx, otpTenant, signed.SessionID)
	if err != nil || stored.Revoked || stored.FamilyRevoked {
		t.Fatal("selected signin session is not current on the primary", err)
	}
	spec, specErr := stored.Session.Bindings()
	token, tokenErr := session.ParseToken(sessionCookies[0].Value)
	digest, digestErr := token.Digest(j.signin.Issuance.LookupKey, otpTenant)
	csrf, csrfErr := session.ParseCSRFToken(csrfWire)
	if specErr != nil || tokenErr != nil || digestErr != nil || csrfErr != nil || spec.Lookup != digest || spec.UserID != human.user || spec.SessionID != signed.SessionID || spec.Authentication.Proof.Method != "password" || spec.Authentication.Proof.Assurance != auth.AssuranceSingleFactor || stored.Session.CSRFState().Check(session.CSRFBinding{TenantID: otpTenant, SessionID: signed.SessionID, SessionVersion: spec.Version}, csrf, j.signin.CSRFKey) != nil {
		t.Fatal("selected signin credentials do not belong to the current native primary session")
	}
	comparisons := j.comparisons.Load()
	response, wire = invoke(http.MethodPost, "/v1/password/signin", body, "", "", cookies)
	var duplicate passwordhttp.SigninResponse
	if response.StatusCode == http.StatusOK || json.Unmarshal(wire, &duplicate) != nil || duplicate.SignedIn || duplicate.SessionID != "" || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" || j.comparisons.Load() != comparisons || readEffects() != want {
		t.Fatal("consumed original CAPTCHA flow delivered another session", response.StatusCode)
	}
	assertFlow("consumed")
	response, wire = invoke(http.MethodGet, "/v1/session/get", nil, "", "", sessionCookies)
	var current sessionhttp.GetResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &current) != nil || !current.Authenticated || current.Session == nil || current.Session.ID != signed.SessionID || current.Principal == nil || current.Principal.UserID != human.user {
		t.Fatal("selected CAPTCHA session is not readable through the shared HTTPS owner")
	}
	response, wire = invoke(http.MethodPost, "/v1/session/signout", map[string]any{}, "", csrfWire, sessionCookies)
	var logout sessionhttp.SignOutResponse
	deletions := response.Cookies()
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &logout) != nil || !logout.SignedOut || logout.CommitOutcome != "committed" || len(deletions) != 1 || deletions[0].Name != sessionCookies[0].Name || deletions[0].MaxAge != -1 || deletions[0].Value != "" || !deletions[0].Secure || !deletions[0].HttpOnly {
		t.Fatal("selected CAPTCHA session failed native HTTPS signout", response.StatusCode)
	}
	response, wire = invoke(http.MethodGet, "/v1/session/get", nil, "", "", sessionCookies)
	current = sessionhttp.GetResponse{}
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &current) != nil || current.Authenticated || current.Session != nil || current.Principal != nil {
		t.Fatal("signed-out CAPTCHA session still authenticates through the shared HTTPS owner")
	}
	if j.lastLoginTOTP {
		j.proveLastLoginTOTP(t, ctx, f, features, client, base, origin, confirmed.Address.UserID, address, candidate)
	}
	if j.recovery {
		j.proveRecovery(t, ctx, f, features, client, base, origin, address, candidate)
	}
	if j.otp {
		j.proveOTP(t, ctx, f, features, workers, client, base, origin, messages, confirmed.Address.UserID, address, candidate)
	}
}

// referenceCaptchaMFAStarted is one CAPTCHA password sign-in attempt.
type referenceCaptchaMFAStarted struct {
	flow     identity.PreAuthTransactionID
	cookies  []*http.Cookie
	response *http.Response
	out      passwordhttp.SigninResponse
	path     string
	body     map[string]any
}

// proveMFA proves the email/password profile of proveReferenceCaptchaMFA.
func (j *referenceSigninCaptchaJourney) proveMFA(t *testing.T, ctx context.Context, f liveStores, invoke func(string, string, any, string, string, []*http.Cookie) (*http.Response, []byte), issue func(string) (sessionhttp.PreAuthResponse, []*http.Cookie), origin string, user identity.UserID, address, candidate string) {
	t.Helper()
	j.mfaStarted.Store(true)
	signin := func(token string) referenceCaptchaMFAStarted {
		t.Helper()
		flow, cookies := issue("password")
		j.originalFlow.Store(string(flow.FlowID))
		body := map[string]any{"flowID": flow.FlowID, "identifier": address, "password": candidate, "callbackURL": origin + "/reset"}
		if token != "" {
			body["captchaToken"] = token
		}
		response, wire := invoke(http.MethodPost, "/v1/password/signin", body, "", "", cookies)
		s := referenceCaptchaMFAStarted{flow: flow.FlowID, cookies: cookies, response: response, path: "/v1/password/signin", body: body}
		_ = json.Unmarshal(wire, &s.out)
		return s
	}
	proveReferenceCaptchaMFA(t, ctx, f, invoke, origin, user, "signin_captcha", &j.verifies, &j.comparisons, signin)
}

// proveReferenceCaptchaMFA proves a CAPTCHA-verified password attempt of an
// enrolled account: the challenge consumes the CAPTCHA use with the
// continuation, completion asks for no CAPTCHA, a consumed flow cannot mint
// another continuation, an aborted challenge leaves the use unconsumed, and
// an expired continuation fails closed without re-opening the use.
func proveReferenceCaptchaMFA(t *testing.T, ctx context.Context, f liveStores, invoke func(string, string, any, string, string, []*http.Cookie) (*http.Response, []byte), origin string, user identity.UserID, schema string, verifiesCounter, comparisonsCounter *atomic.Int32, signin func(string) referenceCaptchaMFAStarted) {
	t.Helper()
	host, _ := url.Parse(origin)
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	credential := seedReferenceConfirmedSecurityKeyWith(t, ctx, f, user, host.Hostname(), origin, referenceSecurityKeyCOSE(signer))
	evidence := func(flow identity.PreAuthTransactionID) string {
		t.Helper()
		var state string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT COALESCE(max(state),'') FROM `+schema+`.captcha_issued_evidence WHERE tenant_id=$1 AND anonymous_flow_id=$2`, otpTenant, string(flow)).Scan(&state); err != nil {
			t.Fatal(err)
		}
		return state
	}
	counter := uint32(1)
	complete := func(s referenceCaptchaMFAStarted) (*http.Response, []byte) {
		t.Helper()
		token := s.response.Header.Get("X-MFA-Token")
		request := map[string]any{"preAuthID": s.flow, "continuationID": s.out.ChallengeID, "token": token, "callbackURL": origin + "/reset"}
		response, wire := invoke(http.MethodPost, "/v1/mfa/security-key-assert-options", request, string(commandIDForReference(t)), "", s.cookies)
		var options struct {
			CommandID string          `json:"commandID"`
			Options   json.RawMessage `json:"options"`
		}
		var publicKey struct {
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		}
		if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &options) != nil || json.Unmarshal(options.Options, &publicKey) != nil {
			return response, wire
		}
		counter++
		assertion := referenceSecurityKeyAssertion(t, signer, credential, referenceSecurityKeyHandle(user), publicKey.PublicKey.Challenge, origin, host.Hostname(), counter)
		return invoke(http.MethodPost, "/v1/mfa/security-key-assert-verify", map[string]any{"commandID": string(commandIDForReference(t)), "preAuthID": s.flow, "continuationID": s.out.ChallengeID, "token": token, "ceremonyID": options.CommandID, "credential": json.RawMessage(assertion), "callbackURL": origin + "/reset"}, "", "", s.cookies)
	}
	// No CAPTCHA response is refused before any comparison or continuation.
	comparisons := comparisonsCounter.Load()
	if missing := signin(""); missing.response.StatusCode != http.StatusBadRequest || missing.out.ChallengeRequired || comparisonsCounter.Load() != comparisons {
		t.Fatal("an MFA sign-in without CAPTCHA reached the comparison", missing.response.StatusCode)
	}
	// The CAPTCHA-verified attempt continues to MFA; the challenge consumes
	// the CAPTCHA use and no session or synchronizer accompanies it.
	verifies := verifiesCounter.Load()
	first := signin(referenceSignupCaptchaToken)
	if first.response.StatusCode != http.StatusOK || !first.out.ChallengeRequired || first.out.SignedIn || first.response.Header.Get("X-MFA-Token") == "" || len(first.response.Cookies()) != 0 || first.response.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("a CAPTCHA-verified enrolled sign-in did not continue to MFA", first.response.StatusCode, first.out.Error)
	}
	if verifiesCounter.Load() <= verifies || comparisonsCounter.Load() <= comparisons {
		t.Fatal("the MFA continuation was not preceded by CAPTCHA verification and comparison")
	}
	if state := evidence(first.flow); state != "finalized" {
		t.Fatal("the challenge did not consume the CAPTCHA use", state)
	}
	// The consumed flow cannot mint a second continuation.
	response, wire := invoke(http.MethodPost, first.path, first.body, "", "", first.cookies)
	var duplicate passwordhttp.SigninResponse
	if response.StatusCode == http.StatusOK || json.Unmarshal(wire, &duplicate) != nil || duplicate.ChallengeRequired || response.Header.Get("X-MFA-Token") != "" {
		t.Fatal("a consumed CAPTCHA flow minted another continuation", response.StatusCode)
	}
	// Completion asks for no CAPTCHA and signs in.
	if response, wire := complete(first); response.StatusCode != http.StatusOK || len(response.Cookies()) == 0 || !bytes.Contains(wire, []byte(`"signedIn":true`)) {
		t.Fatal("security-key completion of a CAPTCHA-verified challenge failed", response.StatusCode, string(wire))
	}
	// An aborted challenge commits nothing and leaves the CAPTCHA use open.
	if _, err := f.pool.Raw().Exec(ctx, `CREATE FUNCTION public.captcha_mfa_fixture_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic challenge abort'; END $$; CREATE TRIGGER captcha_mfa_fixture_fail BEFORE INSERT ON identity_mfa.continuations FOR EACH ROW EXECUTE FUNCTION public.captcha_mfa_fixture_fail()`); err != nil {
		t.Fatal(err)
	}
	aborted := signin(referenceFreshCaptchaToken)
	if _, err := f.pool.Raw().Exec(ctx, `DROP TRIGGER captcha_mfa_fixture_fail ON identity_mfa.continuations; DROP FUNCTION public.captcha_mfa_fixture_fail()`); err != nil {
		t.Fatal(err)
	}
	if aborted.response.StatusCode == http.StatusOK || aborted.out.ChallengeRequired || aborted.response.Header.Get("X-MFA-Token") != "" {
		t.Fatal("an aborted challenge delivered a continuation", aborted.response.StatusCode)
	}
	if state := evidence(aborted.flow); state == "finalized" {
		t.Fatal("an aborted challenge consumed the CAPTCHA use")
	}
	// An expired continuation fails closed: no session, and the consumed
	// CAPTCHA use is not re-opened for the flow.
	expiring := signin(referenceLaterCaptchaToken)
	if expiring.response.StatusCode != http.StatusOK || !expiring.out.ChallengeRequired {
		t.Fatal("a CAPTCHA-verified enrolled sign-in did not continue to MFA", expiring.response.StatusCode, expiring.out.Error)
	}
	time.Sleep(time.Until(referenceParseRFC3339(t, expiring.out.ChallengeExpiresAt)) + time.Second)
	if response, _ := complete(expiring); response.StatusCode == http.StatusOK || len(response.Cookies()) != 0 {
		t.Fatal("an expired continuation completed", response.StatusCode)
	}
	if state := evidence(expiring.flow); state != "finalized" {
		t.Fatal("an expired continuation re-opened the CAPTCHA use", state)
	}
	response, _ = invoke(http.MethodPost, expiring.path, expiring.body, "", "", expiring.cookies)
	if response.StatusCode == http.StatusOK {
		t.Fatal("the expired continuation's flow signed in again", response.StatusCode)
	}
}

// referenceCaptchaMFAInvoke posts one HTTPS browser request with an optional
// idempotency key and synchronizer for the CAPTCHA MFA journeys.
func referenceCaptchaMFAInvoke(t *testing.T, ctx context.Context, client *http.Client, base, origin string) func(string, string, any, string, string, []*http.Cookie) (*http.Response, []byte) {
	transport := *client
	transport.Jar = nil
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return func(method, path string, body any, key, csrf string, cookies []*http.Cookie) (*http.Response, []byte) {
		t.Helper()
		var encoded []byte
		if body != nil {
			var err error
			encoded, err = json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
		}
		request, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(encoded))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Origin", origin)
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		if csrf != "" {
			request.Header.Set("X-CSRF-Token", csrf)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("CAPTCHA MFA HTTPS request", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 300001))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(wire) > 300000 || response.TLS == nil || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("CAPTCHA MFA HTTPS response bounds or cleanup")
		}
		return response, wire
	}
}

func referenceParseRFC3339(t *testing.T, value string) time.Time {
	t.Helper()
	at, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		t.Fatal(err)
	}
	return at
}

func (j *referenceSigninCaptchaJourney) lastLoginMethods() []session.LoginMethodID {
	if j.lastLoginTOTP {
		return []session.LoginMethodID{"password", "totp"}
	}
	return []session.LoginMethodID{"password"}
}

// proveLastLoginTOTP enrolls TOTP through the real enrollment workflow from a
// CAPTCHA-verified session, then proves a CAPTCHA-verified sign-in continues
// to a TOTP challenge that consumes the CAPTCHA use, and that the TOTP
// completion records the last-login method.
func (j *referenceSigninCaptchaJourney) proveLastLoginTOTP(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, client *http.Client, base, origin string, user identity.UserID, address, candidate string) {
	t.Helper()
	j.mfaStarted.Store(true)
	invoke := referenceCaptchaMFAInvoke(t, ctx, client, base, origin)
	signin := func(token string) referenceCaptchaMFAStarted {
		t.Helper()
		response, wire := invoke(http.MethodPost, "/v1/session/preauth-issue", map[string]string{"method": "password"}, "", "", nil)
		var flow sessionhttp.PreAuthResponse
		if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &flow) != nil || !flow.Issued {
			t.Fatal("CAPTCHA last-login flow", response.StatusCode)
		}
		j.originalFlow.Store(string(flow.FlowID))
		body := map[string]any{"flowID": flow.FlowID, "identifier": address, "password": candidate, "callbackURL": origin + "/reset", "captchaToken": token}
		cookies := response.Cookies()
		response, wire = invoke(http.MethodPost, "/v1/password/signin", body, "", "", cookies)
		s := referenceCaptchaMFAStarted{flow: flow.FlowID, cookies: cookies, response: response, path: "/v1/password/signin", body: body}
		_ = json.Unmarshal(wire, &s.out)
		return s
	}
	// A known-empty CAPTCHA-verified session enrolls TOTP for real.
	session := signin(referenceFreshCaptchaToken)
	if session.response.StatusCode != http.StatusOK || !session.out.SignedIn {
		t.Fatal("CAPTCHA sign-in of a known-empty account did not sign in", session.response.StatusCode, session.out.Error)
	}
	var factor mfa.FactorID
	var secret []byte
	enrollment := f
	enrollment.afterTOTPEnrollment = func(id mfa.FactorID, s []byte) {
		factor, secret = id, bytes.Clone(s)
	}
	proveReferenceMFAEnrollment(t, ctx, enrollment, features, client, base, origin, session.response.Cookies(), session.response.Header.Get("X-CSRF-Token"), session.out.SessionID, false)
	if factor == "" || len(secret) == 0 {
		t.Fatal("TOTP enrollment yielded no factor")
	}
	defer clear(secret)
	// The CAPTCHA-verified attempt now continues to a TOTP challenge that
	// consumes the CAPTCHA use.
	challenge := signin(referenceLaterCaptchaToken)
	if challenge.response.StatusCode != http.StatusOK || !challenge.out.ChallengeRequired || challenge.response.Header.Get("X-MFA-Token") == "" {
		t.Fatal("a CAPTCHA-verified TOTP account did not continue to MFA", challenge.response.StatusCode, challenge.out.Error)
	}
	var state string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT state FROM signin_captcha.captcha_issued_evidence WHERE tenant_id=$1 AND anonymous_flow_id=$2`, otpTenant, string(challenge.flow)).Scan(&state); err != nil || state != "finalized" {
		t.Fatal("the TOTP challenge did not consume the CAPTCHA use", state, err)
	}
	var before string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT COALESCE(observed_at::text,'') FROM session_store.last_login_methods WHERE tenant_id=$1 AND user_id=$2 AND namespace=$3`, otpTenant, string(user), referenceEmailOTPLastLoginNamespace).Scan(&before); err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"commandID": command, "preAuthID": challenge.flow, "challengeID": challenge.out.ChallengeID, "factorID": factor, "token": challenge.response.Header.Get("X-MFA-Token"),
		"code": passwordMFAFixtureCode(secret, time.Now().Add(30*time.Second)), "callbackURL": origin + "/reset", "trustDevice": false}
	response, wire := invoke(http.MethodPost, "/v1/mfa/totp-verify", body, "", "", challenge.cookies)
	if response.StatusCode != http.StatusOK || !bytes.Contains(wire, []byte(`"signedIn":true`)) {
		t.Fatal("TOTP completion of a CAPTCHA-verified challenge failed", response.StatusCode, string(wire))
	}
	var method, after string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT COALESCE(method,''),COALESCE(observed_at::text,'') FROM session_store.last_login_methods WHERE tenant_id=$1 AND user_id=$2 AND namespace=$3`, otpTenant, string(user), referenceEmailOTPLastLoginNamespace).Scan(&method, &after); err != nil {
		t.Fatal(err)
	}
	if method != "totp" || after == before {
		t.Fatal("the TOTP completion did not record the last-login method", method, before == after)
	}
}

// proveRecovery enrolls TOTP and recovery codes through the real workflow from
// a CAPTCHA-verified session, then proves the next CAPTCHA-verified attempt
// continues to a challenge that consumes the CAPTCHA use and that a recovery
// code completes without asking for another CAPTCHA.
func (j *referenceSigninCaptchaJourney) proveRecovery(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, client *http.Client, base, origin, address, candidate string) {
	t.Helper()
	j.mfaStarted.Store(true)
	invoke := referenceCaptchaMFAInvoke(t, ctx, client, base, origin)
	signin := func(token string) referenceCaptchaMFAStarted {
		t.Helper()
		response, wire := invoke(http.MethodPost, "/v1/session/preauth-issue", map[string]string{"method": "password"}, "", "", nil)
		var flow sessionhttp.PreAuthResponse
		if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &flow) != nil || !flow.Issued {
			t.Fatal("CAPTCHA recovery flow", response.StatusCode)
		}
		j.originalFlow.Store(string(flow.FlowID))
		body := map[string]any{"flowID": flow.FlowID, "identifier": address, "password": candidate, "callbackURL": origin + "/reset", "captchaToken": token}
		cookies := response.Cookies()
		response, wire = invoke(http.MethodPost, "/v1/password/signin", body, "", "", cookies)
		s := referenceCaptchaMFAStarted{flow: flow.FlowID, cookies: cookies, response: response, path: "/v1/password/signin", body: body}
		_ = json.Unmarshal(wire, &s.out)
		return s
	}
	session := signin(referenceFreshCaptchaToken)
	if session.response.StatusCode != http.StatusOK || !session.out.SignedIn {
		t.Fatal("CAPTCHA sign-in of a known-empty account did not sign in", session.response.StatusCode, session.out.Error)
	}
	var code string
	enrollment := f
	enrollment.afterRecoveryCode = func(c string) { code = c }
	proveReferenceMFAEnrollment(t, ctx, enrollment, features, client, base, origin, session.response.Cookies(), session.response.Header.Get("X-CSRF-Token"), session.out.SessionID, false, true)
	if code == "" {
		t.Fatal("TOTP enrollment issued no recovery code")
	}
	challenge := signin(referenceLaterCaptchaToken)
	if challenge.response.StatusCode != http.StatusOK || !challenge.out.ChallengeRequired || challenge.response.Header.Get("X-MFA-Token") == "" || len(challenge.response.Cookies()) != 0 {
		t.Fatal("a CAPTCHA-verified enrolled account did not continue to MFA", challenge.response.StatusCode, challenge.out.Error)
	}
	var state string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT state FROM signin_captcha.captcha_issued_evidence WHERE tenant_id=$1 AND anonymous_flow_id=$2`, otpTenant, string(challenge.flow)).Scan(&state); err != nil || state != "finalized" {
		t.Fatal("the challenge did not consume the CAPTCHA use", state, err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"commandID": command, "preAuthID": challenge.flow, "continuationID": challenge.out.ChallengeID, "token": challenge.response.Header.Get("X-MFA-Token"), "recoveryCode": code, "callbackURL": origin + "/reset"}
	response, wire := invoke(http.MethodPost, "/v1/mfa/recovery-use", body, "", "", challenge.cookies)
	if response.StatusCode != http.StatusOK || len(response.Cookies()) == 0 || !bytes.Contains(wire, []byte(`"signedIn":true`)) {
		t.Fatal("recovery-code completion of a CAPTCHA-verified challenge failed", response.StatusCode, string(wire))
	}
}

// proveOTP enrolls an email OTP factor through the real workflow from a
// CAPTCHA-verified session, then proves the next CAPTCHA-verified attempt
// continues to a challenge that consumes the CAPTCHA use and that a sent OTP
// completes without asking for another CAPTCHA.
func (j *referenceSigninCaptchaJourney) proveOTP(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, messages <-chan string, user identity.UserID, address, candidate string) {
	t.Helper()
	j.mfaStarted.Store(true)
	invoke := referenceCaptchaMFAInvoke(t, ctx, client, base, origin)
	signin := func(token string) referenceCaptchaMFAStarted {
		t.Helper()
		response, wire := invoke(http.MethodPost, "/v1/session/preauth-issue", map[string]string{"method": "password"}, "", "", nil)
		var flow sessionhttp.PreAuthResponse
		if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &flow) != nil || !flow.Issued {
			t.Fatal("CAPTCHA OTP flow", response.StatusCode)
		}
		j.originalFlow.Store(string(flow.FlowID))
		body := map[string]any{"flowID": flow.FlowID, "identifier": address, "password": candidate, "callbackURL": origin + "/reset", "captchaToken": token}
		cookies := response.Cookies()
		response, wire = invoke(http.MethodPost, "/v1/password/signin", body, "", "", cookies)
		s := referenceCaptchaMFAStarted{flow: flow.FlowID, cookies: cookies, response: response, path: "/v1/password/signin", body: body}
		_ = json.Unmarshal(wire, &s.out)
		return s
	}
	session := signin(referenceFreshCaptchaToken)
	if session.response.StatusCode != http.StatusOK || !session.out.SignedIn {
		t.Fatal("CAPTCHA sign-in of a known-empty account did not sign in", session.response.StatusCode, session.out.Error)
	}
	var recipient identity.IdentifierID
	if err := f.pool.Raw().QueryRow(ctx, `SELECT identifier_id FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND kind='email' AND verified`, otpTenant, string(user)).Scan(&recipient); err != nil {
		t.Fatal(err)
	}
	var factor mfa.FactorID
	enrollment := f
	enrollment.afterOTPEnrollment = func(id mfa.FactorID) { factor = id }
	proveReferenceMFAOTPEnrollment(t, ctx, enrollment, features, workers, client, base, origin, session.response.Cookies(), session.response.Header.Get("X-CSRF-Token"), messages, delivery.ChannelEmail, recipient, nil)
	if factor == "" {
		t.Fatal("OTP enrollment yielded no factor")
	}
	challenge := signin(referenceLaterCaptchaToken)
	if challenge.response.StatusCode != http.StatusOK || !challenge.out.ChallengeRequired || challenge.response.Header.Get("X-MFA-Token") == "" || len(challenge.response.Cookies()) != 0 {
		t.Fatal("a CAPTCHA-verified OTP account did not continue to MFA", challenge.response.StatusCode, challenge.out.Error)
	}
	var state string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT state FROM signin_captcha.captcha_issued_evidence WHERE tenant_id=$1 AND anonymous_flow_id=$2`, otpTenant, string(challenge.flow)).Scan(&state); err != nil || state != "finalized" {
		t.Fatal("the challenge did not consume the CAPTCHA use", state, err)
	}
	proof := challenge.response.Header.Get("X-MFA-Token")
	sending := map[string]any{"preAuthID": challenge.flow, "continuationID": challenge.out.ChallengeID, "factorID": factor, "channel": "email", "token": proof, "callbackURL": origin + "/reset"}
	response, wire := invoke(http.MethodPost, "/v1/mfa/otp-send", sending, "reference-captcha-mfa-otp-send", "", challenge.cookies)
	if response.StatusCode != http.StatusAccepted || len(response.Cookies()) != 0 {
		t.Fatal("OTP send for a CAPTCHA-verified challenge failed", response.StatusCode, string(wire))
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal("OTP login delivery worker", err)
	}
	var code string
	select {
	case code = <-messages:
	case <-ctx.Done():
		t.Fatal("OTP login code unavailable")
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"commandID": command, "preAuthID": challenge.flow, "continuationID": challenge.out.ChallengeID, "token": proof, "code": code, "callbackURL": origin + "/reset", "trustDevice": false}
	response, wire = invoke(http.MethodPost, "/v1/mfa/otp-verify", body, "", "", challenge.cookies)
	if response.StatusCode != http.StatusOK || len(response.Cookies()) == 0 || !bytes.Contains(wire, []byte(`"signedIn":true`)) {
		t.Fatal("OTP completion of a CAPTCHA-verified challenge failed", response.StatusCode, string(wire))
	}
}
