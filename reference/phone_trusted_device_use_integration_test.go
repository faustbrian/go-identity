//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	proofauth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

func TestReferencePhonePasswordTrustedDeviceUseFromRealIssuance(t *testing.T) {
	fixture := &referenceTrustedDeviceUseFixture{phone: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, phoneEnrollment: true, phonePassword: true, phoneTOTP: true,
		mfaEnrollment: true, passwordMFA: true,
		passwordTOTPTrustedDevice: &referencePasswordTOTPTrustedDeviceFixture{trustRequested: true},
		trustedDeviceUse:          fixture,
	}, true)
	if !fixture.completed {
		t.Fatal("phone/password continuation did not reuse genuine persisted device")
	}
}

func TestReferencePhonePasswordTrustedDeviceUseHistoricalRotationPostgres(t *testing.T) {
	historical := &referenceTrustedDeviceUseHistoricalFixture{}
	fixture := &referenceTrustedDeviceUseFixture{phone: true, historical: historical}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, phoneEnrollment: true, phonePassword: true, phoneTOTP: true,
		mfaEnrollment: true, passwordMFA: true,
		passwordTOTPTrustedDevice: &referencePasswordTOTPTrustedDeviceFixture{trustRequested: true},
		trustedDeviceUse:          fixture,
	}, true)
	if !fixture.completed || !historical.completed {
		t.Fatal("phone/password continuation did not exercise genuine retained device rotation")
	}
}

// Phone sign-in over HTTPS completes the original continuation with the
// account's remembered device, as the email route does, and asks for a
// factor without it.
func TestReferencePhonePasswordTrustedDeviceUseHTTPS(t *testing.T) {
	fixture := &referenceTrustedDeviceUseFixture{phone: true, phoneHTTPS: true}
	proveReferencePhoneTrustedDeviceUseHTTPS(t, fixture, nil)
}

// With phone sign-in CAPTCHA selected, the CAPTCHA-verified attempt still
// completes with the remembered device; no CAPTCHA is asked for again.
// A phone remembered-device sign-in of a consenting account records
// "phone-password".
func TestReferencePhonePasswordTrustedDeviceLastLoginHTTPS(t *testing.T) {
	record := &referenceDeviceLastLoginFixture{method: "phone-password", methods: []session.LoginMethodID{"password", "totp", "phone-password"}}
	fixture := &referenceTrustedDeviceUseFixture{phone: true, phoneHTTPS: true, phoneLastLogin: record}
	proveReferenceTrustedDeviceUseWithLastLogin(t, fixture, record)
	if !record.proven {
		t.Fatal("phone remembered-device last-login journey was not reached")
	}
}

func TestReferencePhonePasswordCaptchaTrustedDeviceUseHTTPS(t *testing.T) {
	journey := &referencePhoneSigninCaptchaJourney{deviceUse: true}
	fixture := &referenceTrustedDeviceUseFixture{phone: true, phoneHTTPS: true, phoneCaptcha: journey}
	proveReferencePhoneTrustedDeviceUseHTTPS(t, fixture, journey)
}

func proveReferencePhoneTrustedDeviceUseHTTPS(t *testing.T, fixture *referenceTrustedDeviceUseFixture, captcha *referencePhoneSigninCaptchaJourney) {
	t.Helper()
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, phoneEnrollment: true, phonePassword: true, phoneTOTP: true,
		mfaEnrollment: true, passwordMFA: true,
		passwordTOTPTrustedDevice: &referencePasswordTOTPTrustedDeviceFixture{trustRequested: true},
		trustedDeviceUse:          fixture, phoneSigninCaptcha: captcha,
	}, true)
	if !fixture.completed {
		t.Fatal("phone HTTPS sign-in did not reuse the genuine persisted device")
	}
}

func (p *referenceTrustedDeviceUseFixture) provePhoneHTTPS(t *testing.T, ctx context.Context, stores liveStores, features reference.FeatureSet, client *http.Client, base, origin string) {
	t.Helper()
	p.mu.Lock()
	device, expectedUser := p.device, p.authorizationOwner
	p.mu.Unlock()
	value, err := device.Reveal()
	if err != nil || expectedUser == "" {
		t.Fatal("genuine remembered-device custody unavailable", err)
	}
	invoke := referenceCaptchaMFAInvoke(t, ctx, client, base, origin)
	signin := func(token string, withDevice bool) (*http.Response, passwordhttp.SigninResponse) {
		t.Helper()
		response, wire := invoke(http.MethodPost, "/v1/session/preauth-issue", map[string]any{"method": "phone-password", "identifier": "+12025550123", "remember": false}, "", "", nil)
		var flow sessionhttp.PreAuthResponse
		if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &flow) != nil || !flow.Issued {
			t.Fatal("phone flow unavailable", response.StatusCode)
		}
		cookies := response.Cookies()
		if withDevice {
			cookies = append(cookies, &http.Cookie{Name: "__Host-identity_trusted_device", Value: value})
		}
		body := map[string]any{"flowID": flow.FlowID, "phoneNumber": "+12025550123", "password": "synthetic-registration-password", "callbackURL": origin + "/reset", "remember": false}
		if p.phoneCaptcha != nil {
			p.phoneCaptcha.originalFlow.Store(string(flow.FlowID))
			if token != "" {
				body["captchaToken"] = token
			}
		}
		response, wire = invoke(http.MethodPost, "/v1/phone/password-signin", body, "", "", cookies)
		var out passwordhttp.SigninResponse
		_ = json.Unmarshal(wire, &out)
		return response, out
	}
	if p.phoneCaptcha != nil {
		p.phoneCaptcha.mfaStarted.Store(true)
		// The remembered device never stands in for the CAPTCHA response.
		if response, out := signin("", true); response.StatusCode != http.StatusBadRequest || out.SignedIn || len(response.Cookies()) != 0 {
			t.Fatal("a remembered device signed in without the CAPTCHA response", response.StatusCode)
		}
	}
	// Without the device, the enrolled account is asked for its factor.
	response, out := signin(referenceSignupCaptchaToken, false)
	if response.StatusCode != http.StatusOK || !out.ChallengeRequired || out.SignedIn || response.Header.Get("X-MFA-Token") == "" {
		t.Fatal("an enrolled phone sign-in without its device was not challenged", response.StatusCode, out.Error)
	}
	if p.phoneLastLogin != nil {
		p.phoneLastLogin.consentUser(t, ctx, stores, expectedUser)
	}
	// With it, the same route completes the continuation at sign-in.
	response, out = signin(referenceFreshCaptchaToken, true)
	if response.StatusCode != http.StatusOK || !out.SignedIn || out.SessionID == "" || out.ChallengeRequired || response.Header.Get("X-MFA-Token") != "" || response.Header.Get("X-CSRF-Token") == "" {
		t.Fatal("phone HTTPS sign-in did not complete with the remembered device", response.StatusCode, out.Error)
	}
	var owner string
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT user_id FROM session_store.sessions WHERE tenant_id=$1 AND session_id=$2`, otpTenant, out.SessionID).Scan(&owner); err != nil || owner != string(expectedUser) {
		t.Fatal("the remembered-device phone session belongs to another account", err)
	}
	if p.phoneLastLogin != nil {
		p.phoneLastLogin.check(t, ctx, stores, features, response)
	}
	if p.phoneCaptcha != nil {
		p.phoneCaptcha.proved.Store(true)
	}
}

func (p *referenceTrustedDeviceUseFixture) provePhone(t *testing.T, ctx context.Context, stores liveStores, features reference.FeatureSet, origin string, factor mfa.FactorID) {
	t.Helper()
	p.mu.Lock()
	device, expectedUser := p.device, p.authorizationOwner
	p.mu.Unlock()
	if device == (session.Token{}) || expectedUser == "" {
		t.Fatal("genuine enrolled password/TOTP device custody unavailable")
	}
	owner, err := features.PhoneTrustedDeviceUse()
	if err != nil {
		t.Fatal("selected phone remembered-device owner unavailable", err)
	}
	original := referenceDeviceUseDeviceState(t, ctx, stores)
	request := referencePhoneDeviceUsePrimary(t, ctx, stores, features, origin, device)
	before := referenceDeviceUseState(t, ctx, stores, request.ContinuationID, factor)
	result, err := owner.TrustedDeviceUse(ctx, request)
	requireReferenceDeviceUseSession(t, ctx, features, request, result, err)
	referenceDeviceUseCommittedState(t, ctx, stores, request, factor, before)
	if result.TrustedDevice != (mfa.TrustedDeviceCredential{}) || referenceDeviceUseDeviceState(t, ctx, stores) != original {
		t.Fatal("young phone remembered-device use issued, rotated or renewed device custody")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, result.Session.Token)
	if err != nil {
		t.Fatal(err)
	}
	current, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	binding, bindingErr := current.Session.Bindings()
	if err != nil || bindingErr != nil || !current.Authenticated || binding.UserID != expectedUser {
		t.Fatal("remembered-device phone session changed the genuine enrolled account", err)
	}
	replayed, err := owner.TrustedDeviceUse(ctx, request)
	if err != nil || replayed.Outcome != identity.CommitOutcomeCommitted || !replayed.Session.Replayed {
		t.Fatal("phone remembered-device retry lost committed outcome", err)
	}
	requireReferenceDeviceUseRedacted(t, replayed)
	recovered, err := owner.RecoverTrustedDeviceUse(ctx, referenceDeviceUseRecovery(request), request.Caller)
	if err != nil || recovered.Outcome != identity.CommitOutcomeCommitted || !recovered.Session.Replayed {
		t.Fatal("phone remembered-device recovery lost committed outcome", err)
	}
	requireReferenceDeviceUseRedacted(t, recovered)
	committed := before
	committed.sessions++
	committed.uses = 1
	committed.completed = true
	if referenceDeviceUseState(t, ctx, stores, request.ContinuationID, factor) != committed || referenceDeviceUseDeviceState(t, ctx, stores) != original {
		t.Fatal("phone retry or recovery changed completed state")
	}
}

func referencePhoneDeviceUsePrimary(t *testing.T, ctx context.Context, stores liveStores, features reference.FeatureSet, origin string, device session.Token) reference.MFATrustedDeviceUseRequest {
	t.Helper()
	primary, err := features.PhoneSignin()
	if err != nil {
		t.Fatal(err)
	}
	preauth, err := features.PhoneSigninPreAuth()
	if err != nil {
		t.Fatal(err)
	}
	bound, err := preauth.BindPreAuthIdentifier(ctx, otpTenant, "+12025550123")
	if err != nil {
		t.Fatal(err)
	}
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, stores.config.HTTPPreAuth.Lifetime)
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := preauth.Prepare(ctx, session.PreAuthPrepareInput{TenantID: otpTenant, CommandID: id, CorrelationID: string(id), Remember: remember, IdentifierBinding: bound})
	if err != nil {
		t.Fatal(err)
	}
	issued, err := preauth.Issue(ctx, prepared)
	if err != nil || issued.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("original identifier-bound phone browser unavailable", err)
	}
	wire, err := issued.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	flow, err := issued.Flow.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "AAAAAAAAAAAAAAAAAAAAAw"}, Action: "identity.phone.password-signin", Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.phone.password-signin"}}}
	candidate, err := primitive.NewSecret([]byte("synthetic-registration-password"))
	if err != nil {
		t.Fatal(err)
	}
	defer candidate.Destroy()
	signed, err := primary.Signin(ctx, password.SigninRequest{TenantID: otpTenant, PreAuthID: flow.Binding.ID, Cookie: auth.NewBearerCredential(wire), Identifier: "+12025550123", Password: candidate, Remember: remember, Origin: origin, CallbackURL: flow.Binding.Intent.CallbackURL, Network: "127.0.0.1", Device: "phone-device-use-consumer", Caller: caller})
	if err != nil || signed.State != proofauth.SignInStateChallengeRequired || signed.SessionID != "" || signed.Issuance.Token != (session.Token{}) {
		t.Fatal("real verified-phone/password primary did not retain original challenge", err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	caller.Request.Action = "identity.mfa.trusted-device-use"
	caller.Request.Resource = authorization.Resource{Type: "identity.mfa-continuation", ID: authorization.ResourceID(signed.Challenge.ID)}
	return reference.MFATrustedDeviceUseRequest{TenantID: otpTenant, CommandID: command, ContinuationID: mfa.ContinuationID(signed.Challenge.ID), PreAuthID: flow.Binding.ID, Proof: signed.Challenge.Proof, Cookie: auth.NewBearerCredential(wire), Caller: caller, Origin: origin, Callback: flow.Binding.Intent.CallbackURL, Network: "127.0.0.1", DeviceToken: device}
}
