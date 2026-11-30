//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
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

func TestReferencePendingPasswordTOTPCrossesRequiredSSOActivation(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		enforcementAdminAdmission: true, enforcementActivation: true, enforcementCrossover: true,
	}, true)
}

type referenceEnforcementCrossoverFixture struct {
	client       *http.Client
	base, origin string
	member       identity.UserID
	factor       mfa.FactorID
	secret       []byte
	flow         sessionhttp.PreAuthResponse
	challenge    passwordhttp.SigninResponse
	cookies      []*http.Cookie
	body         map[string]any
	command      identity.CommandID
}

// The member uses the same public native enrollment owners as the primary
// fixture, without its unrelated label-policy fault injections or login checks.
func (f *referenceEnforcementCrossoverFixture) enroll(t *testing.T, ctx context.Context, stores liveStores, features reference.FeatureSet, member organizationTestHuman) {
	t.Helper()
	f.member = member.user
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(member.cookies[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !observed.Authenticated {
		t.Fatal("real ordinary member session unavailable", err)
	}
	binding, err := observed.Session.Bindings()
	if err != nil || binding.UserID != member.user {
		t.Fatal("ordinary member lost its registered identity", err)
	}
	csrf, err := session.ParseCSRFToken(member.csrf)
	if err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: otpTenant,
		Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(member.user)},
		Action:  "identity.password.verify", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(member.user)},
		Environment: authorization.Environment{Time: time.Now().UTC()}}}
	verifier, err := features.CookiePasswordVerification()
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := primitive.NewSecret([]byte("synthetic-registration-password"))
	if err != nil {
		t.Fatal(err)
	}
	defer candidate.Destroy()
	proof, err := verifier.Verify(ctx, password.CookieVerificationRequest{Request: password.VerificationRequest{
		TenantID: otpTenant, Session: member.auth.Bearer, Password: candidate,
		Target: password.VerificationTarget{Purpose: "identity.password.verify", Action: "identity.mfa.enable", Audience: "reference-mfa-enable"},
		Caller: caller, Network: "127.0.0.1", Device: "enforcement-mfa-member"}, CSRFToken: csrf})
	if err != nil || proof.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("ordinary member could not obtain genuine password reauthentication", err)
	}
	enrollment, err := features.MFAEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("enforcement-member-mfa-enable"))
	if err != nil {
		t.Fatal(err)
	}
	caller.Request.Action = "identity.mfa.enable"
	pending, err := enrollment.Enable(ctx, mfa.EnableRequest{TenantID: otpTenant, PrimaryProof: binding.Authentication.Proof,
		Reauthentication: proof.Proof, Session: member.auth.Bearer, Caller: caller, IdempotencyKey: key,
		Network: "127.0.0.1", FactorPolicy: mfa.FactorPolicy{Method: "totp", RecoveryCodes: 10}, CSRFToken: csrf})
	for _, code := range pending.RecoveryMaterial.Codes {
		code.Destroy()
	}
	clear(pending.RecoveryMaterial.Codes)
	if err != nil || pending.Outcome != identity.CommitOutcomeCommitted || pending.Enrollment.ID == "" {
		t.Fatal("ordinary member enrollment did not commit", err)
	}
	uriOwner, err := features.MFAProvisioningURI()
	if err != nil {
		t.Fatal(err)
	}
	caller.Request.Action = "identity.mfa.totp-uri"
	disclosed, err := uriOwner.TotpUri(ctx, mfa.TotpUriRequest{TenantID: otpTenant, CommandID: commandIDForReference(t),
		EnrollmentID: pending.Enrollment.ID, Session: member.auth.Bearer, CSRFToken: csrf,
		Caller: caller, Origin: f.origin, Network: "127.0.0.1"})
	if err != nil || disclosed.URI.URI == "" {
		t.Fatal("ordinary member could not disclose its actual factor", err)
	}
	uri, err := url.Parse(disclosed.URI.URI)
	if err != nil {
		t.Fatal("ordinary member provisioning URI malformed")
	}
	f.secret, err = base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(uri.Query().Get("secret"))
	if err != nil || len(f.secret) != 32 {
		t.Fatal("ordinary member provisioning material malformed")
	}
	t.Cleanup(func() {
		clear(f.secret)
		clear(f.body)
	})
	var now time.Time
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	code, err := auth.NewOneTimeCode(passwordMFAFixtureCode(f.secret, now))
	if err != nil {
		t.Fatal(err)
	}
	confirmation, err := features.MFAEnrollmentConfirmation()
	if err != nil {
		t.Fatal(err)
	}
	caller.Request.Action = "identity.mfa.totp-verify"
	f.factor = mfa.FactorID(pending.Enrollment.ID)
	confirmed, err := confirmation.TotpVerify(ctx, mfa.TotpVerifyRequest{TenantID: otpTenant, CommandID: commandIDForReference(t),
		FactorID: f.factor, Code: code, Caller: caller, Origin: f.origin, Network: "127.0.0.1",
		Enrollment: &mfa.TOTPEnrollmentConfirmation{Session: member.auth.Bearer, CSRFToken: csrf}})
	if err != nil || confirmed.Outcome != identity.CommitOutcomeCommitted || confirmed.Enrollment.ID != pending.Enrollment.ID {
		t.Fatal("ordinary member genuine TOTP confirmation did not commit", err)
	}
}

func (f *referenceEnforcementCrossoverFixture) post(t *testing.T, ctx context.Context, path string, body any, cookies []*http.Cookie) (*http.Response, []byte) {
	t.Helper()
	wire, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, f.base+path, bytes.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", f.origin)
	if path == "/v1/mfa/totp-verify" {
		request.Header.Set("X-MFA-Variant", "password")
	}
	for _, cookie := range cookies {
		request.AddCookie(cookie)
	}
	response, err := f.client.Do(request)
	if err != nil {
		t.Fatal("required SSO crossover HTTP request failed")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 16385))
	closeErr := response.Body.Close()
	if err != nil || closeErr != nil || len(data) > 16384 || response.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("required SSO crossover response lost bounded no-store custody")
	}
	return response, data
}

func (f *referenceEnforcementCrossoverFixture) prepare(t *testing.T, ctx context.Context, stores liveStores) {
	t.Helper()
	response, data := f.post(t, ctx, "/v1/session/preauth-issue", map[string]string{"method": "password"}, nil)
	if response.StatusCode != http.StatusOK || json.Unmarshal(data, &f.flow) != nil || !f.flow.Issued {
		t.Fatal("preactivation ordinary member flow unavailable", response.StatusCode)
	}
	f.cookies = response.Cookies()
	response, data = f.post(t, ctx, "/v1/password/signin", map[string]any{"flowID": f.flow.FlowID,
		"identifier": "enforcement-recipient@example.invalid", "password": "synthetic-registration-password", "callbackURL": f.origin + "/reset"}, f.cookies)
	if response.StatusCode != http.StatusOK || json.Unmarshal(data, &f.challenge) != nil || !f.challenge.ChallengeRequired ||
		f.challenge.SignedIn || f.challenge.SessionID != "" || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" || response.Header.Get("X-MFA-Token") == "" {
		t.Fatal("ordinary member did not retain genuine pending password/TOTP before activation", response.StatusCode)
	}
	var now time.Time
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	f.command = commandIDForReference(t)
	f.body = map[string]any{"commandID": f.command, "preAuthID": f.flow.FlowID, "challengeID": f.challenge.ChallengeID,
		"factorID": f.factor, "token": response.Header.Get("X-MFA-Token"), "code": passwordMFAFixtureCode(f.secret, now.Add(30*time.Second)),
		"callbackURL": f.origin + "/reset", "trustDevice": false}
}

type referenceEnforcementCrossoverSnapshot struct {
	sessions, issuances, continuationState, attempts, uses, successes, events                    int
	continuationVersion, capabilityState, lastStep, factorVersion, factorAuthority, sessionState string
}

func (f *referenceEnforcementCrossoverFixture) snapshot(t *testing.T, ctx context.Context, stores liveStores) referenceEnforcementCrossoverSnapshot {
	t.Helper()
	command, err := base64.RawURLEncoding.DecodeString(string(f.command))
	if err != nil {
		t.Fatal(err)
	}
	var out referenceEnforcementCrossoverSnapshot
	err = stores.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM session_store.sessions WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM session_store.session_issuances WHERE tenant_id=$1 AND user_id=$2),
 c.state,c.version::text,c.attempts_remaining,p.state,p.uses,COALESCE(t.last_step::text,''),t.row_version::text,a.version::text,
 (SELECT md5(COALESCE(jsonb_agg(to_jsonb(s) ORDER BY s.session_id)::text,'[]')) FROM session_store.sessions s WHERE s.tenant_id=$1 AND s.user_id=$2),
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id WHERE b.command_id=$5 AND r.outcome=1),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$5)
 FROM identity_mfa.continuations c JOIN public.capability_identity_one_use p ON p.tenant_id=c.tenant_id AND p.capability_id=c.continuation_id
 JOIN identity_mfa.totp_factors t ON t.tenant_id=c.tenant_id AND t.user_id=c.user_id AND t.factor_id=$4
 JOIN identity_mfa.factor_authorities a ON a.tenant_id=c.tenant_id AND a.user_id=c.user_id
 WHERE c.tenant_id=$1 AND c.user_id=$2 AND c.continuation_id=$3`, otpTenant, string(f.member), string(f.challenge.ChallengeID), string(f.factor), command).
		Scan(&out.sessions, &out.issuances, &out.continuationState, &out.continuationVersion, &out.attempts, &out.capabilityState, &out.uses, &out.lastStep, &out.factorVersion, &out.factorAuthority, &out.sessionState, &out.successes, &out.events)
	if err != nil {
		t.Fatal("ordinary member pending authority snapshot unavailable", err)
	}
	return out
}

func (f *referenceEnforcementCrossoverFixture) denyRequired(t *testing.T, ctx context.Context, stores liveStores, features reference.FeatureSet) {
	t.Helper()
	before := f.snapshot(t, ctx, stores)
	if before.continuationState != 1 || before.attempts != 3 || before.capabilityState != "issued" || before.uses != 0 || before.successes != 0 || before.events != 0 {
		t.Fatal("ordinary member did not hold untouched genuine pending MFA")
	}
	response, data := f.post(t, ctx, "/v1/mfa/totp-verify", f.body, f.cookies)
	var denied struct {
		SignedIn                 bool
		SessionID, CommitOutcome string
	}
	if response.StatusCode != http.StatusServiceUnavailable ||
		json.Unmarshal(data, &denied) != nil || denied.SignedIn || denied.SessionID != "" ||
		denied.CommitOutcome == "committed" || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("required SSO did not deny the original genuine pending password/TOTP without credentials", response.StatusCode)
	}
	// Native abort custody releases the one-use child without consuming it.
	// A pre-comparison quota denial cannot produce this state transition.
	before.capabilityState = "released"
	if after := f.snapshot(t, ctx, stores); after != before {
		t.Fatal("required SSO denial did not solely release the unused child")
	}
	owner, err := features.PasswordTOTP()
	if err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: otpTenant,
		Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "AAAAAAAAAAAAAAAAAAAAAw"},
		Action:  "identity.mfa.totp-verify", Resource: authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(f.flow.FlowID)}}}
	recovered, _ := owner.RecoverTotpVerify(ctx, identity.RecoveryQuery{TenantID: otpTenant, CommandID: f.command,
		AnonymousFlowID: string(f.flow.FlowID), ActorID: "AAAAAAAAAAAAAAAAAAAAAw", ActorKind: authorization.SubjectServiceAccount,
		OperationID: "identity.mfa.totp-verify"}, caller)
	if recovered.Outcome == identity.CommitOutcomeCommitted || recovered.Session.Token != (session.Token{}) ||
		recovered.Session.Session != (session.Session{}) || recovered.CSRFToken != (session.CSRFToken{}) {
		t.Fatal("denied crossover recovery exposed success or ordinary credentials")
	}
}

func (f *referenceEnforcementCrossoverFixture) completeDisabled(t *testing.T, ctx context.Context, stores liveStores, features reference.FeatureSet) {
	t.Helper()
	denied := *f
	clear(f.body)
	// The proven abort released the original child. Recovery permits a new
	// sign-in; it must not revive the original attempt or its authority.
	f.prepare(t, ctx, stores)
	before := f.snapshot(t, ctx, stores)
	if f.challenge.ChallengeID == denied.challenge.ChallengeID || before.capabilityState != "issued" {
		t.Fatal("fresh sign-in did not establish an independent pending child")
	}
	response, data := f.post(t, ctx, "/v1/mfa/totp-verify", f.body, f.cookies)
	var completed struct {
		SignedIn                 bool
		SessionID, CommitOutcome string
	}
	if response.StatusCode != http.StatusOK || json.Unmarshal(data, &completed) != nil || !completed.SignedIn ||
		completed.SessionID == "" || completed.CommitOutcome != "committed" || len(response.Cookies()) != 1 || response.Header.Get("X-CSRF-Token") == "" {
		after := f.snapshot(t, ctx, stores)
		command, _ := base64.RawURLEncoding.DecodeString(string(f.command))
		var counter string
		if err := stores.pool.Raw().QueryRow(ctx, `SELECT COALESCE((SELECT allowed::text FROM risk_store.counter_charges WHERE command_id=$1),'not reserved')`, command).Scan(&counter); err != nil {
			t.Fatal("read synthetic completion counter disposition", err)
		}
		t.Fatalf("after emergency disable: completion status=%d attempts=%d→%d child uses=%d→%d success events=%d counter=%s", response.StatusCode, before.attempts, after.attempts, before.uses, after.uses, after.events, counter)
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(response.Cookies()[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !observed.Authenticated {
		t.Fatal("disabled-policy completion did not issue a usable session", err)
	}
	binding, err := observed.Session.Bindings()
	factor, factorErr := observed.Session.MFAAuthentication().Bindings()
	if err != nil || factorErr != nil || binding.UserID != f.member || binding.SessionID != completed.SessionID || factor.FactorID != string(f.factor) || factor.Method != "totp" {
		t.Fatal("disabled-policy completion lost original ordinary member or enrolled TOTP", err, factorErr)
	}
	deniedHistory := denied.snapshot(t, ctx, stores)
	if deniedHistory.capabilityState != "released" || deniedHistory.uses != 0 || deniedHistory.successes != 0 || deniedHistory.events != 0 {
		t.Fatal("disabled-policy completion rewrote denied command history")
	}
	after := f.snapshot(t, ctx, stores)
	if after.sessions != before.sessions+1 || after.issuances != before.issuances+1 || after.uses != 1 || after.lastStep == before.lastStep || after.successes != 1 || after.events != 1 {
		t.Fatal("disabled-policy completion did not conserve one session and one original child use, or rewrote denied history")
	}
}
