//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	mfahttp "github.com/faustbrian/go-identity/http/mfa"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

// Each administrator gets an independent factor and ordinary session through
// the real registration, verification and authentication owners.
func referenceImpersonationAdmin(t *testing.T, ctx context.Context, client *http.Client, base, origin string, features reference.FeatureSet, workers reference.WorkerSet, messages <-chan string, profile string, afterRegistration ...func(organizationTestHuman)) ([]*http.Cookie, string) {
	t.Helper()
	return referenceImpersonationAdminPrepared(t, ctx, client, base, origin, features, workers, messages, profile, nil, afterRegistration...)
}

func referenceImpersonationAdminPrepared(t *testing.T, ctx context.Context, client *http.Client, base, origin string, features reference.FeatureSet, workers reference.WorkerSet, messages <-chan string, profile string, prepare func(*organizationTestHuman), afterRegistration ...func(organizationTestHuman)) ([]*http.Cookie, string) {
	t.Helper()
	return referenceImpersonationAdminPreparedPassword(t, ctx, client, base, origin, features, workers, messages, profile, "synthetic-registration-password", prepare, afterRegistration...)
}

func referenceImpersonationAdminPreparedPassword(t *testing.T, ctx context.Context, client *http.Client, base, origin string, features reference.FeatureSet, workers reference.WorkerSet, messages <-chan string, profile, currentPassword string, prepare func(*organizationTestHuman), afterRegistration ...func(organizationTestHuman)) ([]*http.Cookie, string) {
	t.Helper()
	return referenceAdminThroughMFA(t, ctx, client, base, origin, features, workers, messages, profile, currentPassword, prepare, nil, afterRegistration...)
}

func referenceAdminThroughMFA(t *testing.T, ctx context.Context, client *http.Client, base, origin string, features reference.FeatureSet, workers reference.WorkerSet, messages <-chan string, profile, currentPassword string, prepare func(*organizationTestHuman), external func(referenceAdminSigninContinuation), afterRegistration ...func(organizationTestHuman)) ([]*http.Cookie, string) {
	t.Helper()
	return referenceAdminThroughMFAWithStepUp(t, ctx, client, base, origin, features, workers, messages, profile, currentPassword, prepare, external, false, afterRegistration...)
}

func referenceAdminThroughMFAWithStepUp(t *testing.T, ctx context.Context, client *http.Client, base, origin string, features reference.FeatureSet, workers reference.WorkerSet, messages <-chan string, profile, currentPassword string, prepare func(*organizationTestHuman), external func(referenceAdminSigninContinuation), stepUp bool, afterRegistration ...func(organizationTestHuman)) ([]*http.Cookie, string) {
	t.Helper()
	return referenceAdminThroughMFAObserved(t, ctx, client, base, origin, features, workers, messages, profile, currentPassword, prepare, external, stepUp, false, nil, nil, afterRegistration...)
}

func referenceAdminThroughMFAObserved(t *testing.T, ctx context.Context, client *http.Client, base, origin string, features reference.FeatureSet, workers reference.WorkerSet, messages <-chan string, profile, currentPassword string, prepare func(*organizationTestHuman), external func(referenceAdminSigninContinuation), stepUp bool, trustDevice bool, observeEnrollment func(identity.RecoveryQuery, authorization.DecisionContext), observeSignin func(organizationTestHuman, mfa.FactorID, string), afterRegistration ...func(organizationTestHuman)) ([]*http.Cookie, string) {
	t.Helper()
	transport := *client
	transport.Jar = nil
	approver := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, profile)
	if len(afterRegistration) == 1 {
		afterRegistration[0](approver)
	}
	if prepare != nil {
		prepare(&approver)
	}

	post := func(path string, body any, cookies []*http.Cookie, csrf, key, variant string) (*http.Response, []byte) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal("cannot encode impersonation actor request")
		}
		defer clear(wire)
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal("cannot construct impersonation actor request")
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", origin)
		if csrf != "" {
			request.Header.Set("X-CSRF-Token", csrf)
		}
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		if variant != "" {
			request.Header.Set("X-MFA-Variant", variant)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("impersonation actor HTTPS transport unavailable")
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(data) > 16384 || response.Header.Get("Cache-Control") != "no-store" || response.StatusCode != http.StatusOK {
			clear(data)
			t.Fatal("impersonation actor operation failed", profile, path, variant, response.StatusCode)
		}
		return response, data
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := session.ParseCSRFToken(approver.csrf)
	if err != nil {
		t.Fatal("registered approver synchronizer unavailable")
	}
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(approver.user)}, Action: "identity.password.verify", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(approver.user)}, Environment: authorization.Environment{Time: time.Now().UTC()}}}
	verifier, err := features.CookiePasswordVerification()
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := primitive.NewSecret([]byte(currentPassword))
	if err != nil {
		t.Fatal(err)
	}
	defer candidate.Destroy()
	proof, err := verifier.Verify(ctx, password.CookieVerificationRequest{Request: password.VerificationRequest{TenantID: otpTenant, Session: auth.NewBearerCredential(approver.cookies[0].Value), Password: candidate, Target: password.VerificationTarget{Purpose: "identity.password.verify", Action: "identity.mfa.enable", Audience: "reference-mfa-enable"}, Caller: caller, Network: "127.0.0.1", Device: "reference-enrollment-device"}, CSRFToken: csrf})
	if err != nil || proof.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("registered approver password reauthentication failed")
	}
	response, wire := post("/v1/mfa/enable", map[string]any{"proofID": proof.Proof.Proof.ID}, approver.cookies, approver.csrf, "reference-"+profile+"-mfa", "")
	var enrollment enrollmentHTTPObservation
	decodeErr := json.Unmarshal(wire, &enrollment)
	clear(wire)
	defer clear(enrollment.RecoveryCodes)
	if decodeErr != nil || !enrollment.Enabled || enrollment.Active || enrollment.CommitOutcome != "committed" || enrollment.EnrollmentID == "" || enrollment.FactorMethod != "totp" || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("approver genuine pending TOTP enrollment unavailable")
	}
	if observeEnrollment != nil {
		enrollmentCaller := caller.Clone()
		enrollmentCaller.Request.Action = "identity.mfa.enable"
		observeEnrollment(identity.RecoveryQuery{CommandID: enrollment.CommandID, TenantID: otpTenant,
			UserID: approver.user, ActorID: identity.ActorID(approver.user), ActorKind: authorization.SubjectUser,
			OperationID: "identity.mfa.enable", RecordID: string(enrollment.EnrollmentID)}, enrollmentCaller)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	response, wire = post("/v1/mfa/totp-uri", map[string]any{"commandID": command, "enrollmentID": enrollment.EnrollmentID}, approver.cookies, approver.csrf, "", "")
	var revealed struct {
		Disclosed          bool
		URI, CommitOutcome string
		CommandID          identity.CommandID
		EnrollmentID       mfa.EnrollmentID
	}
	decodeErr = json.Unmarshal(wire, &revealed)
	clear(wire)
	if decodeErr != nil || !revealed.Disclosed || revealed.URI == "" || revealed.CommitOutcome != "committed" || revealed.CommandID != command || revealed.EnrollmentID != enrollment.EnrollmentID || len(response.Cookies()) != 0 {
		t.Fatal("approver genuine TOTP provisioning URI unavailable")
	}
	uri, err := url.Parse(revealed.URI)
	if err != nil {
		t.Fatal("approver provisioning URI malformed")
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(uri.Query().Get("secret"))
	if err != nil || len(secret) != 32 {
		t.Fatal("approver genuine TOTP material unavailable")
	}
	defer clear(secret)
	command, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	fixtureTime := time.Now()
	enrollmentTime := fixtureTime
	if stepUp {
		// In the selected step-up fixtures, use the three adjacent valid
		// observations around real time. All still traverse native skew and
		// strictly increasing replay checks; do not rewrite factor state.
		const period = 30 * time.Second
		boundary := fixtureTime.Truncate(period).Add(period)
		// Keep the previous-step code valid for the entire four-second
		// activation request, even when setup ends near a boundary.
		if remainder := boundary.Sub(fixtureTime); remainder <= 6*time.Second {
			timer := time.NewTimer(remainder)
			defer timer.Stop()
			select {
			case <-timer.C:
				fixtureTime = time.Now()
			case <-ctx.Done():
				t.Fatal("recovery fixture deadline waiting for the next TOTP step")
			}
		}
		enrollmentTime = fixtureTime.Add(-period)
	}
	response, wire = post("/v1/mfa/totp-verify", map[string]any{"commandID": command, "factorID": enrollment.EnrollmentID, "code": passwordMFAFixtureCode(secret, enrollmentTime)}, approver.cookies, approver.csrf, "", "enrollment")
	var activated struct {
		Activated     bool
		CommitOutcome string
		CommandID     identity.CommandID
		FactorID      mfa.FactorID
		Version       uint64
	}
	decodeErr = json.Unmarshal(wire, &activated)
	clear(wire)
	if decodeErr != nil || !activated.Activated || activated.CommitOutcome != "committed" || activated.CommandID != command || activated.FactorID != mfa.FactorID(enrollment.EnrollmentID) || activated.Version == 0 || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("approver genuine TOTP activation failed")
	}
	original := organizationHumanFromSession(t, ctx, sessions, approver.cookies, approver.csrf)
	if original.user != approver.user {
		t.Fatal("enrollment changed approver identity")
	}
	// An optional hook runs after MFA enrollment and before the signin that
	// issues the returned session, so authority it changes is reflected in
	// that session.
	if beforeSignin, ok := ctx.Value(referenceAdminBeforeSigninKey{}).(func(organizationTestHuman)); ok {
		beforeSignin(approver)
	}

	response, wire = post("/v1/session/preauth-issue", map[string]string{"method": "password"}, nil, "", "", "")
	var flow sessionhttp.PreAuthResponse
	if json.Unmarshal(wire, &flow) != nil || !flow.Issued {
		t.Fatal("approver genuine password flow unavailable")
	}
	clear(wire)
	flowCookies := response.Cookies()
	response, wire = post("/v1/password/signin", map[string]any{"flowID": flow.FlowID, "identifier": profile + "@example.invalid", "password": currentPassword, "callbackURL": origin + "/reset"}, flowCookies, "", "", "")
	var challenge passwordhttp.SigninResponse
	decodeErr = json.Unmarshal(wire, &challenge)
	clear(wire)
	if decodeErr != nil || !challenge.ChallengeRequired || challenge.SignedIn || challenge.ChallengeID == "" || challenge.SessionID != "" || response.Header.Get("X-MFA-Token") == "" || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("approver password primary did not require its genuine second factor")
	}
	command, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	// The enrollment step has already been consumed; the configured skew admits
	// the next step without waiting or mutating the real factor's replay state.
	code := passwordMFAFixtureCode(secret, time.Now().Add(30*time.Second))
	nextCode := ""
	if stepUp {
		code = passwordMFAFixtureCode(secret, fixtureTime)
		nextCode = passwordMFAFixtureCode(secret, fixtureTime.Add(30*time.Second))
	}
	if external != nil {
		// Only the isolated external consumer completes this native challenge.
		external(referenceAdminSigninContinuation{Response: response, FlowCookies: flowCookies,
			CommandID: string(command), PreAuthID: string(flow.FlowID), ChallengeID: string(challenge.ChallengeID),
			FactorID: string(activated.FactorID), Token: response.Header.Get("X-MFA-Token"), Code: code, NextCode: nextCode})
		return nil, ""
	}
	response, wire = post("/v1/mfa/totp-verify", map[string]any{"commandID": command, "preAuthID": flow.FlowID, "challengeID": challenge.ChallengeID, "factorID": activated.FactorID, "token": response.Header.Get("X-MFA-Token"), "code": code, "callbackURL": origin + "/reset", "trustDevice": trustDevice}, flowCookies, "", "", "password")
	var completed mfahttp.TOTPVerifyResponse
	decodeErr = json.Unmarshal(wire, &completed)
	clear(wire)
	approverCookies, approverCSRF := response.Cookies(), response.Header.Get("X-CSRF-Token")
	if trustDevice {
		var trusted *http.Cookie
		ordinary := make([]*http.Cookie, 0, 1)
		for _, cookie := range approverCookies {
			if cookie.Name != "__Host-identity_trusted_device" {
				ordinary = append(ordinary, cookie)
				continue
			}
			if trusted != nil || cookie.Value == "" || !cookie.Secure || !cookie.HttpOnly ||
				cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" || cookie.Domain != "" ||
				cookie.MaxAge <= 0 || cookie.Expires.IsZero() {
				t.Fatal("requested trusted-device issuance lost its unique credential or browser policy")
			}
			trusted = cookie
		}
		if trusted == nil || len(ordinary) != 1 || ordinary[0].Value == "" || ordinary[0].Value == trusted.Value {
			t.Fatal("requested trusted-device issuance did not retain a distinct ordinary session cookie")
		}
		// Shared session readers take only their original ordinary credential;
		// the independently issued device cookie is not session authority.
		approverCookies = ordinary
	}
	if decodeErr != nil || !completed.SignedIn || completed.CommitOutcome != "committed" || completed.CommandID != command || completed.SessionID == "" || len(approverCookies) != 1 || approverCSRF == "" {
		t.Fatal("approver genuine password/TOTP session unavailable")
	}
	current := organizationHumanFromSession(t, ctx, sessions, approverCookies, approverCSRF)
	if current.user != approver.user || current.sessionID != completed.SessionID || current.sessionID == approver.sessionID {
		t.Fatal("completed approver session lost its distinct original identity")
	}
	token, err := session.ParseToken(approverCookies[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !observed.Authenticated || observed.ValidateAt(time.Now()) != nil {
		t.Fatal("completed approver session is not current")
	}
	factor, err := observed.Session.MFAAuthentication().Bindings()
	if err != nil || factor.Method != "totp" || factor.FactorID != string(activated.FactorID) || factor.CommandID != command {
		t.Fatal("completed approver session did not retain its genuine TOTP authentication")
	}
	if observeSignin != nil {
		if !stepUp || nextCode == "" {
			t.Fatal("original TOTP step-up observation was not selected")
		}
		current.totpSecret, current.totpNextAt = slices.Clone(secret), fixtureTime.Add(30*time.Second)
		observeSignin(current, activated.FactorID, nextCode)
	}
	return approverCookies, approverCSRF
}

// referenceAdminBeforeSigninKey selects a hook referenceAdminThroughMFA runs
// between the administrator's MFA enrollment and its final signin.
type referenceAdminBeforeSigninKey struct{}
