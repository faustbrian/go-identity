//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	mfahttp "github.com/faustbrian/go-identity/http/mfa"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func proveReferenceOTPReplacementSuccessorLogin(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base string, messages <-chan string, original mfa.FactorUpdateRequest, successor mfa.FactorID) {
	t.Helper()
	transport := *client
	transport.Jar = nil
	transport.Timeout = 5 * time.Second
	call := func(method, path string, body any, key, csrf string, cookies []*http.Cookie) (*http.Response, []byte) {
		t.Helper()
		var content io.Reader
		if body != nil {
			wire, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(wire)
			content = bytes.NewReader(wire)
		}
		r, err := http.NewRequestWithContext(ctx, method, base+path, content)
		if err != nil {
			t.Fatal(err)
		}
		if method == http.MethodPost {
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", original.Origin)
		}
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		if csrf != "" {
			r.Header.Set("X-CSRF-Token", csrf)
		}
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		response, err := transport.Do(r)
		if err != nil {
			t.Fatal("post-replacement browser request", err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(payload) > 16384 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("post-replacement response bounds, cache or cleanup")
		}
		return response, payload
	}
	profile, _, err := f.config.MFAOTPEnrollment.Policy.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	var lastSent time.Time
	if err := f.pool.Raw().QueryRow(ctx, `SELECT max(sent_at[cardinality(sent_at)]) FROM otp_store.send_families WHERE tenant_id=$1`, string(original.TenantID)).Scan(&lastSent); err != nil {
		t.Fatal("observe the real replacement confirmation resend interval", err)
	}
	timer := time.NewTimer(max(0, time.Until(lastSent.Add(profile.ResendInterval))))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal("successor login exceeded the unchanged journey budget")
	}
	response, payload := call(http.MethodPost, "/v1/session/preauth-issue", map[string]any{"method": "password"}, "", "", nil)
	var flow sessionhttp.PreAuthResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &flow) != nil || !flow.Issued {
		t.Fatal("successor login password flow unavailable", response.StatusCode)
	}
	browser := response.Cookies()
	response, payload = call(http.MethodPost, "/v1/password/signin", map[string]any{"flowID": flow.FlowID, "identifier": "registered@example.invalid", "password": "synthetic-registration-password", "callbackURL": original.Origin + "/reset"}, "", "", browser)
	var primary passwordhttp.SigninResponse
	// Native SigninResult.Validate retains the legacy "totp" challenge label;
	// the original continuation's AllowedMethods owns completion selection.
	if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &primary) != nil || !primary.ChallengeRequired || primary.ChallengeMethod != "totp" || primary.ChallengeID == "" || primary.CommandID == "" || primary.SignedIn || primary.SessionID != "" || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" || response.Header.Get("X-MFA-Token") == "" {
		t.Fatal("successor password signin was not a challenge-only continuation", response.StatusCode, primary.Error)
	}
	proof := response.Header.Get("X-MFA-Token")
	sending := map[string]any{"preAuthID": flow.FlowID, "continuationID": primary.ChallengeID, "factorID": original.FactorID, "channel": "email", "token": proof, "callbackURL": original.Origin + "/reset"}
	user := identity.UserID(original.Caller.Request.Subject.ID)
	var scopeWire []byte
	if err := f.pool.Raw().QueryRow(ctx, `SELECT CASE WHEN octet_length(original_scope)<=8192 THEN original_scope ELSE ''::bytea END FROM identity_mfa.continuations WHERE tenant_id=$1 AND user_id=$2 AND continuation_id=$3 AND state=1 AND version=1 AND origin_purpose='identity.password.signin'`, string(original.TenantID), string(user), string(primary.ChallengeID)).Scan(&scopeWire); err != nil {
		t.Fatal("read the actual fresh password continuation scope", err)
	}
	defer clear(scopeWire)
	var scope struct {
		Profile string
		Scope   struct {
			ID, PrimaryProofID, TenantID, SubjectID, SourcePreAuthID, Origin, Purpose string
			AllowedMethods                                                            []string
		}
	}
	if json.Unmarshal(scopeWire, &scope) != nil || scope.Profile != "identity-mfa-postgres-continuation-v1" || scope.Scope.ID != string(primary.ChallengeID) || scope.Scope.PrimaryProofID != string(primary.CommandID) || scope.Scope.TenantID != string(original.TenantID) || scope.Scope.SubjectID != string(user) || scope.Scope.SourcePreAuthID != string(flow.FlowID) || scope.Scope.Origin != original.Origin || scope.Scope.Purpose != "identity.mfa.complete" || len(scope.Scope.AllowedMethods) != 1 || scope.Scope.AllowedMethods[0] != "otp" {
		t.Fatal("fresh same-user password continuation did not select exclusively OTP")
	}
	protected := observeReferenceOTPReplacementProtected(t, ctx, f, original.TenantID, user)
	var deliveriesBefore, deliveriesAfter int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.delivery_intents WHERE tenant_id=$1`, string(original.TenantID)).Scan(&deliveriesBefore); err != nil {
		t.Fatal(err)
	}
	response, payload = call(http.MethodPost, "/v1/mfa/otp-send", sending, "reference-otp-replacement-retired-login-send", "", browser)
	var denied mfahttp.OTPSendResponse
	if response.StatusCode != http.StatusForbidden || json.Unmarshal(payload, &denied) != nil || denied.Error != "denied" || denied.Accepted || denied.CommandID != "" || denied.DeliveryState != "" || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" || observeReferenceOTPReplacementProtected(t, ctx, f, original.TenantID, user) != protected {
		t.Fatal("retired predecessor remained selectable for a new OTP login", response.StatusCode, denied.Error)
	}
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.delivery_intents WHERE tenant_id=$1`, string(original.TenantID)).Scan(&deliveriesAfter); err != nil || deliveriesAfter != deliveriesBefore {
		t.Fatal("retired predecessor rejection queued a delivery", err)
	}
	sending["factorID"] = successor
	response, payload = call(http.MethodPost, "/v1/mfa/otp-send", sending, "reference-otp-replacement-successor-login-send", "", browser)
	var sent mfahttp.OTPSendResponse
	if response.StatusCode != http.StatusAccepted || json.Unmarshal(payload, &sent) != nil || !sent.Accepted || sent.CommitOutcome != "committed" || sent.CommandID == "" || sent.DeliveryState != "queued" || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("confirmed successor could not queue its real login code", response.StatusCode, sent.Error)
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal("successor login delivery worker", err)
	}
	var code string
	select {
	case code = <-messages:
	case <-ctx.Done():
		t.Fatal("actual successor login delivery unavailable")
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	response, payload = call(http.MethodPost, "/v1/mfa/otp-verify", map[string]any{"commandID": command, "preAuthID": flow.FlowID, "continuationID": primary.ChallengeID, "token": proof, "code": code, "callbackURL": original.Origin + "/reset", "trustDevice": false}, "", "", browser)
	var completed mfahttp.OTPVerifyResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &completed) != nil || !completed.SignedIn || completed.CommitOutcome != "committed" || completed.CommandID != command || completed.SessionID == "" || len(response.Cookies()) != 1 || response.Header.Get("X-CSRF-Token") == "" {
		t.Fatal("actual successor code did not deliver a fresh session", response.StatusCode, completed.Error)
	}
	issued, csrf := response.Cookies(), response.Header.Get("X-CSRF-Token")
	token, err := session.ParseToken(issued[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	current, err := reader.Get(ctx, session.GetRequest{TenantID: original.TenantID, Credential: credential})
	if err != nil || !current.Authenticated {
		t.Fatal("successor-issued cookie did not authenticate", err)
	}
	bindings, bindingErr := current.Session.Bindings()
	factor, factorErr := current.Session.MFAAuthentication().Bindings()
	var enrollmentVersion, authorityVersion string
	err = f.pool.Raw().QueryRow(ctx, `SELECT f.enrollment_version::text,a.version::text FROM identity_mfa.otp_factors f JOIN identity_mfa.factor_authorities a USING(tenant_id,user_id) WHERE f.tenant_id=$1 AND f.user_id=$2 AND f.factor_id=$3 AND f.state=2 AND f.confirmed_at IS NOT NULL AND a.active_factors=1`, string(original.TenantID), string(user), string(successor)).Scan(&enrollmentVersion, &authorityVersion)
	if err != nil || bindingErr != nil || factorErr != nil || bindings.TenantID != original.TenantID || bindings.UserID != user || bindings.SessionID != completed.SessionID || bindings.Authentication.Proof.Method != "password" || bindings.Authentication.Proof.Purpose != session.PasswordMFAPrimaryPurpose || factor.Method != "otp" || factor.FactorID != string(successor) || factor.CommandID != command || factor.PrimaryCommandID != primary.CommandID || factor.ContinuationID != primary.ChallengeID || strconv.FormatUint(factor.EnrollmentVersion, 10) != enrollmentVersion || strconv.FormatUint(factor.FactorAuthorityVersion, 10) != authorityVersion {
		t.Fatal("fresh session lost its exact password, continuation or confirmed successor provenance", err)
	}
	response, payload = call(http.MethodGet, "/v1/session/get", nil, "", "", issued)
	var authenticated sessionhttp.GetResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &authenticated) != nil || !authenticated.Authenticated || authenticated.Session == nil || authenticated.Principal == nil || authenticated.Session.ID != bindings.SessionID || authenticated.Principal.TenantID != original.TenantID || authenticated.Principal.UserID != user {
		t.Fatal("fresh successor session was not readable through ordinary HTTP")
	}
	response, payload = call(http.MethodPost, "/v1/session/signout", map[string]any{}, "", csrf, issued)
	var logout sessionhttp.SignOutResponse
	deleted := response.Cookies()
	if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &logout) != nil || !logout.SignedOut || logout.CommitOutcome != "committed" || len(deleted) != 1 || deleted[0].MaxAge != -1 || deleted[0].Name != issued[0].Name || deleted[0].Value != "" {
		t.Fatal("fresh successor session could not perform ordinary logout", response.StatusCode, logout.Error)
	}
	response, payload = call(http.MethodGet, "/v1/session/get", nil, "", "", issued)
	var loggedOut sessionhttp.GetResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &loggedOut) != nil || loggedOut.Authenticated || loggedOut.Session != nil || loggedOut.Principal != nil {
		t.Fatal("ordinary successor logout retained its saved session cookie")
	}
}
