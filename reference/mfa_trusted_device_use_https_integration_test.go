//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePasswordTrustedDeviceSigninHTTPS(t *testing.T) {
	for _, profile := range []struct {
		name                               string
		selected, due, lostAcknowledgement bool
	}{
		{name: "selected-young-and-denials", selected: true},
		{name: "selected-due-successor", selected: true, due: true},
		{name: "selected-commit-acknowledgement-lost", selected: true, lostAcknowledgement: true},
		{name: "unselected-preserves-original-password-challenge"},
	} {
		t.Run(profile.name, func(t *testing.T) {
			browser := &referenceTrustedDeviceUseHTTPSFixture{selected: profile.selected, due: profile.due}
			fixture := &referenceTrustedDeviceUseFixture{browser: browser}
			if profile.lostAcknowledgement {
				fixture.faultMode = "after"
			}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
				passwordTOTPTrustedDevice: &referencePasswordTOTPTrustedDeviceFixture{trustRequested: true},
				trustedDeviceUse:          fixture,
			}, true)
			if !fixture.completed || !browser.completed {
				t.Fatal("original issuance did not reach the selected HTTPS password/device witness")
			}
		})
	}
}

type referenceTrustedDeviceUseHTTPSFixture struct {
	selected, due, completed bool
	deny                     atomic.Bool
	afterSession             func(*testing.T, context.Context, *reference.StoreConfiguration, reference.FeatureSet, *http.Client, string, referenceDeviceHTTPSResponse) func()
	// lastLogin, when set, proves the remembered-device session records the
	// sign-in's primary method for a consenting account.
	lastLogin *referenceDeviceLastLoginFixture
}

type referenceDeviceHTTPSResponse struct {
	response *http.Response
	body     []byte
	signin   passwordhttp.SigninResponse
}

func referenceDeviceHTTPSPost(t *testing.T, ctx context.Context, client *http.Client, base, origin, path string, input any, cookies []*http.Cookie) (*http.Response, []byte) {
	t.Helper()
	wire, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Origin", origin)
	request.Header.Set("Content-Type", "application/json")
	for _, cookie := range cookies {
		request.AddCookie(cookie)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal("remembered-device HTTPS request failed")
	}
	body, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
	closeErr := response.Body.Close()
	if readErr != nil || closeErr != nil || len(body) > 16384 || response.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("remembered-device response was not bounded, closed and uncacheable")
	}
	return response, body
}

func referenceDeviceHTTPSSignin(t *testing.T, ctx context.Context, client *http.Client, base, origin, device string, fault *completionCommitFault, password ...string) referenceDeviceHTTPSResponse {
	t.Helper()
	response, body := referenceDeviceHTTPSPost(t, ctx, client, base, origin, "/v1/session/preauth-issue", map[string]string{"method": "password"}, nil)
	var flow sessionhttp.PreAuthResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(body, &flow) != nil || !flow.Issued {
		t.Fatal("actual original password preauth was not issued", response.StatusCode)
	}
	clear(body)
	cookies := response.Cookies()
	if device != "" {
		cookies = append(cookies, &http.Cookie{Name: "__Host-identity_trusted_device", Value: device})
	}
	if fault != nil {
		fault.armed.Store(true)
		defer fault.armed.Store(false)
	}
	candidate := "synthetic-registration-password"
	if len(password) != 0 {
		candidate = password[0]
	}
	response, body = referenceDeviceHTTPSPost(t, ctx, client, base, origin, "/v1/password/signin", map[string]any{
		"flowID": flow.FlowID, "identifier": "registered@example.invalid", "password": candidate, "callbackURL": origin + "/reset",
	}, cookies)
	var signed passwordhttp.SigninResponse
	if json.Unmarshal(body, &signed) != nil {
		t.Fatal("password signin did not retain its public JSON response")
	}
	t.Cleanup(func() { clear(body) })
	return referenceDeviceHTTPSResponse{response: response, body: body, signin: signed}
}

func requireReferenceDeviceHTTPSNoCustody(t *testing.T, result referenceDeviceHTTPSResponse) {
	t.Helper()
	requireReferenceDeviceHTTPSNoChallengeBody(t, result.body)
	if result.signin.SignedIn || result.signin.SessionID != "" || len(result.response.Cookies()) != 0 || result.response.Header.Get("X-CSRF-Token") != "" || result.response.Header.Get("X-MFA-Token") != "" || result.signin.ChallengeRequired || result.signin.ChallengeID != "" || result.signin.ChallengeMethod != "" || result.signin.ChallengeExpiresAt != "" {
		t.Fatal("uncertain or denied remembered-device attempt released credentials or an MFA completion proof")
	}
}

func requireReferenceDeviceHTTPSNoChallengeBody(t *testing.T, body []byte) {
	t.Helper()
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil {
		t.Fatal("password response was not a JSON object")
	}
	for _, key := range []string{"challengeRequired", "challengeID", "challengeMethod", "challengeExpiresAt"} {
		if _, present := fields[key]; present {
			t.Fatal("selected device completion released a challenge field", key)
		}
	}
}

func requireReferenceDeviceHTTPSChallenge(t *testing.T, result referenceDeviceHTTPSResponse) {
	t.Helper()
	if result.response.StatusCode != http.StatusOK || !result.signin.ChallengeRequired || result.signin.ChallengeID == "" || result.response.Header.Get("X-MFA-Token") == "" || result.signin.SignedIn || result.signin.SessionID != "" || len(result.response.Cookies()) != 0 || result.response.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("ordinary password signin did not preserve the original challenge-only authority")
	}
}

type referenceDeviceHTTPSEffects struct {
	sessions, completions int
	factor                string
}

func referenceDeviceHTTPSObserve(t *testing.T, ctx context.Context, stores liveStores, factor mfa.FactorID) referenceDeviceHTTPSEffects {
	t.Helper()
	var state referenceDeviceHTTPSEffects
	err := stores.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.sessions),(SELECT count(*) FROM session_store.session_issuances WHERE purpose='identity.mfa.trusted-device-use'),coalesce(last_step::text,'') FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND factor_id=$2`, otpTenant, string(factor)).Scan(&state.sessions, &state.completions, &state.factor)
	if err != nil {
		t.Fatal("observe actual browser completion effects", err)
	}
	return state
}

func requireReferenceDeviceHTTPSSession(t *testing.T, ctx context.Context, stores liveStores, features reference.FeatureSet, factor mfa.FactorID, result referenceDeviceHTTPSResponse, before referenceDeviceHTTPSEffects, rotating bool, sessionCookie session.CookiePolicy) *http.Cookie {
	t.Helper()
	requireReferenceDeviceHTTPSNoChallengeBody(t, result.body)
	if result.response.StatusCode != http.StatusOK || !result.signin.SignedIn || result.signin.CommitOutcome != "committed" || result.signin.SessionID == "" || result.signin.ChallengeRequired || result.signin.ChallengeID != "" || result.signin.ChallengeMethod != "" || result.signin.ChallengeExpiresAt != "" || result.response.Header.Get("X-MFA-Token") != "" || result.response.Header.Get("X-CSRF-Token") == "" {
		t.Fatal("known browser device did not complete password signin without releasing an MFA challenge", result.response.StatusCode, result.signin.Error)
	}
	var ordinary, successor *http.Cookie
	expected, err := sessionCookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	for _, cookie := range result.response.Cookies() {
		if !cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" || cookie.Domain != "" {
			t.Fatal("browser credential lost its fixed host-only cookie policy")
		}
		if cookie.Name == "__Host-identity_trusted_device" {
			if successor != nil || cookie.SameSite != http.SameSiteLaxMode {
				t.Fatal("device rotation lost its single Lax successor")
			}
			successor = cookie
		} else {
			if ordinary != nil || cookie.Name != expected.Name || cookie.SameSite != expected.SameSite {
				t.Fatal("device signin changed the configured session cookie policy")
			}
			ordinary = cookie
		}
	}
	if ordinary == nil || (successor != nil) != rotating {
		t.Fatal("browser completion lost session or exact rotation delivery")
	}
	token, err := session.ParseToken(ordinary.Value)
	if err != nil {
		t.Fatal("browser session cookie was malformed")
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	current, err := owner.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !current.Authenticated {
		t.Fatal("delivered remembered-device session did not authenticate", err)
	}
	binding, err := current.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	device, err := current.Session.TrustedDeviceAuthentication().Bindings()
	if err != nil || binding.SessionID != result.signin.SessionID || device.CommandID != result.signin.CommandID || binding.Authentication.Kind != session.AuthenticationTrustedDevice || binding.Authentication.Proof.Method != "password" || binding.Authentication.Proof.Assurance != auth.AssuranceSingleFactor || binding.Authentication.Proof.Purpose != session.PasswordMFAPrimaryPurpose || current.Session.MFAAuthentication() != (session.MFAAuthentication{}) {
		t.Fatal("remembered browser replaced original password authority with a fresh-factor assurance")
	}
	child := referenceDeviceUseState(t, ctx, stores, mfa.ContinuationID(device.ContinuationID), factor)
	after := referenceDeviceHTTPSObserve(t, ctx, stores, factor)
	if !child.completed || child.uses != 1 || after.sessions != before.sessions+1 || after.completions != before.completions+1 || after.factor != before.factor {
		t.Fatal("browser completion lost exact original child, session or historical factor atomicity")
	}
	if bytes.Contains(result.body, []byte(ordinary.Value)) || bytes.Contains(result.body, []byte(result.response.Header.Get("X-CSRF-Token"))) || (successor != nil && (successor.Value == ordinary.Value || bytes.Contains(result.body, []byte(successor.Value)))) {
		t.Fatal("browser credentials escaped into password JSON or reused custody")
	}
	return successor
}

func requireReferenceDeviceHTTPSLogout(t *testing.T, ctx context.Context, client *http.Client, base, origin string, result referenceDeviceHTTPSResponse) {
	t.Helper()
	for _, withCSRF := range []bool{false, true} {
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/session/signout", bytes.NewBufferString("{}"))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", "application/json")
		if withCSRF {
			request.Header.Set("X-CSRF-Token", result.response.Header.Get("X-CSRF-Token"))
		}
		for _, cookie := range result.response.Cookies() {
			if cookie.Name != "__Host-identity_trusted_device" {
				request.AddCookie(cookie)
			}
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("remembered-device session logout transport failed")
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		var signedOut sessionhttp.SignOutResponse
		if readErr != nil || closeErr != nil || len(body) > 16384 || json.Unmarshal(body, &signedOut) != nil {
			t.Fatal("browser logout response was not bounded and valid")
		}
		clear(body)
		if withCSRF {
			if response.StatusCode != http.StatusOK || !signedOut.SignedOut || signedOut.CommitOutcome != "committed" {
				t.Fatal("delivered remembered-device CSRF did not authorize ordinary logout")
			}
		} else if response.StatusCode != http.StatusForbidden || signedOut.SignedOut || len(response.Cookies()) != 0 {
			t.Fatal("remembered-device session bypassed ordinary CSRF protection")
		}
	}
}

func (p *referenceTrustedDeviceUseHTTPSFixture) prove(t *testing.T, ctx context.Context, stores liveStores, features reference.FeatureSet, client *http.Client, base, origin string, factor mfa.FactorID, fixture *referenceTrustedDeviceUseFixture) {
	t.Helper()
	fixture.mu.Lock()
	device := fixture.device
	fixture.mu.Unlock()
	if device == (session.Token{}) {
		t.Fatal("real password/TOTP issuance did not deliver remembered-device custody")
	}
	value, err := device.Reveal()
	if err != nil {
		t.Fatal("captured browser device custody unavailable")
	}
	if !p.selected {
		requireReferenceDeviceHTTPSChallenge(t, referenceDeviceHTTPSSignin(t, ctx, client, base, origin, value, nil))
		p.completed = true
		return
	}
	var original referenceHistoricalDevice
	if p.due {
		original = retainReferenceHistoricalDevice(t, ctx, stores)
	}
	devices := referenceDeviceUseDeviceState(t, ctx, stores)
	before := referenceDeviceHTTPSObserve(t, ctx, stores, factor)
	if fixture.fault != nil {
		result := referenceDeviceHTTPSSignin(t, ctx, client, base, origin, value, fixture.fault)
		if !fixture.fault.hit.Load() {
			t.Fatal("browser witness did not lose the actual completion COMMIT acknowledgement")
		}
		requireReferenceDeviceHTTPSNoCustody(t, result)
		after := referenceDeviceHTTPSObserve(t, ctx, stores, factor)
		if after.sessions != before.sessions+1 || after.completions != before.completions+1 || after.factor != before.factor || referenceDeviceUseDeviceState(t, ctx, stores) != devices {
			t.Fatal("lost browser acknowledgement did not retain exactly the committed young-device session")
		}
		p.completed = true
		return
	}
	if p.lastLogin != nil {
		p.lastLogin.consent(t, ctx, stores, factor)
	}
	requestStarted := time.Now()
	result := referenceDeviceHTTPSSignin(t, ctx, client, base, origin, value, nil)
	successor := requireReferenceDeviceHTTPSSession(t, ctx, stores, features, factor, result, before, p.due, fixture.configuration.Session.Native.Cookie)
	if p.lastLogin != nil {
		p.lastLogin.check(t, ctx, stores, features, result.response)
	}
	if p.due {
		original.requireClaimed(t, ctx, stores)
		// Max-Age is floored from the actual send time. Serializing Expires
		// to whole seconds may make the wire date one more second earlier.
		latest := original.expiry.Truncate(time.Second)
		if successor.Value == value || successor.Expires.After(latest) || successor.Expires.Before(latest.Add(-time.Second)) || successor.MaxAge <= 0 || successor.MaxAge > int(original.expiry.Sub(requestStarted)/time.Second) {
			t.Fatal("browser successor renewed the original absolute expiry or reused predecessor custody")
		}
		var count, total int
		var expiry time.Time
		if err := stores.pool.Raw().QueryRow(ctx, `SELECT count(*) FILTER (WHERE state='active'),count(*),min(expires_at) FILTER (WHERE state='active') FROM identity_mfa.trusted_devices WHERE tenant_id=$1`, otpTenant).Scan(&count, &total, &expiry); err != nil || count != 1 || total != 2 || !expiry.Equal(original.expiry) {
			t.Fatal("browser rotation did not persist exactly one genuine successor with original expiry", err)
		}
		devices = referenceDeviceUseDeviceState(t, ctx, stores)
		before = referenceDeviceHTTPSObserve(t, ctx, stores, factor)
		requireReferenceDeviceHTTPSNoCustody(t, referenceDeviceHTTPSSignin(t, ctx, client, base, origin, value, nil))
		if referenceDeviceHTTPSObserve(t, ctx, stores, factor) != before || referenceDeviceUseDeviceState(t, ctx, stores) != devices {
			t.Fatal("fenced predecessor changed original completion custody")
		}
		next := referenceDeviceHTTPSSignin(t, ctx, client, base, origin, successor.Value, nil)
		requireReferenceDeviceHTTPSSession(t, ctx, stores, features, factor, next, before, false, fixture.configuration.Session.Native.Cookie)
		if referenceDeviceUseDeviceState(t, ctx, stores) != devices {
			t.Fatal("next browser rotated the young successor again")
		}
		requireReferenceDeviceHTTPSLogout(t, ctx, client, base, origin, next)
		p.completed = true
		return
	}
	if referenceDeviceUseDeviceState(t, ctx, stores) != devices {
		t.Fatal("young browser signin changed persisted device or original expiry")
	}
	requireReferenceDeviceHTTPSChallenge(t, referenceDeviceHTTPSSignin(t, ctx, client, base, origin, "", nil))
	for _, denial := range []struct {
		name, value string
		deny        bool
	}{
		{name: "malformed", value: "not-a-device-token"},
		{name: "unknown", value: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x91}, 32))},
		{name: "current-authorization-denial", value: value, deny: true},
	} {
		t.Run(denial.name, func(t *testing.T) {
			before := referenceDeviceHTTPSObserve(t, ctx, stores, factor)
			p.deny.Store(denial.deny)
			defer p.deny.Store(false)
			requireReferenceDeviceHTTPSNoCustody(t, referenceDeviceHTTPSSignin(t, ctx, client, base, origin, denial.value, nil))
			if referenceDeviceHTTPSObserve(t, ctx, stores, factor) != before || referenceDeviceUseDeviceState(t, ctx, stores) != devices {
				t.Fatal("denied browser completion changed a session, trusted-device effect or factor")
			}
		})
	}
	before = referenceDeviceHTTPSObserve(t, ctx, stores, factor)
	requireReferenceDeviceHTTPSNoCustody(t, referenceDeviceHTTPSSignin(t, ctx, client, base, origin, value, nil, "wrong-original-password"))
	if referenceDeviceHTTPSObserve(t, ctx, stores, factor) != before || referenceDeviceUseDeviceState(t, ctx, stores) != devices {
		t.Fatal("remembered cookie bypassed original password authority")
	}
	var afterLogout func()
	if p.afterSession != nil {
		afterLogout = p.afterSession(t, ctx, fixture.configuration, features, client, base, result)
	}
	requireReferenceDeviceHTTPSLogout(t, ctx, client, base, origin, result)
	if afterLogout != nil {
		afterLogout()
	}
	p.completed = true
}
