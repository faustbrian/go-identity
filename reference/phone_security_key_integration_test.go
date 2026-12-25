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
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	proofauth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

// Verified-phone password sign-in (native comparison, HTTPS ceremony) offers
// a security key to an account whose only factor is a confirmed key, and the
// key completes the login. A
// continuation begun before a factor generation bump cannot complete, and an
// account with no usable factor is answered exactly like a wrong password.
func TestReferencePhonePasswordSecurityKeyHTTPS(t *testing.T) {
	p := &referenceSecurityKeyAssertionFixture{phone: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, phoneEnrollment: true, phonePassword: true, phoneTOTP: true, mfaEnrollment: true,
		securityKeys: true, securityKeyAssertion: p}, true)
	if !p.proven {
		t.Fatal("phone security-key journey was not reached")
	}
}

// referenceSecurityKeyInvoke posts one JSON browser request and returns
// its decoded object.
func referenceSecurityKeyInvoke(t *testing.T, ctx context.Context, client *http.Client, base, origin string) func(string, any, string, []*http.Cookie) (*http.Response, map[string]json.RawMessage) {
	return func(path string, body any, key string, cookies []*http.Cookie) (*http.Response, map[string]json.RawMessage) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal("phone security-key transport", err)
		}
		data, err := io.ReadAll(io.LimitReader(response.Body, 300001))
		closed := response.Body.Close()
		if err != nil || closed != nil || len(data) > 300000 || response.Header.Get("Cache-Control") != "no-store" || bytes.Contains(data, []byte("+12025550123")) {
			t.Fatal("phone security-key response bounds, cache or redaction")
		}
		var out map[string]json.RawMessage
		if json.Unmarshal(data, &out) != nil {
			t.Fatal("phone security-key response malformed", path, response.StatusCode)
		}
		return response, out
	}
}

// referenceSecurityKeyStarted is one password sign-in attempt and its
// response.
type referenceSecurityKeyStarted struct {
	flow, challenge, token string
	cookies                []*http.Cookie
	response               *http.Response
	out                    map[string]json.RawMessage
}

// The phone HTTP route delivers no MFA continuation yet, so the phone
// comparison runs on the native owner with the browser's own flow and
// device cookies; the security-key ceremony then runs over HTTPS. A native
// result is projected onto the HTTP fields the shared proof compares.
func (p *referenceSecurityKeyAssertionFixture) provePhone(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, client *http.Client, base, origin, callback string, device session.BrowserDeviceConfig, actor identity.ActorID, user identity.UserID, readSession func([]*http.Cookie) bool) {
	t.Helper()
	invoke := referenceSecurityKeyInvoke(t, ctx, client, base, origin)
	primary, err := features.PhoneSignin()
	if err != nil {
		t.Fatal(err)
	}
	codec, err := session.NewBrowserDeviceCodec(device)
	if err != nil {
		t.Fatal(err)
	}
	signin := func(secret string) referenceSecurityKeyStarted {
		t.Helper()
		response, out := invoke("/v1/session/preauth-issue", map[string]any{"method": "phone-password", "identifier": "+12025550123", "remember": false}, "", nil)
		var flow string
		if response.StatusCode != http.StatusOK || json.Unmarshal(out["flowID"], &flow) != nil || flow == "" {
			t.Fatal("phone flow unavailable", response.StatusCode)
		}
		cookies := response.Cookies()
		var flowCookie, deviceCookie string
		for _, cookie := range cookies {
			if cookie.Name == "__Host-identity_flow" {
				flowCookie = cookie.Value
			} else {
				deviceCookie = cookie.Value
			}
		}
		browser, err := codec.Resolve(ctx, time.Now(), otpTenant, origin, deviceCookie)
		if err != nil || flowCookie == "" {
			t.Fatal("phone browser cookies unavailable", err)
		}
		id, err := identity.ParsePreAuthTransactionID(flow)
		if err != nil {
			t.Fatal(err)
		}
		candidate, err := primitive.NewSecret([]byte(secret))
		if err != nil {
			t.Fatal(err)
		}
		defer candidate.Destroy()
		remember, err := session.ResolveRememberPolicy(session.BrowserSession, f.config.HTTPPreAuth.Lifetime)
		if err != nil {
			t.Fatal(err)
		}
		correlation, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		caller := authorization.DecisionContext{PolicyRevision: 9, CorrelationID: string(correlation), Request: authorization.Request{Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(actor)}, Action: "identity.phone.password-signin", Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.phone.password-signin"}}}
		result, err := primary.Signin(ctx, password.SigninRequest{TenantID: otpTenant, PreAuthID: id, Cookie: auth.NewBearerCredential(flowCookie), Identifier: "+12025550123", Password: candidate, Remember: remember, Origin: origin, CallbackURL: callback, Network: "127.0.0.1", Device: browser.DeviceID(), Caller: caller})
		s := referenceSecurityKeyStarted{flow: flow, cookies: cookies, out: map[string]json.RawMessage{}}
		projected := func(name string, value any) {
			wire, _ := json.Marshal(value)
			s.out[name] = wire
		}
		projected("signedIn", result.SessionID != "")
		projected("commitOutcome", result.Issuance.CommitOutcome)
		if err != nil {
			projected("error", err.Error())
		}
		s.response = &http.Response{StatusCode: http.StatusForbidden}
		if err == nil && result.State == proofauth.SignInStateChallengeRequired {
			s.response.StatusCode, s.challenge = http.StatusOK, string(result.Challenge.ID)
			projected("challengeRequired", true)
			if err := result.Challenge.Proof.Transfer(ctx, func(_ context.Context, wire []byte) error {
				s.token = string(wire)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}
		return s
	}
	proveReferenceSecurityKeyPasswordLogin(t, ctx, f, invoke, origin, callback, user, readSession, signin)
	// The shared journey signs this account in again by email afterwards:
	// return it to known-empty factor authority.
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1,active_factors=0 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)); err != nil {
		t.Fatal(err)
	}
	p.proven = true
}

// proveReferenceSecurityKeyPasswordLogin proves a password-first owner's
// security-key login for an account whose only factor is a confirmed key:
// the key completes the login, a continuation begun before a factor
// generation bump cannot complete, and with no usable factor the correct
// password is answered exactly like a wrong one.
func proveReferenceSecurityKeyPasswordLogin(t *testing.T, ctx context.Context, f liveStores, invoke func(string, any, string, []*http.Cookie) (*http.Response, map[string]json.RawMessage), origin, callback string, user identity.UserID, readSession func([]*http.Cookie) bool, signin func(string) referenceSecurityKeyStarted) {
	t.Helper()
	host, _ := url.Parse(origin)
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	credential := seedReferenceConfirmedSecurityKeyWith(t, ctx, f, user, host.Hostname(), origin, referenceSecurityKeyCOSE(signer))
	counter := uint32(1)
	// login runs options and verify on a started phone challenge and returns
	// the verify response.
	login := func(s referenceSecurityKeyStarted, key string, beforeVerify func()) (*http.Response, map[string]json.RawMessage) {
		t.Helper()
		if s.response.StatusCode != http.StatusOK || string(s.out["challengeRequired"]) != "true" || string(s.out["signedIn"]) != "false" || s.token == "" || s.challenge == "" {
			t.Fatal("password sign-in of a security-key-only account did not offer the key", s.response.StatusCode, string(s.out["error"]))
		}
		request := map[string]any{"preAuthID": s.flow, "continuationID": s.challenge, "token": s.token, "callbackURL": callback}
		response, out := invoke("/v1/mfa/security-key-assert-options", request, key, s.cookies)
		var ceremony string
		var options struct {
			PublicKey struct {
				Challenge        string `json:"challenge"`
				AllowCredentials []struct {
					ID string `json:"id"`
				} `json:"allowCredentials"`
			} `json:"publicKey"`
		}
		if response.StatusCode != http.StatusOK || json.Unmarshal(out["commandID"], &ceremony) != nil || json.Unmarshal(out["options"], &options) != nil || len(options.PublicKey.AllowCredentials) != 1 || options.PublicKey.AllowCredentials[0].ID != base64.RawURLEncoding.EncodeToString(credential) {
			t.Fatal("continuation assertion options do not bind the account's key", response.StatusCode, string(out["error"]))
		}
		if beforeVerify != nil {
			beforeVerify()
		}
		command, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		counter++
		assertion := referenceSecurityKeyAssertion(t, signer, credential, referenceSecurityKeyHandle(user), options.PublicKey.Challenge, origin, host.Hostname(), counter)
		return invoke("/v1/mfa/security-key-assert-verify", map[string]any{"commandID": string(command), "preAuthID": s.flow, "continuationID": s.challenge, "token": s.token, "ceremonyID": ceremony, "credential": json.RawMessage(assertion), "callbackURL": callback}, "", s.cookies)
	}
	response, out := login(signin("synthetic-registration-password"), "reference-security-key-login-a", nil)
	if response.StatusCode != http.StatusOK || string(out["signedIn"]) != "true" || string(out["commitOutcome"]) != `"committed"` || len(response.Cookies()) == 0 || response.Header.Get("X-CSRF-Token") == "" {
		t.Fatal("the security key did not complete the login", response.StatusCode, string(out["error"]))
	}
	if !readSession(response.Cookies()) {
		t.Fatal("the security-key session did not read as authenticated")
	}
	var proof string
	var sessionID string
	if json.Unmarshal(out["sessionID"], &sessionID) != nil || f.pool.Raw().QueryRow(ctx, `SELECT record->'Authentication'->'Proof'->>'Purpose' FROM session_store.sessions WHERE tenant_id=$1 AND session_id=$2`, otpTenant, sessionID).Scan(&proof) != nil || proof != "identity.password.mfa-primary" {
		t.Fatal("the security-key session does not keep the password primary", proof)
	}
	// A browser flow no security-key owner began (the email password flow,
	// whose challenge offers no key) cannot serve this continuation.
	foreign, out := invoke("/v1/session/preauth-issue", map[string]any{"method": "password"}, "", nil)
	var foreignFlow string
	if foreign.StatusCode != http.StatusOK || json.Unmarshal(out["flowID"], &foreignFlow) != nil || foreignFlow == "" {
		t.Fatal("email password flow unavailable", foreign.StatusCode)
	}
	started := signin("synthetic-registration-password")
	if started.response.StatusCode != http.StatusOK || started.challenge == "" {
		t.Fatal("a second sign-in did not offer the key", started.response.StatusCode)
	}
	if response, out := invoke("/v1/mfa/security-key-assert-options", map[string]any{"preAuthID": foreignFlow, "continuationID": started.challenge, "token": started.token, "callbackURL": callback}, "reference-security-key-login-foreign", foreign.Cookies()); response.StatusCode != http.StatusForbidden || len(out["options"]) != 0 {
		t.Fatal("a continuation was served under a flow no security-key owner began", response.StatusCode)
	}
	// A continuation begun before a factor generation bump cannot complete.
	response, out = login(signin("synthetic-registration-password"), "reference-security-key-login-b", func() {
		if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)); err != nil {
			t.Fatal(err)
		}
	})
	if response.StatusCode == http.StatusOK || string(out["signedIn"]) == "true" || len(response.Cookies()) != 0 {
		t.Fatal("a continuation begun before a factor generation bump completed", response.StatusCode)
	}
	// A key confirmed before the bump still counts: a fresh login completes.
	if response, out := login(signin("synthetic-registration-password"), "reference-security-key-login-c", nil); response.StatusCode != http.StatusOK || string(out["signedIn"]) != "true" {
		t.Fatal("a fresh login after the bump did not complete", response.StatusCode, string(out["error"]))
	}
	// With the key gone and the account still requiring MFA, the correct
	// password is answered exactly like a wrong one: nothing tells them apart.
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.security_key_factors SET authority_before=(SELECT version FROM identity_mfa.factor_authorities WHERE tenant_id=$1 AND user_id=$2) WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)); err != nil {
		t.Fatal(err)
	}
	wrong := signin("synthetic-wrong-password")
	right := signin("synthetic-registration-password")
	if wrong.response.StatusCode != http.StatusForbidden || right.response.StatusCode != wrong.response.StatusCode || string(right.out["error"]) != string(wrong.out["error"]) ||
		string(right.out["challengeRequired"]) != string(wrong.out["challengeRequired"]) || string(right.out["commitOutcome"]) != string(wrong.out["commitOutcome"]) || string(right.out["signedIn"]) != "false" || right.token != "" || len(right.response.Cookies()) != 0 {
		t.Fatal("an account with no usable factor is told apart from a wrong password", right.response.StatusCode, wrong.response.StatusCode, string(right.out["error"]), string(wrong.out["error"]))
	}
}

// Username/password sign-in offers a security key under the same fences.
func TestReferenceUsernamePasswordSecurityKeyHTTPS(t *testing.T) {
	p := &referenceSecurityKeyAssertionFixture{username: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, username: true, usernameTOTP: true, securityKeys: true, securityKeyAssertion: p})
	if !p.proven {
		t.Fatal("username security-key journey was not reached")
	}
}

func (p *referenceSecurityKeyAssertionFixture) proveUsername(t *testing.T, ctx context.Context, f liveStores, workers reference.WorkerSet, messages <-chan string, client *http.Client, base, origin, callback string) {
	t.Helper()
	readSession := func(cookies []*http.Cookie) bool {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/session/get", nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("session read", err)
		}
		payload, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		closed := response.Body.Close()
		var current struct {
			Authenticated bool `json:"authenticated"`
		}
		if err != nil || closed != nil || json.Unmarshal(payload, &current) != nil {
			t.Fatal("session read response shape")
		}
		return current.Authenticated
	}
	invoke := referenceSecurityKeyInvoke(t, ctx, client, base, origin)
	issue := func(method string) (string, []*http.Cookie) {
		t.Helper()
		response, out := invoke("/v1/session/preauth-issue", map[string]any{"method": method}, "", nil)
		var flow string
		if response.StatusCode != http.StatusOK || json.Unmarshal(out["flowID"], &flow) != nil || flow == "" {
			t.Fatal("username flow unavailable", method, response.StatusCode)
		}
		return flow, response.Cookies()
	}
	flow, cookies := issue("username-signup")
	response, out := invoke("/v1/username/signup", map[string]any{"flowID": flow, "email": "security-key-username@example.invalid", "username": "keyholder", "password": "synthetic-registration-password", "callbackURL": origin + "/confirm"}, "username-security-key-registration", cookies)
	if response.StatusCode != http.StatusOK || string(out["verificationRequired"]) != "true" {
		t.Fatal("username signup", response.StatusCode, string(out["error"]))
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal("username signup delivery", err)
	}
	var link string
	select {
	case link = <-messages:
	case <-ctx.Done():
		t.Fatal("username signup delivery absent")
	}
	parsed, err := url.Parse(link)
	if err != nil || parsed.Query().Get("token") == "" {
		t.Fatal("username signup proof absent")
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	if response, out := invoke("/v1/email/verification-confirm", map[string]string{"commandID": string(command), "token": parsed.Query().Get("token"), "callback": origin + "/confirm"}, "", nil); response.StatusCode != http.StatusOK || string(out["confirmed"]) != "true" {
		t.Fatal("username signup confirmation", response.StatusCode)
	}
	var user identity.UserID
	if err := f.pool.Raw().QueryRow(ctx, `SELECT user_id FROM identity.identifiers WHERE tenant_id=$1 AND kind='username'`, otpTenant).Scan(&user); err != nil {
		t.Fatal(err)
	}
	signin := func(password string) referenceSecurityKeyStarted {
		t.Helper()
		flow, cookies := issue("username")
		response, out := invoke("/v1/username/signin", map[string]any{"flowID": flow, "username": "keyholder", "password": password, "callbackURL": callback}, "", cookies)
		s := referenceSecurityKeyStarted{flow: flow, cookies: cookies, response: response, out: out, token: response.Header.Get("X-MFA-Token")}
		_ = json.Unmarshal(out["challengeID"], &s.challenge)
		return s
	}
	proveReferenceSecurityKeyPasswordLogin(t, ctx, f, invoke, origin, callback, user, readSession, signin)
	p.proven = true
}
