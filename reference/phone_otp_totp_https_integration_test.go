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
	otphttp "github.com/faustbrian/go-identity/http/otp"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresPhoneOTPTOTPHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, phoneEnrollment: true, phoneOTP: "browser", phoneOTPTOTP: true, mfaEnrollment: true}, true)
}

type referencePhoneOTPChallenge struct {
	flow    sessionhttp.PreAuthResponse
	browser []*http.Cookie
	signin  otphttp.SigninResponse
	token   string
}

// The user enrolled phone and TOTP through the real public workflows. The SMS
// code primary runs over HTTPS; the selected native owner completes TOTP.
// Nothing is seeded: each denial uses genuine foreign custody or one bounded,
// restored row change that the native readers must refuse.
func proveReferencePhoneOTPTOTPHTTPS(t *testing.T, ctx context.Context, f liveStores, config reference.StoreConfiguration, features reference.FeatureSet, workers reference.WorkerSet, messages <-chan string, client *http.Client, base, origin string, user identity.UserID, readSession func([]*http.Cookie) bool, factor mfa.FactorID, secret []byte) {
	t.Helper()
	call := func(path string, body any, cookies []*http.Cookie, key, csrf string) (*http.Response, []byte) {
		t.Helper()
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		if csrf != "" {
			r.Header.Set("X-CSRF-Token", csrf)
		}
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal("phone OTP TOTP HTTPS request", err)
		}
		wire, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		closed := response.Body.Close()
		if err != nil || closed != nil || len(wire) > 16384 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("phone OTP TOTP response bounds or cleanup")
		}
		return response, wire
	}
	sessions := func() int {
		t.Helper()
		var count int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM session_store.sessions WHERE user_id=$1`, string(user)).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	challenge := func(key string) referencePhoneOTPChallenge {
		t.Helper()
		// The SMS code profile spaces sends to one number by its 30-second
		// resend interval; the previous SMS proof or challenge just sent one.
		wait(ctx, t, 31*time.Second)
		r, wire := call("/v1/session/preauth-issue", map[string]any{"method": "phone-otp", "identifier": "+12025550123", "remember": false}, nil, "", "")
		var out referencePhoneOTPChallenge
		if r.StatusCode != 200 || json.Unmarshal(wire, &out.flow) != nil || !out.flow.Issued || len(r.Cookies()) != 2 {
			t.Fatal("phone OTP TOTP initiation failed", r.StatusCode)
		}
		out.browser = r.Cookies()
		r, wire = call("/v1/phone/send-signin", map[string]any{"flowID": out.flow.FlowID, "number": "+12025550123"}, out.browser, key, "")
		var sent otphttp.SendResponse
		if r.StatusCode != 202 || json.Unmarshal(wire, &sent) != nil || !sent.Accepted {
			t.Fatal("phone OTP TOTP send failed", r.StatusCode, string(wire))
		}
		if delivered, err := workers.ProcessDeliveryOne(ctx, 1); err != nil || !delivered.Claimed {
			t.Fatal("real SMS delivery failed", err)
		}
		var code string
		select {
		case code = <-messages:
		case <-ctx.Done():
			t.Fatal("phone OTP TOTP SMS not delivered")
		}
		before := sessions()
		r, wire = call("/v1/phone/signin", map[string]any{"flowID": out.flow.FlowID, "sendCommandID": sent.CommandID, "code": code}, out.browser, "", "")
		out.token = r.Header.Get("X-MFA-Token")
		if r.StatusCode != 200 || json.Unmarshal(wire, &out.signin) != nil || out.signin.SignedIn || !out.signin.ChallengeRequired || out.signin.ChallengeMethod != "totp" || out.signin.ChallengeID == "" || out.signin.CommitOutcome != "committed" || out.signin.Recovery == nil || out.token == "" || len(r.Cookies()) != 0 || r.Header.Get("X-CSRF-Token") != "" || sessions() != before || bytes.Contains(wire, []byte(out.token)) {
			t.Fatal("SMS code for a confirmed-TOTP user did not return a challenge-only result", r.StatusCode, out.signin.Error)
		}
		// The SMS-code primary consumed the original identity.phone.signin
		// browser atomically with the continuation, and issued no session.
		var state, purpose string
		preauth := pgx.Identifier{config.OTP.Store.PreAuth.Schema}.Sanitize()
		if err := f.pool.Raw().QueryRow(ctx, `SELECT f.state,j.purpose FROM `+preauth+`.preauth_transactions f JOIN identity.commands j ON j.command_id=f.command_id AND j.tenant_id=f.tenant_id WHERE f.tenant_id=$1 AND f.flow_id=$2`, otpTenant, out.flow.FlowID).Scan(&state, &purpose); err != nil || state != "consumed" || purpose != "identity.phone.signin" {
			t.Fatal("phone signin browser not consumed by its SMS-code primary", state, purpose, err)
		}
		return out
	}
	// The HTTP delivery budget (10 per IP and 5 per number per hour) is fixed;
	// the earlier single-factor SMS proof and enrollment already spent most of
	// it from this one test client. Empty the test-owned rate state, as if the
	// hour had passed, so this journey keeps its own two real SMS challenges.
	if _, err := f.pool.Raw().Exec(ctx, `DELETE FROM public.rate_limit_states`); err != nil {
		t.Fatal("reset the test-owned delivery budget", err)
	}
	a := challenge("phone-otp-totp-a")
	r, wire := call("/v1/phone/signin/recover", map[string]any{"flowID": a.flow.FlowID, "recovery": a.signin.Recovery}, a.browser, "", "")
	var history otphttp.SigninResponse
	if r.StatusCode != 200 || json.Unmarshal(wire, &history) != nil || !history.ChallengeRequired || history.ChallengeID != a.signin.ChallengeID || history.SignedIn || r.Header.Get("X-MFA-Token") != "" || len(r.Cookies()) != 0 {
		t.Fatal("phone signin history disclosed proof or credentials", r.StatusCode)
	}
	b := challenge("phone-otp-totp-b")
	// Account B: a second genuinely registered and signed-in user, whose own
	// browser starts a phone sign-in flow and then presents A's continuation.
	accountB := registerReferenceOrganizationHuman(t, ctx, client, base, origin, features, workers, messages, "phone-totp-other")
	r, wire = call("/v1/session/preauth-issue", map[string]any{"method": "phone-otp", "identifier": "+12025550124", "remember": false}, accountB.cookies, "", "")
	var accountBFlow sessionhttp.PreAuthResponse
	if r.StatusCode != 200 || json.Unmarshal(wire, &accountBFlow) != nil || !accountBFlow.Issued {
		t.Fatal("account B phone flow unavailable", r.StatusCode)
	}
	accountBBrowser := append(append([]*http.Cookie{}, r.Cookies()...), accountB.cookies...)
	accountBSessions := func() int {
		t.Helper()
		var count int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM session_store.sessions WHERE user_id=$1`, string(accountB.user)).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}

	if _, err := features.PhoneOTPTOTP(); err != nil {
		t.Fatal("selected phone OTP TOTP completion unavailable", err)
	}
	if _, err := features.PasswordTOTP(); err == nil {
		t.Fatal("phone OTP selection exposed unselected password TOTP")
	}
	callback := config.OTP.PreAuth.CallbackURL
	body := func(c referencePhoneOTPChallenge, at time.Time) map[string]any {
		command, _ := identity.NewCommandID()
		return map[string]any{"commandID": command, "preAuthID": c.flow.FlowID, "challengeID": c.signin.ChallengeID, "factorID": factor, "token": c.token, "code": passwordMFAFixtureCode(secret, at), "callbackURL": callback, "trustDevice": false}
	}
	verify := func(submitted map[string]any, cookies []*http.Cookie, requestOrigin string) (*http.Response, mfahttp.TOTPVerifyResponse) {
		t.Helper()
		data, err := json.Marshal(submitted)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/mfa/totp-verify", bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", requestOrigin)
		r.Header.Set("X-MFA-Variant", "phone-otp")
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal("phone OTP totp-verify request", err)
		}
		wire, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		closed := response.Body.Close()
		if err != nil || closed != nil || len(wire) > 16384 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("phone OTP totp-verify response bounds or cleanup")
		}
		var out mfahttp.TOTPVerifyResponse
		_ = json.Unmarshal(wire, &out)
		return response, out
	}
	attempts := func(c referencePhoneOTPChallenge) (remaining, uses int) {
		t.Helper()
		if err := f.pool.Raw().QueryRow(ctx, `SELECT c.attempts_remaining,p.uses FROM identity_mfa.continuations c JOIN public.capability_identity_one_use p ON p.tenant_id=c.tenant_id AND p.capability_id=c.continuation_id WHERE c.tenant_id=$1 AND c.continuation_id=$2`, otpTenant, string(c.signin.ChallengeID)).Scan(&remaining, &uses); err != nil {
			t.Fatal("phone OTP continuation state unavailable", err)
		}
		return
	}
	initialSessions := sessions()
	initialAttempts, initialUses := attempts(a)
	if initialAttempts != 3 || initialUses != 0 {
		t.Fatal("phone OTP continuation lacks its original unused budget", initialAttempts, initialUses)
	}
	deny := func(name string, submitted map[string]any, cookies []*http.Cookie, requestOrigin string) {
		t.Helper()
		r, out := verify(submitted, cookies, requestOrigin)
		if r.StatusCode == http.StatusOK || out.SignedIn || out.SessionID != "" || len(r.Cookies()) != 0 || r.Header.Get("X-CSRF-Token") != "" || sessions() != initialSessions {
			t.Fatal("phone OTP totp-verify admitted", name, r.StatusCode)
		}
	}
	// A password-intent browser is a genuine non-phone-signin original flow.
	r, wire = call("/v1/session/preauth-issue", map[string]any{"method": "password"}, nil, "", "")
	var other sessionhttp.PreAuthResponse
	if r.StatusCode != 200 || json.Unmarshal(wire, &other) != nil || !other.Issued {
		t.Fatal("password-intent browser unavailable", r.StatusCode)
	}
	otherBrowser := r.Cookies()
	now := func() time.Time { return time.Now().UTC().Add(30 * time.Second) }
	initialAccountBSessions := accountBSessions()
	for _, variant := range []string{"intent", "primary", "foreign-cookie", "foreign-flow", "cross-account", "origin"} {
		submitted, cookies, requestOrigin := body(a, now()), a.browser, origin
		switch variant {
		case "intent":
			submitted["preAuthID"], cookies = other.FlowID, otherBrowser
		case "primary":
			// B's child names another committed SMS-code primary.
			submitted["token"] = b.token
		case "foreign-cookie":
			cookies = b.browser
		case "foreign-flow":
			submitted["preAuthID"], cookies = b.flow.FlowID, b.browser
		case "cross-account":
			// Account B's own signed-in browser and flow with A's continuation.
			submitted["preAuthID"], cookies = accountBFlow.FlowID, accountBBrowser
		case "origin":
			requestOrigin = "https://foreign.example"
		}
		deny(variant, submitted, cookies, requestOrigin)
		if remaining, uses := attempts(a); remaining != initialAttempts || uses != initialUses || accountBSessions() != initialAccountBSessions {
			t.Fatal("rejected phone OTP binding charged the continuation or issued a session", variant)
		}
	}
	// The continuation row is never rewritten to another subject: that breaks
	// its foreign key. Account B's cross-account row above is the realistic
	// attack; native subject checks are proved in otp/postgres.
	wrongWire := ""
	for _, candidate := range []string{"000000", "000001", "000002", "000003", "000004"} {
		collision := false
		for _, offset := range []time.Duration{-30 * time.Second, 0, 30 * time.Second, 60 * time.Second} {
			collision = collision || passwordMFAFixtureCode(secret, time.Now().UTC().Add(offset)) == candidate
		}
		if !collision {
			wrongWire = candidate
			break
		}
	}
	if wrongWire == "" {
		t.Fatal("unable to select a nonmatching TOTP fixture")
	}
	wrong := body(a, now())
	wrong["code"] = wrongWire
	wrongResponse, wrongOut := verify(wrong, a.browser, origin)
	if wrongResponse.StatusCode == http.StatusOK || wrongOut.SignedIn || sessions() != initialSessions {
		t.Fatal("phone OTP totp-verify admitted a wrong code", wrongResponse.StatusCode)
	}
	if remaining, _ := attempts(a); remaining != initialAttempts-1 {
		t.Fatal("wrong TOTP was not charged exactly once", remaining, wrongResponse.StatusCode, wrongOut.Error, wrongOut.CommitOutcome)
	}

	accepted := body(a, now())
	r, signed := verify(accepted, a.browser, origin)
	csrf := r.Header.Get("X-CSRF-Token")
	cookies := r.Cookies()
	if r.StatusCode != http.StatusOK || !signed.SignedIn || signed.SessionID == "" || len(cookies) != 1 || csrf == "" || sessions() != initialSessions+1 {
		t.Fatal("phone SMS code plus TOTP did not issue a session over HTTPS", r.StatusCode)
	}
	if _, uses := attempts(a); uses != 1 {
		t.Fatal("phone OTP continuation child not consumed exactly once")
	}
	// The session keeps OTP authentication from the phone SMS-code primary
	// that returned this challenge, and its TOTP factor names that primary.
	var kind, identifierKind, primaryCommand, method, factorPrimary string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT s.record->'Authentication'->>'Kind',s.record->'OTP'->>'IdentifierKind',s.record->'OTP'->>'CommandID',s.record->'MFA'->>'Method',s.record->'MFA'->>'PrimaryCommandID' FROM session_store.sessions s WHERE s.tenant_id=$1 AND s.session_id=$2`, otpTenant, signed.SessionID).Scan(&kind, &identifierKind, &primaryCommand, &method, &factorPrimary); err != nil ||
		kind != strconv.Itoa(int(session.AuthenticationOTP)) || identifierKind != string(identity.IdentifierPhone) || primaryCommand != string(a.signin.CommandID) || method != "totp" || factorPrimary != primaryCommand {
		t.Fatal("phone OTP TOTP session lost its SMS-code and factor provenance", kind, identifierKind, primaryCommand, a.signin.CommandID, method, factorPrimary, err)
	}
	for name, replay := range map[string]map[string]any{"same-command": accepted, "new-command": body(a, now())} {
		r, out := verify(replay, a.browser, origin)
		if out.SignedIn || len(r.Cookies()) != 0 || r.Header.Get("X-CSRF-Token") != "" || sessions() != initialSessions+1 {
			t.Fatal("phone OTP TOTP continuation replay reissued", name, r.StatusCode)
		}
	}

	parsed, err := session.ParseToken(cookies[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, parsed)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	current, err := reader.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !current.Authenticated || !readSession(cookies) {
		t.Fatal("selected session reader did not admit the SMS-code plus TOTP session", err)
	}
	// A reader selecting only single-factor OTP sessions must not admit it.
	n := config.Session.Native
	e := n.Execution
	validation := n.Validation
	validation.Clock = e.Clock
	common := sessionpg.OTPAdmissionConfig{GlobalAuthorityID: e.Profile.GlobalAuthorityID, PolicyNamespace: e.Profile.PolicyNamespace, Audience: e.Profile.Audience}
	single, err := sessionpg.NewSelectedSessionService(f.pool, sessionpg.SelectedSessionServiceConfig{Repository: e.Repository, Admission: sessionpg.SelectedSessionAdmissionConfig{SingleFactor: sessionpg.SingleFactorSessionAdmissionConfig{OTP: &common}}, Validation: validation})
	if err != nil {
		t.Fatal("single-factor OTP reader", err)
	}
	if got, err := single.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential}); err == nil && got.Authenticated {
		t.Fatal("single-factor OTP reader admitted an SMS-code plus TOTP session")
	}
	if r, _ := call("/v1/session/signout", map[string]any{}, cookies, "", csrf); r.StatusCode != 200 || readSession(cookies) {
		t.Fatal("phone OTP TOTP session survived revocation", r.StatusCode)
	}
	if after, err := reader.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential}); err == nil && after.Authenticated {
		t.Fatal("revoked phone OTP TOTP session still authenticated")
	}
}

// The confirmed-TOTP index is CREATE INDEX CONCURRENTLY, which only the native
// runner applies; Reference readiness requires it before phone MFA signin.
func installReferencePhoneOTPTOTPNativeIndex(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet) {
	t.Helper()
	source, err := stores.PhoneOTPMFAIndexMigrationSource()
	if err != nil {
		t.Fatal("phone OTP TOTP index source", err)
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	namespace, err := backend.ForNamespace(reference.PhoneOTPMFAIndexMigrationNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, namespace)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply the phone OTP TOTP native index", err)
	}
}
