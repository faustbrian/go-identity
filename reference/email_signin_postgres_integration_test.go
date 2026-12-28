//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// Registration, verification, original browsers, delivered challenges and
// sessions all come from the public graph; no domain state is seeded here.
func TestReferencePostgresEmailOTPSigninHTTPS(t *testing.T) {
	for _, mode := range []string{"browser", "persistent", "unknown", "enrolled", "missing", "changed"} {
		t.Run(mode, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, emailSignin: mode, completionCommitFault: mode == "unknown", mfaEnrollment: mode == "enrolled"}, mode == "enrolled")
		})
	}
}

func TestReferencePostgresEmailPossessionSessionRefreshHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, emailSignin: "persistent", emailOTPSessionRefresh: true, magicLinkSessionRefresh: true,
	}, false, true)
}

// Change the actual generation after native signin's preliminary read, during
// its bounded policy callback. Source discovery is the first policy visit;
// consuming admission is the second. Neither callback supplies factor proof.
type otpSigninFactorChangePolicy struct {
	pool   *database.Pool
	visits atomic.Int32
}

func (p *otpSigninFactorChangePolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if c.Request.Action == "identity.otp.signin" && c.Request.Resource.Type == "identity.user" && p.visits.Add(1) == 2 {
		if _, err := p.pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id=$1 AND user_id=$2`, string(c.Request.Tenant), string(c.Request.Resource.ID)); err != nil {
			return authorization.Decision{}, err
		}
	}
	return (referenceRegistrationPolicy{}).Decide(ctx, c)
}

func proveReferenceEmailOTPSignin(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, messages <-chan string, mode string, localization *referenceEmailOTPSigninLocalizationFixture) {
	t.Helper()
	invoke := func(method, path string, body any, cookies []*http.Cookie, key, requestOrigin string) (*http.Response, []byte) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal("OTP request serialization")
		}
		r, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", requestOrigin)
		if localization != nil {
			localization.decorate(r, path)
		}
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		for _, c := range cookies {
			r.AddCookie(c)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal("OTP consumer request failed")
		}
		payload, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if err != nil || closeErr != nil || len(payload) > 16384 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("unbounded/cacheable OTP response")
		}
		return response, payload
	}
	issue := func() (sessionhttp.PreAuthResponse, []*http.Cookie) {
		r, payload := invoke(http.MethodPost, "/v1/session/preauth-issue", map[string]bool{"remember": mode == "persistent"}, nil, "", origin)
		var flow sessionhttp.PreAuthResponse
		if r.StatusCode != http.StatusOK || json.Unmarshal(payload, &flow) != nil || !flow.Issued || len(r.Cookies()) != 2 {
			t.Fatal("original email OTP browser not issued", r.StatusCode)
		}
		return flow, r.Cookies()
	}
	flow, browser := issue()
	sendBody := map[string]any{"flowID": flow.FlowID, "email": "registered@example.invalid"}
	r, payload := invoke(http.MethodPost, "/v1/otp/send", sendBody, browser, "consumer-email-otp-send", origin)
	var sent otphttp.SendResponse
	if r.StatusCode != http.StatusAccepted || json.Unmarshal(payload, &sent) != nil || !sent.Accepted || sent.CommitOutcome != "committed" || sent.CommandID == "" || len(r.Cookies()) != 0 || bytes.Contains(payload, []byte("registered@example.invalid")) {
		t.Fatal("enumeration-safe OTP Send failed", r.StatusCode)
	}
	facts := func() [4]int {
		t.Helper()
		var out [4]int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT used_attempts,failed_attempts,(SELECT count(*) FROM session_store.session_issuances),(SELECT count(*) FROM otp_store.challenges WHERE state='finalized') FROM otp_store.challenges WHERE challenge_id=$1`, string(sent.CommandID)).Scan(&out[0], &out[1], &out[2], &out[3]); err != nil {
			t.Fatal("OTP durable effects unavailable", err)
		}
		return out
	}
	initial := facts()
	r, payload = invoke(http.MethodPost, "/v1/otp/send", sendBody, browser, "consumer-email-otp-send", origin)
	var replay otphttp.SendResponse
	if r.StatusCode != http.StatusAccepted || json.Unmarshal(payload, &replay) != nil || replay != sent || facts() != initial {
		t.Fatal("original OTP Send retry changed challenge or session")
	}
	if mode == "browser" {
		// A fresh send inside the resend interval is a definite 429 with the
		// remaining wait, on the call and on its same-key retry, and sends
		// no second challenge.
		challenges := func() int {
			t.Helper()
			var n int
			if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM otp_store.challenges`).Scan(&n); err != nil {
				t.Fatal("OTP challenges unavailable", err)
			}
			return n
		}
		before := challenges()
		for range 2 {
			r, payload = invoke(http.MethodPost, "/v1/otp/send", sendBody, browser, "consumer-email-otp-resend", origin)
			var limited otphttp.SendResponse
			retry, err := strconv.Atoi(r.Header.Get("Retry-After"))
			if r.StatusCode != http.StatusTooManyRequests || json.Unmarshal(payload, &limited) != nil || limited.Accepted || limited.Error != "rate_limited" || limited.CommitOutcome != "not_committed" || err != nil || retry < 1 || retry > 60 || challenges() != before || facts() != initial {
				t.Fatal("resend inside the interval not a definite 429 with Retry-After", r.StatusCode, r.Header.Get("Retry-After"), string(payload))
			}
		}
		// The composed owner exposes the committed-replay probe: once new
		// keys spend the destination budget, the same-key replay still
		// returns its stored receipt. Start from fresh test-owned budget so
		// earlier graph deliveries cannot spend the shared IP bucket.
		if _, err := f.pool.Raw().Exec(ctx, `DELETE FROM public.rate_limit_states`); err != nil {
			t.Fatal("reset test-owned delivery budget", err)
		}
		for i := range 6 {
			r, _ = invoke(http.MethodPost, "/v1/otp/send", sendBody, browser, "consumer-email-otp-spend-"+strconv.Itoa(i), origin)
			if r.StatusCode != http.StatusTooManyRequests || challenges() != before {
				t.Fatal("a new send inside the interval was not refused", i, r.StatusCode)
			}
		}
		r, payload = invoke(http.MethodPost, "/v1/otp/send", sendBody, browser, "consumer-email-otp-send", origin)
		var stored otphttp.SendResponse
		if r.StatusCode != http.StatusAccepted || json.Unmarshal(payload, &stored) != nil || stored != sent || challenges() != before || facts() != initial {
			t.Fatal("a committed same-key replay paid the spent destination budget", r.StatusCode, string(payload))
		}
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal("OTP encrypted delivery failed", err)
	}
	var code string
	select {
	case code = <-messages:
	case <-ctx.Done():
		t.Fatal("actual OTP sender never received code")
	}
	if len(code) != 6 || strings.Trim(code, "0123456789") != "" {
		t.Fatal("selected code profile not delivered")
	}
	body := map[string]any{"flowID": flow.FlowID, "sendCommandID": sent.CommandID, "code": code}
	if mode == "check" {
		proveReferenceEmailOTPCheckHTTPS(t, ctx, f, client, base, origin, flow, browser, sent, code, facts, initial, invoke, body)
		return
	}
	if mode == "missing" {
		if _, err := f.pool.Raw().Exec(ctx, `DELETE FROM identity_mfa.factor_authorities f USING identity.identifiers i WHERE f.tenant_id=i.tenant_id AND f.user_id=i.user_id AND i.tenant_id=$1 AND i.canonical_value='registered@example.invalid'`, otpTenant); err != nil {
			t.Fatal("factor authority withdrawal failed", err)
		}
	}
	if mode == "enrolled" || mode == "missing" || mode == "changed" {
		// Even the correct code is refused for a recipient whose factor state
		// forbids single-factor signin, and the refusal is charged and answered
		// exactly like a wrong code, so it reveals nothing about MFA state.
		r, payload = invoke(http.MethodPost, "/v1/otp/signin", body, browser, "", origin)
		if r.StatusCode != http.StatusForbidden || len(r.Cookies()) != 0 || r.Header.Get("X-CSRF-Token") != "" || facts() != [4]int{initial[0] + 1, initial[1] + 1, initial[2], initial[3]} ||
			referenceOTPSigninDenialShape(t, payload, sent.CommandID) != referenceOTPSigninWrongCodeShape {
			t.Fatal("email OTP factor refusal was not charged and answered like a wrong code", mode, r.StatusCode, string(payload))
		}
		proveReferenceOTPSigninDeniedRecovery(t, invoke, flow, browser, origin, payload, sent.CommandID, facts)
		return
	}
	_, foreignBrowser := issue()
	for _, denial := range []struct {
		method, origin string
		browser        []*http.Cookie
	}{{http.MethodGet, origin, browser}, {http.MethodPost, "https://foreign.example", browser}, {http.MethodPost, origin, foreignBrowser}} {
		r, _ = invoke(denial.method, "/v1/otp/signin", body, denial.browser, "", denial.origin)
		if r.StatusCode == http.StatusOK || len(r.Cookies()) != 0 || r.Header.Get("X-CSRF-Token") != "" || facts() != initial {
			t.Fatal("foreign/scanner OTP attempt mutated protected state", r.StatusCode)
		}
	}
	if p := f.methodLastLogin; p != nil {
		var user string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT user_id FROM identity.identifiers WHERE tenant_id=$1 AND kind='email' AND canonical_value='registered@example.invalid'`, otpTenant).Scan(&user); err != nil {
			t.Fatal("registered user unavailable", err)
		}
		p.start(t, ctx, f, user)
	}
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	r, payload = invoke(http.MethodPost, "/v1/otp/signin", map[string]any{"flowID": flow.FlowID, "sendCommandID": sent.CommandID, "code": wrong}, browser, "", origin)
	afterWrong := facts()
	if r.StatusCode != http.StatusForbidden || len(r.Cookies()) != 0 || r.Header.Get("X-CSRF-Token") != "" || afterWrong != [4]int{initial[0] + 1, initial[1] + 1, initial[2], initial[3]} ||
		localization == nil && referenceOTPSigninDenialShape(t, payload, sent.CommandID) != referenceOTPSigninWrongCodeShape {
		t.Fatal("wrong OTP was not counted exactly once as the generic denial", r.StatusCode, string(payload))
	}
	proveReferenceOTPSigninDeniedRecovery(t, invoke, flow, browser, origin, payload, sent.CommandID, facts)
	if localization != nil {
		localization.assertWrongCode(t, r, payload, sent.CommandID)
	}
	if p := f.methodLastLogin; p != nil {
		p.unchanged(t, ctx, f)
	}
	if f.completionFault != nil {
		f.completionFault.armed.Store(true)
	}
	r, payload = invoke(http.MethodPost, "/v1/otp/signin", body, browser, "", origin)
	var signed otphttp.SigninResponse
	if json.Unmarshal(payload, &signed) != nil || signed.Recovery == nil {
		t.Fatal("OTP completion lost original recovery correlation", r.StatusCode)
	}
	if mode == "unknown" {
		if r.StatusCode != http.StatusAccepted || signed.Error != "unknown" || signed.CommandID == "" || signed.CommitOutcome != "unknown" || signed.SignedIn || signed.SessionID != "" || len(r.Cookies()) != 0 || r.Header.Get("X-CSRF-Token") != "" || !f.completionFault.hit.Load() {
			t.Fatal("ambiguous OTP commit exposed credentials or hid commitment", r.StatusCode)
		}
	} else {
		if r.StatusCode != http.StatusOK || !signed.SignedIn || signed.CommitOutcome != "committed" || signed.SessionID == "" || len(r.Cookies()) != 1 || r.Header.Get("X-CSRF-Token") == "" {
			t.Fatal("OTP did not issue the committed session", r.StatusCode)
		}
		cookie := r.Cookies()[0]
		if cookie.Name != "__Host-session" || !cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" || cookie.Domain != "" || (cookie.MaxAge > 0) != (mode == "persistent") || cookie.Expires.IsZero() != (mode != "persistent") || bytes.Contains(payload, []byte(cookie.Value)) || bytes.Contains(payload, []byte(code)) || bytes.Contains(payload, []byte(r.Header.Get("X-CSRF-Token"))) {
			t.Fatal("OTP lost remember policy or exposed credential material")
		}
		if localization != nil {
			localization.assertFreshSuccess(t, r, payload)
		}
	}
	committed := facts()
	if committed != [4]int{initial[0] + 2, initial[1] + 1, initial[2] + 1, initial[3] + 1} {
		t.Fatal("OTP use and session issuance did not commit exactly once")
	}
	if p := f.methodLastLogin; p != nil {
		p.recorded(t, ctx, f)
	}
	for range 2 {
		recoveryResponse, recoveryPayload := invoke(http.MethodPost, "/v1/otp/signin/recover", map[string]any{"flowID": flow.FlowID, "recovery": signed.Recovery}, browser, "", origin)
		var history otphttp.SigninResponse
		if recoveryResponse.StatusCode != http.StatusOK || json.Unmarshal(recoveryPayload, &history) != nil || history.CommitOutcome != "committed" || history.SignedIn || history.SessionID == "" || signed.SessionID != "" && history.SessionID != signed.SessionID || len(recoveryResponse.Cookies()) != 0 || recoveryResponse.Header.Get("X-CSRF-Token") != "" || facts() != committed {
			t.Fatal("code-free OTP recovery changed original outcome or redelivered custody", recoveryResponse.StatusCode)
		}
	}
	repeated, _ := invoke(http.MethodPost, "/v1/otp/signin", body, browser, "", origin)
	if repeated.StatusCode == http.StatusOK || len(repeated.Cookies()) != 0 || repeated.Header.Get("X-CSRF-Token") != "" || facts() != committed {
		t.Fatal("replayed OTP issued or charged another attempt")
	}
	if mode != "unknown" {
		if f.config.HTTPEmailOTPSessionRefresh {
			proveReferenceEmailOTPRefresh(t, ctx, features, client, base, origin, r.Cookies(), r.Header.Get("X-CSRF-Token"), signed.SessionID)
			return
		}
		proveRegistrationSessionLogout(t, ctx, client, base, origin, r.Cookies(), r.Header.Get("X-CSRF-Token"), signed.SessionID, f, features)
	}
}

func proveReferenceEmailOTPRefresh(t *testing.T, ctx context.Context, features reference.FeatureSet, client *http.Client, base, origin string, original []*http.Cookie, proof, sessionID string) {
	t.Helper()
	owner, err := features.Sessions()
	if err != nil || len(original) != 1 {
		t.Fatal("email OTP did not return one native session")
	}
	native := func(cookie *http.Cookie) session.Session {
		t.Helper()
		token, err := session.ParseToken(cookie.Value)
		if err != nil {
			t.Fatal("invalid original or replacement session cookie")
		}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal("invalid native OTP cookie credential")
		}
		read, err := owner.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
		if err != nil || !read.Authenticated {
			t.Fatal("native reader denied an expected active OTP session")
		}
		return read.Session
	}
	call := func(method, path, csrf string, cookies []*http.Cookie, body []byte, result any) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal("could not construct OTP refresh fixture request")
		}
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", origin)
			req.Header.Set("X-CSRF-Token", csrf)
		}
		for _, cookie := range cookies {
			req.AddCookie(cookie)
		}
		res, err := client.Do(req)
		if err != nil || res.TLS == nil || len(res.TLS.VerifiedChains) == 0 {
			t.Fatal("OTP refresh fixture lost verified HTTPS")
		}
		defer res.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(res.Body, 16385))
		if err != nil || len(raw) > 16384 || res.Header.Get("Cache-Control") != "no-store" || json.Unmarshal(raw, result) != nil {
			t.Fatal("OTP refresh response was not a bounded, safe native response")
		}
		for _, cookie := range res.Cookies() {
			if cookie.Value != "" && bytes.Contains(raw, []byte(cookie.Value)) {
				t.Fatal("OTP refresh response disclosed cookie custody outside Set-Cookie")
			}
		}
		return res
	}
	originalRecord := native(original[0])
	before, err := originalRecord.Bindings()
	otpBefore, otpErr := originalRecord.OTPAuthentication().Bindings()
	life, lifeErr := originalRecord.Lifetime(before.LastActivityAt)
	if err != nil || otpErr != nil || lifeErr != nil || before.SessionID != sessionID || before.Authentication.Kind != session.AuthenticationOTP ||
		otpBefore.IdentifierKind != identity.IdentifierEmail || before.Remember.Choice() != session.PersistentSession {
		t.Fatal("genuine OTP signin lost verified-email or persistent provenance")
	}
	var get sessionhttp.GetResponse
	r := call(http.MethodGet, "/v1/session/get", "", original, nil, &get)
	if r.StatusCode != http.StatusOK || !get.Authenticated || get.RefreshEligibleAt == nil || get.NeedsRefresh {
		t.Fatal("fresh OTP session lacked its original native refresh deadline")
	}
	body, _ := json.Marshal(map[string]uint64{"expectedVersion": before.Version})
	var refresh sessionhttp.RefreshResponse
	r = call(http.MethodPost, "/v1/session/refresh", proof, original, body, &refresh)
	if r.StatusCode != http.StatusConflict || refresh.Error != "refresh_deferred" || len(r.Cookies()) != 0 {
		t.Fatal("early OTP refresh changed custody or bypassed native eligibility", r.StatusCode, refresh.Error)
	}
	timer := time.NewTimer(time.Until(*get.RefreshEligibleAt) + 50*time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal("native OTP refresh deadline exceeded the fixture budget")
	}
	refresh = sessionhttp.RefreshResponse{}
	r = call(http.MethodPost, "/v1/session/refresh", proof, original, body, &refresh)
	if r.StatusCode != http.StatusOK || refresh.CommitOutcome != "committed" || refresh.Version != before.Version+1 ||
		refresh.CommandID == "" || len(r.Cookies()) != 2 {
		t.Fatal("eligible OTP refresh did not commit one successor", r.StatusCode, refresh.Error, refresh.CommitOutcome)
	}
	var cookie, csrf *http.Cookie
	for _, current := range r.Cookies() {
		switch current.Name {
		case original[0].Name:
			cookie = current
		case "__Host-identity_refresh_csrf":
			csrf = current
		}
		if !current.Secure || current.Domain != "" || current.Path != "/" ||
			current.MaxAge <= 0 || current.MaxAge > original[0].MaxAge || current.Expires.After(life.AbsoluteExpiresAt) {
			t.Fatal("OTP rotation lost persistent cookie bounds")
		}
	}
	if cookie == nil || csrf == nil || !cookie.HttpOnly || csrf.HttpOnly || cookie.Value == original[0].Value || csrf.Value == proof {
		t.Fatal("OTP rotation did not replace both forms of custody")
	}
	nextRecord := native(cookie)
	after, err := nextRecord.Bindings()
	otpAfter, otpErr := nextRecord.OTPAuthentication().Bindings()
	afterLife, lifeErr := nextRecord.Lifetime(after.LastActivityAt)
	if err != nil || otpErr != nil || lifeErr != nil || otpBefore != otpAfter || after.Authentication != before.Authentication ||
		after.Remember != before.Remember || !afterLife.AbsoluteExpiresAt.Equal(life.AbsoluteExpiresAt) ||
		after.SessionID != before.SessionID || after.FamilyID != before.FamilyID {
		t.Fatal("OTP refresh renewed lifetime or substituted provenance")
	}
	get = sessionhttp.GetResponse{}
	call(http.MethodGet, "/v1/session/get", "", original, nil, &get)
	if get.Authenticated {
		t.Fatal("the retired OTP cookie still authenticated")
	}
	replacement := []*http.Cookie{cookie, csrf}
	refresh = sessionhttp.RefreshResponse{}
	body, _ = json.Marshal(map[string]uint64{"expectedVersion": after.Version})
	r = call(http.MethodPost, "/v1/session/refresh", proof, replacement, body, &refresh)
	if r.StatusCode != http.StatusForbidden || len(r.Cookies()) != 0 {
		t.Fatal("the old OTP synchronizer had authority over the successor")
	}
	var logout sessionhttp.SignOutResponse
	r = call(http.MethodPost, "/v1/session/signout", csrf.Value, replacement, []byte("{}"), &logout)
	if r.StatusCode != http.StatusOK || !logout.SignedOut || logout.CommitOutcome != "committed" {
		t.Fatal("replacement OTP cookie and synchronizer could not sign out")
	}
}

// referenceOTPSigninWrongCodeShape is the generic signin denial with its
// per-request identities removed: the attempt command ID and the recovery's
// attempt ID and fingerprint. Every refused attempt must match it exactly.
const referenceOTPSigninWrongCodeShape = `{"commitOutcome":"not_committed","error":"denied","recovery":{"attempt":{"fingerprintKeyVersion":7},"digestKeyVersion":4,"expectedVersion":1},"signedIn":false}`

func referenceOTPSigninDenialShape(t *testing.T, payload []byte, send identity.CommandID) string {
	t.Helper()
	var wire map[string]any
	if json.Unmarshal(payload, &wire) != nil {
		t.Fatal("signin denial is not JSON", string(payload))
	}
	command, _ := wire["commandID"].(string)
	recovery, _ := wire["recovery"].(map[string]any)
	attempt, _ := recovery["attempt"].(map[string]any)
	if command == "" || recovery == nil || attempt == nil || recovery["sendCommandID"] != string(send) || attempt["commandID"] != command || attempt["tenantID"] != string(otpTenant) {
		t.Fatal("signin denial lost its own recovery correlation", string(payload))
	}
	for _, id := range []string{"attemptID", "fingerprint"} {
		if value, _ := attempt[id].(string); value == "" {
			t.Fatal("signin denial lost its recovery attempt identity", id)
		}
	}
	if scope, _ := recovery["scopeDigest"].([]any); len(scope) != 32 {
		t.Fatal("signin denial lost its recovery scope")
	}
	delete(wire, "commandID")
	delete(recovery, "sendCommandID")
	delete(recovery, "scopeDigest")
	for _, id := range []string{"commandID", "tenantID", "attemptID", "fingerprint"} {
		delete(attempt, id)
	}
	normalized, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	return string(normalized)
}

// Recovering a definite denial answers the same typed 403 as the original,
// whether the code was wrong or the recipient's factor state was refused, and
// charges nothing.
func proveReferenceOTPSigninDeniedRecovery(t *testing.T, invoke func(method, path string, body any, cookies []*http.Cookie, key, requestOrigin string) (*http.Response, []byte), flow sessionhttp.PreAuthResponse, browser []*http.Cookie, origin string, denied []byte, send identity.CommandID, facts func() [4]int) {
	t.Helper()
	var original otphttp.SigninResponse
	if json.Unmarshal(denied, &original) != nil || original.Recovery == nil {
		t.Fatal("denial carried no recovery")
	}
	before := facts()
	r, payload := invoke(http.MethodPost, "/v1/otp/signin/recover", map[string]any{"flowID": flow.FlowID, "recovery": original.Recovery}, browser, "", origin)
	if r.StatusCode != http.StatusForbidden || len(r.Cookies()) != 0 || r.Header.Get("X-CSRF-Token") != "" || facts() != before ||
		referenceOTPSigninDenialShape(t, payload, send) != referenceOTPSigninWrongCodeShape {
		t.Fatal("a recovered denial did not answer the original's typed 403", r.StatusCode, string(payload))
	}
}
