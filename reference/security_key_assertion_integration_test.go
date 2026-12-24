//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	webauthn "github.com/faustbrian/go-webauthn"
)

// A real password sign-in of an account with a confirmed security key ends
// in a continuation that allows security-key. Assertion options over HTTPS
// bind the key's credential and spend one continuation attempt; a same-key
// retry returns metadata only, and the last attempt is never spent.
func TestReferenceSecurityKeyAssertOptionsHTTPS(t *testing.T) {
	p := &referenceSecurityKeyAssertionFixture{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, securityKeys: true, securityKeyAssertion: p}, true)
	if !p.proven {
		t.Fatal("security-key assert-options journey was not reached")
	}
}

type referenceSecurityKeyAssertionFixture struct{ proven bool }

func configureReferenceSecurityKeyAssertion(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	configureReferencePasswordMFA(t, c, origin)
	c.PasswordSignin.MFA.AllowedMethods = []string{"security-key"}
	totp := c.PasswordSignin.TOTP
	c.PasswordSignin.TOTP = nil
	c.HTTPMFA.PasswordTOTPVerify, c.HTTPMFA.PasswordSecurityKeyOptions, c.HTTPMFA.PasswordSecurityKeyVerify = false, true, true
	host, err := url.Parse(origin)
	if err != nil {
		t.Fatal(err)
	}
	requestKeys, err := kernel.NewRequestKeyConfig("reference-security-key-assertion", [32]byte{194}, c.OTP.RequestKeys.Policy)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := webauthn.NewChallengeDigestKey(bytes.Repeat([]byte{195}, 32))
	if err != nil {
		t.Fatal(err)
	}
	c.SecurityKeys.Assertion = &reference.SecurityKeyAssertionConfiguration{Native: mfapg.SecurityKeyAssertionConfig{
		ConfigurationID: "reference-security-key-assertion-v1", PolicyID: "reference-security-key-assertion", PolicyVersion: c.PasswordSignin.Native.Coordinator.QueryPolicy.PolicyVersion,
		MaximumDuration: 3 * time.Second, Coordinator: c.PasswordSignin.Native.Coordinator, RequestKeys: requestKeys, IntentKey: [32]byte{196},
		Protocol: webauthn.Config{TenantID: otpTenant, RelyingParty: webauthn.RelyingParty{ID: host.Hostname(), Name: "Example", Origins: []string{origin}, Version: 1}, ChallengeKey: challenge, MaximumDuration: 3 * time.Second},
	}}
	c.SecurityKeys.Completion = &reference.SecurityKeyCompletionConfiguration{ConfigurationID: "reference-security-key-completion-v1", PolicyID: "reference-security-key-completion",
		ActiveEnvelopeKeyID: totp.ActiveEnvelopeKeyID, RiskKeys: totp.RiskKeys, MaximumDuration: 3 * time.Second}
}

func (p *referenceSecurityKeyAssertionFixture) prove(t *testing.T, ctx context.Context, f liveStores, config reference.StoreConfiguration, client *http.Client, base, origin string, user identity.UserID, readSession func([]*http.Cookie) bool) {
	t.Helper()
	host, _ := url.Parse(origin)
	invoke := func(path string, body any, key string, cookies []*http.Cookie) (*http.Response, []byte) {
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
			t.Fatal("assertion browser transport", err)
		}
		data, err := io.ReadAll(io.LimitReader(response.Body, 300001))
		closed := response.Body.Close()
		if err != nil || closed != nil || len(data) > 300000 || response.Header.Get("Cache-Control") != "no-store" || path == "/v1/mfa/security-key-assert-options" && response.Header.Get("Set-Cookie") != "" {
			t.Fatal("assertion response bounds, cache or cookie leak")
		}
		return response, data
	}
	signin := func() (sessionhttp.PreAuthResponse, []*http.Cookie, *http.Response, passwordhttp.SigninResponse) {
		t.Helper()
		response, data := invoke("/v1/session/preauth-issue", map[string]any{"method": "password"}, "", nil)
		var flow sessionhttp.PreAuthResponse
		if response.StatusCode != http.StatusOK || json.Unmarshal(data, &flow) != nil || !flow.Issued {
			t.Fatal("password flow unavailable", response.StatusCode)
		}
		cookies := response.Cookies()
		response, data = invoke("/v1/password/signin", map[string]any{"flowID": flow.FlowID, "identifier": "registered@example.invalid", "password": "synthetic-registration-password", "callbackURL": origin + "/reset"}, "", cookies)
		var primary passwordhttp.SigninResponse
		if json.Unmarshal(data, &primary) != nil {
			t.Fatal("password sign-in response malformed", response.StatusCode)
		}
		return flow, cookies, response, primary
	}
	continuations := func() int {
		var n int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_mfa.continuations WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// An account that needs MFA but holds no confirmed security key is never
	// offered security-key: the sign-in is refused before any continuation.
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1,active_factors=1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)); err != nil {
		t.Fatal(err)
	}
	if _, _, response, primary := signin(); primary.ChallengeRequired || primary.SignedIn || response.Header.Get("X-MFA-Token") != "" || continuations() != 0 {
		t.Fatal("an account without a security key was offered security-key", response.StatusCode)
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1,active_factors=0 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)); err != nil {
		t.Fatal(err)
	}
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	credential := seedReferenceConfirmedSecurityKeyWith(t, ctx, f, user, host.Hostname(), origin, referenceSecurityKeyCOSE(signer))
	flow, cookies, response, primary := signin()
	callback := origin + "/reset"
	if response.StatusCode != http.StatusOK || !primary.ChallengeRequired || primary.SignedIn || response.Header.Get("X-MFA-Token") == "" {
		t.Fatal("password sign-in did not require the security key", response.StatusCode, primary.Error)
	}
	token := response.Header.Get("X-MFA-Token")
	attempts := func() int64 {
		var n int64
		if err := f.pool.Raw().QueryRow(ctx, `SELECT attempts_remaining FROM identity_mfa.continuations WHERE tenant_id=$1 AND user_id=$2 AND continuation_id=$3`, otpTenant, string(user), primary.ChallengeID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := attempts()
	request := map[string]any{"preAuthID": flow.FlowID, "continuationID": primary.ChallengeID, "token": token, "callbackURL": callback}
	options := func(key string) (int, map[string]json.RawMessage) {
		response, data := invoke("/v1/mfa/security-key-assert-options", request, key, cookies)
		var out map[string]json.RawMessage
		if json.Unmarshal(data, &out) != nil {
			t.Fatal("assert-options response malformed", response.StatusCode)
		}
		return response.StatusCode, out
	}
	status, fresh := options("reference-security-key-assert-a")
	if status != http.StatusOK || string(fresh["commitOutcome"]) != `"committed"` || string(fresh["replayed"]) != "false" || len(fresh["options"]) == 0 {
		t.Fatal("fresh assertion options not delivered", status, string(fresh["error"]))
	}
	var requested struct {
		PublicKey struct {
			Challenge        string `json:"challenge"`
			RPID             string `json:"rpId"`
			AllowCredentials []struct {
				ID string `json:"id"`
			} `json:"allowCredentials"`
		} `json:"publicKey"`
	}
	if json.Unmarshal(fresh["options"], &requested) != nil || requested.PublicKey.Challenge == "" || requested.PublicKey.RPID != host.Hostname() || len(requested.PublicKey.AllowCredentials) != 1 || requested.PublicKey.AllowCredentials[0].ID != base64.RawURLEncoding.EncodeToString(credential) {
		t.Fatal("assertion options do not bind the account's confirmed key")
	}
	if attempts() != before-1 {
		t.Fatal("assertion options did not spend exactly one continuation attempt", before, attempts())
	}
	status, replay := options("reference-security-key-assert-a")
	if status != http.StatusOK || string(replay["replayed"]) != "true" || len(replay["options"]) != 0 || string(replay["commandID"]) != string(fresh["commandID"]) || attempts() != before-1 {
		t.Fatal("assertion retry redelivered options or spent another attempt", status)
	}
	// MaxAttempts is 3: one more round is allowed, and the last attempt is
	// kept for completion, so the round after it is refused.
	status, second := options("reference-security-key-assert-b")
	if status != http.StatusOK || len(second["options"]) == 0 || attempts() != before-2 {
		t.Fatal("second assertion round unavailable", status, string(second["error"]))
	}
	if status, spent := options("reference-security-key-assert-c"); status != http.StatusForbidden || len(spent["options"]) != 0 || attempts() != before-2 {
		t.Fatal("the last continuation attempt was spent on options", status, string(spent["error"]))
	}
	// Verification completes the continuation with the second round's
	// ceremony and issues the session; a bad signature commits nothing.
	var ceremony string
	var delivered struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if json.Unmarshal(second["commandID"], &ceremony) != nil || json.Unmarshal(second["options"], &delivered) != nil || delivered.PublicKey.Challenge == "" {
		t.Fatal("second assertion round has no ceremony")
	}
	verify := func(command string, assertion []byte) (*http.Response, map[string]json.RawMessage) {
		body := map[string]any{"commandID": command, "preAuthID": flow.FlowID, "continuationID": primary.ChallengeID, "token": token, "ceremonyID": ceremony, "credential": json.RawMessage(assertion), "callbackURL": callback}
		response, data := invoke("/v1/mfa/security-key-assert-verify", body, "", cookies)
		var out map[string]json.RawMessage
		if json.Unmarshal(data, &out) != nil {
			t.Fatal("assert-verify response malformed", response.StatusCode)
		}
		return response, out
	}
	newCommand := func() string {
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return string(id)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if response, out := verify(newCommand(), referenceSecurityKeyAssertion(t, other, credential, referenceSecurityKeyHandle(user), delivered.PublicKey.Challenge, origin, host.Hostname(), 2)); response.StatusCode != http.StatusForbidden || string(out["signedIn"]) != "false" || attempts() != before-2 {
		t.Fatal("an assertion from another key was accepted or spent an attempt", response.StatusCode, string(out["error"]))
	}
	command := newCommand()
	response, out := verify(command, referenceSecurityKeyAssertion(t, signer, credential, referenceSecurityKeyHandle(user), delivered.PublicKey.Challenge, origin, host.Hostname(), 2))
	if response.StatusCode != http.StatusOK || string(out["signedIn"]) != "true" || string(out["commitOutcome"]) != `"committed"` || len(out["sessionID"]) == 0 || len(response.Cookies()) == 0 {
		t.Fatal("security-key verification did not sign in", response.StatusCode, string(out["error"]))
	}
	var state int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT state FROM identity_mfa.continuations WHERE tenant_id=$1 AND user_id=$2 AND continuation_id=$3`, otpTenant, string(user), primary.ChallengeID).Scan(&state); err != nil || state == 1 {
		t.Fatal("the continuation was not completed", state, err)
	}
	issued, csrf := response.Cookies(), response.Header.Get("X-CSRF-Token")
	var sessionID string
	if json.Unmarshal(out["sessionID"], &sessionID) != nil || sessionID == "" || csrf == "" {
		t.Fatal("security-key session delivered no session or CSRF token")
	}
	if response, out := verify(command, referenceSecurityKeyAssertion(t, signer, credential, referenceSecurityKeyHandle(user), delivered.PublicKey.Challenge, origin, host.Hostname(), 3)); response.StatusCode != http.StatusConflict || string(out["error"]) != `"replay"` || len(response.Cookies()) != 0 {
		t.Fatal("a verification retry redelivered a session", response.StatusCode, string(out["error"]))
	}
	// The issued security-key session reads as authenticated and revokes.
	if !readSession(issued) {
		t.Fatal("the issued security-key session did not read as authenticated")
	}
	// Revoke-one goes through the native owner: the Reference HTTP
	// self-revoke route serves single-factor graphs only.
	c := config.Session.Native
	validation := c.Validation
	validation.Clock = c.Execution.Clock
	profile := config.PasswordSignin.Native.Profile
	selection := sessionpg.SingleFactorSessionAdmissionConfig{Verified: &profile}
	reader, err := sessionpg.NewSelectedSessionService(f.pool, sessionpg.SelectedSessionServiceConfig{Repository: c.Execution.Repository, Validation: validation, Admission: sessionpg.SelectedSessionAdmissionConfig{SingleFactor: selection, MFAPassword: &profile}})
	if err != nil {
		t.Fatal(err)
	}
	executor, err := sessionpg.NewCookieRevokeOneExecutor(f.pool, sessionpg.RevokeOneExecutorConfig{Execution: c.Execution, Sessions: reader, Admission: &selection, MFAPassword: &profile}, config.Session.CSRFKeys)
	if err != nil {
		t.Fatal(err)
	}
	cookieToken, err := session.ParseToken(issued[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	owned, err := session.NewCredential(session.CredentialCookie, cookieToken)
	if err != nil {
		t.Fatal(err)
	}
	synchronizer, err := session.ParseCSRFToken(csrf)
	if err != nil {
		t.Fatal(err)
	}
	current, err := reader.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: owned})
	if err != nil || !current.Authenticated {
		t.Fatal("the native reader refused the security-key session", err)
	}
	spec, _ := current.Session.Bindings()
	if spec.SessionID != sessionID {
		t.Fatal("the native reader returned another session")
	}
	op := session.RevokeOneOperation()
	revokeID, _ := identity.NewCommandID()
	binding := identity.CommandBinding{CommandID: revokeID, TenantID: spec.TenantID, UserID: spec.UserID, ActorID: identity.ActorID(spec.UserID), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, RecordID: spec.SessionID, PolicyID: c.Execution.PolicyID, PolicyVersion: c.Execution.PolicyVersion, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, CorrelationID: "security-key-revoke-one"}
	revokeCommand, err := session.NewRevokeOneCommand(binding, current.Session)
	if err != nil {
		t.Fatal(err)
	}
	revokeRequest, err := reader.PrepareRevokeOneWithCSRF(current, revokeCommand, synchronizer, config.Session.CSRFKeys[0])
	if err != nil {
		t.Fatal(err)
	}
	if result, err := executor.ExecuteRevokeOneWithCSRF(ctx, revokeRequest); err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("the security-key session could not be revoked", err, result.Outcome)
	}
	if readSession(issued) {
		t.Fatal("a revoked security-key session still reads as authenticated")
	}
	// A second security-key session is unauthenticated by a factor
	// generation bump.
	flow2, cookies2, response2, primary2 := signin()
	if response2.StatusCode != http.StatusOK || !primary2.ChallengeRequired {
		t.Fatal("second password sign-in did not require the security key", response2.StatusCode)
	}
	token2 := response2.Header.Get("X-MFA-Token")
	second2 := func() (string, string) {
		response, data := invoke("/v1/mfa/security-key-assert-options", map[string]any{"preAuthID": flow2.FlowID, "continuationID": primary2.ChallengeID, "token": token2, "callbackURL": callback}, "reference-security-key-assert-d", cookies2)
		var out map[string]json.RawMessage
		var id string
		var options struct {
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		}
		if response.StatusCode != http.StatusOK || json.Unmarshal(data, &out) != nil || json.Unmarshal(out["commandID"], &id) != nil || json.Unmarshal(out["options"], &options) != nil {
			t.Fatal("second assertion options unavailable", response.StatusCode)
		}
		return id, options.PublicKey.Challenge
	}
	ceremony2, challenge2 := second2()
	body := map[string]any{"commandID": newCommand(), "preAuthID": flow2.FlowID, "continuationID": primary2.ChallengeID, "token": token2, "ceremonyID": ceremony2, "credential": json.RawMessage(referenceSecurityKeyAssertion(t, signer, credential, referenceSecurityKeyHandle(user), challenge2, origin, host.Hostname(), 4)), "callbackURL": callback}
	response3, data3 := invoke("/v1/mfa/security-key-assert-verify", body, "", cookies2)
	if response3.StatusCode != http.StatusOK || !readSession(response3.Cookies()) {
		t.Fatal("second security-key session unavailable", response3.StatusCode, string(data3))
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)); err != nil {
		t.Fatal(err)
	}
	if readSession(response3.Cookies()) {
		t.Fatal("a factor generation bump left a security-key session authenticated")
	}
	p.proven = true
}

// referenceSecurityKeyCOSE encodes an ES256 public key as a COSE key.
func referenceSecurityKeyCOSE(key *ecdsa.PrivateKey) []byte {
	coord := func(b []byte) []byte { return append([]byte{0x58, byte(len(b))}, b...) }
	x, y := make([]byte, 32), make([]byte, 32)
	key.PublicKey.X.FillBytes(x)
	key.PublicKey.Y.FillBytes(y)
	cose := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21}
	cose = append(cose, coord(x)...)
	cose = append(cose, 0x22)
	return append(cose, coord(y)...)
}

// referenceSecurityKeyAssertion is a genuine ES256 assertion over the
// delivered challenge, signed by key, with user presence and verification.
func referenceSecurityKeyAssertion(t *testing.T, key *ecdsa.PrivateKey, id, handle []byte, challenge, origin, rpID string, count uint32) []byte {
	t.Helper()
	client, err := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": challenge, "origin": origin, "crossOrigin": false})
	if err != nil {
		t.Fatal(err)
	}
	rp := sha256.Sum256([]byte(rpID))
	auth := append(append([]byte{}, rp[:]...), 0x05)
	auth = append(auth, byte(count>>24), byte(count>>16), byte(count>>8), byte(count))
	h := sha256.Sum256(client)
	digest := sha256.Sum256(append(bytes.Clone(auth), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	wire, err := json.Marshal(map[string]any{"id": b64(id), "rawId": b64(id), "type": "public-key", "response": map[string]string{"clientDataJSON": b64(client), "authenticatorData": b64(auth), "signature": b64(sig), "userHandle": b64(handle)}})
	if err != nil {
		t.Fatal(err)
	}
	return wire
}
