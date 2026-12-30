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
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	webauthn "github.com/faustbrian/go-webauthn"
)

// A real password sign-in of an account with a confirmed security key ends
// in a continuation that allows security-key. Assertion options over HTTPS
// bind the key's credential and spend one continuation attempt; a same-key
// retry returns metadata only, and the last attempt is never spent.
// A security-key session exports an audit investigation over HTTPS; its
// factor is fenced in the export Work like TOTP and OTP sessions.
func TestReferenceSecurityKeyAuditExportHTTPS(t *testing.T) {
	p := &referenceSecurityKeyAssertionFixture{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, securityKeys: true, securityKeyAssertion: p,
		passwordSecurityKeySessionRefresh: true, auditSearch: true, auditInvestigationIntents: true, auditExport: true, auditExportHTTPS: true}, true)
	if !p.proven || !p.auditExported {
		t.Fatal("security-key audit export journey was not reached")
	}
}

// A lost security-key completion commit answers unknown without
// credentials, and a retry of the same command replays without them.
func TestReferenceSecurityKeyAssertVerifyUnknownCommitHTTPS(t *testing.T) {
	p := &referenceSecurityKeyAssertionFixture{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, securityKeys: true, securityKeyAssertion: p,
		passwordSecurityKeySessionRefresh: true, completionCommitFault: true}, true)
	if !p.unknownProven {
		t.Fatal("security-key unknown-commit journey was not reached")
	}
}

func TestReferenceSecurityKeyAssertOptionsHTTPS(t *testing.T) {
	p := &referenceSecurityKeyAssertionFixture{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, securityKeys: true, securityKeyAssertion: p,
		passwordSecurityKeySessionRefresh: true}, true)
	if !p.proven {
		t.Fatal("security-key assert-options journey was not reached")
	}
}

// referenceSecurityKeyAssertionFixture proves security-key login for the
// email/password owner, or for the verified-phone or username password owner.
type referenceSecurityKeyAssertionFixture struct {
	phone, username, proven, unknownProven bool
	// auditExport, when selected, exports an audit investigation with a
	// security-key session's cookie and synchronizer over HTTPS.
	auditExport   func(identity.UserID, *http.Cookie, string)
	auditExported bool
	// bearerOrganization, when selected, recomposes the graph as a bearer
	// graph right after the key is seeded and selects an organization with a
	// bearer password/security-key session instead of the cookie journey.
	bearerOrganization        bool
	bearerOrganizationJourney func(user identity.UserID, signer *ecdsa.PrivateKey, credential []byte)
	// organizationStepUp, when selected, configures the security-key
	// step-up for organization owner actions and runs its journey on the
	// first security-key session instead of the session journeys.
	organizationStepUp, organizationStepUpProven bool
	// adminReset, with organizationStepUp, removes the key through the
	// native two-person administrative MFA reset after a proof is issued;
	// adminResetPolicy is the graph's reset authorization.
	adminReset       bool
	adminResetPolicy *referenceAdminMFARecoveryIssuePolicy
	// removal removes the key through the self-service factor-update
	// route on the first security-key session instead of the session
	// journeys, after proving initialization waits for validated storage.
	removal, removalProven, removalReadinessProven bool
	// removalKeysOnly, with removal, composes no TOTP management: the
	// factor-update route is security-key only.
	removalKeysOnly bool
	// disable disables MFA over the key through the disable route on the
	// first security-key session instead of the session journeys, after
	// proving initialization waits for the cutover. disableAll selects the
	// all-target disable, and disableKeysOnly composes no TOTP disable: the
	// disable route is security-key only.
	disable, disableAll, disableKeysOnly, disableProven, disableReadinessProven bool
	// oidcLogout, when selected, runs the managed confidential OIDC flow and
	// its RP-initiated logout from the issued security-key session, with a
	// second security-key session that must survive, instead of the session
	// journeys.
	oidcLogout       func(user identity.UserID, issued []*http.Cookie, csrf string, sibling []*http.Cookie, siblingCSRF string, readSession func([]*http.Cookie) bool)
	oidcLogoutProven bool
	// lastLogin, when selected, proves the durable last-login writer on the
	// issued security-key session instead of the session journeys; again
	// signs in with the key once more.
	lastLogin func(issued []*http.Cookie, csrf string, again func() ([]*http.Cookie, string))
}

func configureReferenceSecurityKeyAssertion(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	configureReferencePasswordMFA(t, c, origin)
	c.PasswordSignin.MFA.AllowedMethods = []string{"security-key"}
	totp := c.PasswordSignin.TOTP
	c.PasswordSignin.TOTP = nil
	c.HTTPMFA.PasswordTOTPVerify = false
	configureReferenceSecurityKeyOwners(t, c, origin, totp)
}

// configureReferenceSecurityKeyOwners selects the assertion and completion
// owners and their routes, keyed by the password TOTP envelope custody.
func configureReferenceSecurityKeyOwners(t *testing.T, c *reference.StoreConfiguration, origin string, totp *reference.PasswordTOTPConfiguration) {
	t.Helper()
	if totp == nil || c.HTTPMFA == nil {
		t.Fatal("security-key owners need the password TOTP custody and MFA routes")
	}
	c.HTTPMFA.PasswordSecurityKeyOptions, c.HTTPMFA.PasswordSecurityKeyVerify = true, true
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

func (p *referenceSecurityKeyAssertionFixture) prove(t *testing.T, ctx context.Context, f liveStores, config reference.StoreConfiguration, features reference.FeatureSet, workers reference.WorkerSet, messages <-chan string, client *http.Client, base, origin string, user identity.UserID, readSession func([]*http.Cookie) bool) {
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
	if p.bearerOrganization {
		p.bearerOrganizationJourney(user, signer, credential)
		p.proven = true
		return
	}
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
	if f.completionFault != nil {
		// The completion commits but its acknowledgement is lost: the
		// outcome is unknown and no credential is delivered. The commit
		// landed, so a retry of the same command is a credential-free replay.
		f.completionFault.armed.Store(true)
		response, out := verify(command, referenceSecurityKeyAssertion(t, signer, credential, referenceSecurityKeyHandle(user), delivered.PublicKey.Challenge, origin, host.Hostname(), 2))
		if response.StatusCode != http.StatusAccepted || string(out["commitOutcome"]) != `"unknown"` || string(out["commandID"]) != `"`+string(command)+`"` || string(out["signedIn"]) == "true" || len(out["sessionID"]) != 0 || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" || !f.completionFault.hit.Load() {
			t.Fatal("an ambiguous security-key commit exposed credentials or hid its unknown outcome", response.StatusCode, string(out["commitOutcome"]), string(out["error"]))
		}
		var state int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT state FROM identity_mfa.continuations WHERE tenant_id=$1 AND user_id=$2 AND continuation_id=$3`, otpTenant, string(user), primary.ChallengeID).Scan(&state); err != nil || state == 1 {
			t.Fatal("the lost security-key commit did not complete the continuation", state, err)
		}
		if response, out := verify(command, referenceSecurityKeyAssertion(t, signer, credential, referenceSecurityKeyHandle(user), delivered.PublicKey.Challenge, origin, host.Hostname(), 3)); response.StatusCode != http.StatusConflict || string(out["error"]) != `"replay"` || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("a retry after an unknown security-key commit redelivered a session", response.StatusCode, string(out["error"]))
		}
		p.unknownProven = true
		return
	}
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
	if p.removal {
		proveReferenceSecurityKeyRemoval(t, ctx, f, client, base, origin, user, issued, csrf, signer, credential)
		p.removalProven, p.proven = true, true
		return
	}
	if p.disable {
		proveReferenceSecurityKeyDisable(t, ctx, f, client, base, origin, user, issued, csrf, signer, credential, p.disableAll)
		p.disableProven, p.proven = true, true
		return
	}
	if p.organizationStepUp {
		proveReferenceOrganizationSecurityKeyStepUp(t, ctx, f, config, features, workers, messages, client, base, origin, user, issued, csrf, signer, credential, p.adminResetPolicy)
		p.organizationStepUpProven, p.proven = true, true
		return
	}
	if response, out := verify(command, referenceSecurityKeyAssertion(t, signer, credential, referenceSecurityKeyHandle(user), delivered.PublicKey.Challenge, origin, host.Hostname(), 3)); response.StatusCode != http.StatusConflict || string(out["error"]) != `"replay"` || len(response.Cookies()) != 0 {
		t.Fatal("a verification retry redelivered a session", response.StatusCode, string(out["error"]))
	}
	// The issued security-key session reads as authenticated and revokes.
	if !readSession(issued) {
		t.Fatal("the issued security-key session did not read as authenticated")
	}
	// keySession signs in again with password and the same key and returns
	// the issued security-key session cookies.
	var keyCSRF string
	keySession := func(key string, counter uint32) []*http.Cookie {
		t.Helper()
		flow, cookies, response, primary := signin()
		if response.StatusCode != http.StatusOK || !primary.ChallengeRequired {
			t.Fatal("password sign-in did not require the security key", response.StatusCode, primary.Error)
		}
		proof := response.Header.Get("X-MFA-Token")
		response, data := invoke("/v1/mfa/security-key-assert-options", map[string]any{"preAuthID": flow.FlowID, "continuationID": primary.ChallengeID, "token": proof, "callbackURL": callback}, key, cookies)
		var out map[string]json.RawMessage
		var id string
		var options struct {
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		}
		if response.StatusCode != http.StatusOK || json.Unmarshal(data, &out) != nil || json.Unmarshal(out["commandID"], &id) != nil || json.Unmarshal(out["options"], &options) != nil {
			t.Fatal("assertion options unavailable", response.StatusCode, string(data))
		}
		body := map[string]any{"commandID": newCommand(), "preAuthID": flow.FlowID, "continuationID": primary.ChallengeID, "token": proof, "ceremonyID": id, "credential": json.RawMessage(referenceSecurityKeyAssertion(t, signer, credential, referenceSecurityKeyHandle(user), options.PublicKey.Challenge, origin, host.Hostname(), counter)), "callbackURL": callback}
		response, data = invoke("/v1/mfa/security-key-assert-verify", body, "", cookies)
		if response.StatusCode != http.StatusOK || len(response.Cookies()) == 0 {
			t.Fatal("security-key session unavailable", response.StatusCode, string(data))
		}
		keyCSRF = response.Header.Get("X-CSRF-Token")
		return response.Cookies()
	}
	if p.lastLogin != nil {
		p.lastLogin(issued, csrf, func() ([]*http.Cookie, string) {
			cookies := keySession("reference-security-key-assert-m", 4)
			return cookies, keyCSRF
		})
		p.proven = true
		return
	}
	if p.oidcLogout != nil {
		sibling := keySession("reference-security-key-assert-l", 4)
		p.oidcLogout(user, issued, csrf, sibling, keyCSRF, readSession)
		p.oidcLogoutProven, p.proven = true, true
		return
	}
	// Over HTTPS the security-key session revokes its sibling by ID and
	// cannot revoke another user's session.
	counter := uint32(5)
	sibling := keySession("reference-security-key-assert-d", 4)
	foreign := registerReferenceOrganizationHuman(t, ctx, client, base, origin, features, workers, messages, "security-key-self-revoke-foreign")
	proveReferenceMFASelfRevoke(t, ctx, client, base, origin, issued, csrf, sibling, foreign.cookies, func() []*http.Cookie {
		counter++
		return keySession(fmt.Sprintf("reference-security-key-assert-o%d", counter), counter)
	}, true)
	// A security-key session refreshes like every other session: the
	// successor reads as authenticated and the original no longer does.
	counter++
	rotating := keySession("reference-security-key-assert-r", counter)
	successor := proveReferenceSecurityKeySessionRefresh(t, ctx, client, base, origin, rotating, keyCSRF, true)
	if !readSession(successor) || readSession(rotating) {
		t.Fatal("a refreshed security-key session did not move to its successor")
	}
	// The successor carries its session cookie and, in a separate cookie,
	// its synchronizer.
	var successorCookie *http.Cookie
	var successorCSRF string
	for _, c := range successor {
		if c.HttpOnly {
			successorCookie = c
		} else {
			successorCSRF = c.Value
		}
	}
	if successorCookie == nil || successorCSRF == "" {
		t.Fatal("the refreshed security-key session lacks its cookie or synchronizer")
	}
	// A security-key session exports an audit investigation like other MFA
	// sessions.
	if p.auditExport != nil {
		p.auditExport(user, successorCookie, successorCSRF)
		p.auditExported = true
	}
	// A factor generation bump unauthenticates the security-key session, which
	// can then neither refresh nor revoke a sibling issued after the bump.
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)); err != nil {
		t.Fatal(err)
	}
	if readSession(successor) {
		t.Fatal("a factor generation bump left a refreshed security-key session authenticated")
	}
	proveReferenceSecurityKeySessionRefresh(t, ctx, client, base, origin, successor, successorCSRF, false)
	counter++
	afterBump := keySession("reference-security-key-assert-f", counter)
	afterID, afterVersion := referenceSecurityKeySessionVersion(t, ctx, client, base, afterBump)
	revokeBody, err := json.Marshal(map[string]string{"sessionID": afterID, "expectedVersion": afterVersion})
	if err != nil {
		t.Fatal(err)
	}
	revokeRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/session/revoke-one", bytes.NewReader(revokeBody))
	if err != nil {
		t.Fatal(err)
	}
	revokeRequest.Header.Set("Origin", origin)
	revokeRequest.Header.Set("Content-Type", "application/json")
	revokeRequest.Header.Set("X-CSRF-Token", successorCSRF)
	for _, cookie := range successor {
		revokeRequest.AddCookie(cookie)
	}
	revoked, err := client.Do(revokeRequest)
	if err != nil {
		t.Fatal(err)
	}
	_ = revoked.Body.Close()
	// The stale caller is no longer an authenticated session, so revoke-one
	// refuses it before any revoke fence runs.
	if revoked.StatusCode != http.StatusUnauthorized || !readSession(afterBump) {
		t.Fatal("a session left unauthenticated by a factor generation bump revoked a sibling", revoked.StatusCode)
	}
	p.proven = true
}

// proveReferenceSecurityKeySessionRefresh posts a refresh for the session's
// current version. When allowed it returns the successor cookies; otherwise
// it requires that no successor authority is delivered.
func proveReferenceSecurityKeySessionRefresh(t *testing.T, ctx context.Context, client *http.Client, base, origin string, cookies []*http.Cookie, csrf string, allowed bool) []*http.Cookie {
	t.Helper()
	send := func(method, path string, body []byte, result any) *http.Response {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if method == http.MethodPost {
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", origin)
			r.Header.Set("X-CSRF-Token", csrf)
		}
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal("security-key refresh transport", err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		if err := response.Body.Close(); err != nil || readErr != nil || json.Unmarshal(payload, result) != nil {
			t.Fatal("security-key refresh response unreadable", err, readErr)
		}
		return response
	}
	var current sessionhttp.GetResponse
	read := send(http.MethodGet, "/v1/session/get", nil, &current)
	version, versionErr := strconv.ParseUint(read.Header.Get("X-Session-Version"), 10, 64)
	if !allowed {
		if versionErr != nil {
			version = 1
		}
	} else if versionErr != nil || !current.Authenticated || current.RefreshEligibleAt == nil {
		t.Fatal("a security-key session exposed no version or refresh eligibility")
	}
	body, err := json.Marshal(map[string]uint64{"expectedVersion": version})
	if err != nil {
		t.Fatal(err)
	}
	if allowed {
		var early sessionhttp.RefreshResponse
		if response := send(http.MethodPost, "/v1/session/refresh", body, &early); response.StatusCode != http.StatusConflict || early.Error != "refresh_deferred" || len(response.Cookies()) != 0 {
			t.Fatal("an early security-key refresh bypassed native eligibility", response.StatusCode, early.Error)
		}
		// The native remember policy has a one-minute floor; wait for the
		// actual deadline without rewriting stored activity or policy.
		timer := time.NewTimer(time.Until(*current.RefreshEligibleAt) + 50*time.Millisecond)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			t.Fatal("security-key refresh eligibility exceeded the journey budget")
		}
	}
	var refreshed sessionhttp.RefreshResponse
	response := send(http.MethodPost, "/v1/session/refresh", body, &refreshed)
	if !allowed {
		if response.StatusCode == http.StatusOK || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("a fenced security-key session refreshed", response.StatusCode, refreshed.Error)
		}
		return nil
	}
	// The successor session and its synchronizer arrive as host cookies.
	if response.StatusCode != http.StatusOK || len(response.Cookies()) != 2 || refreshed.Version != version+1 || refreshed.CommitOutcome != "committed" {
		t.Fatal("a security-key session did not refresh", response.StatusCode, refreshed.Error)
	}
	return response.Cookies()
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

// referenceSecurityKeySessionVersion reads a session's ID and current version.
func referenceSecurityKeySessionVersion(t *testing.T, ctx context.Context, client *http.Client, base string, cookies []*http.Cookie) (string, string) {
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
		t.Fatal(err)
	}
	payload, err := io.ReadAll(io.LimitReader(response.Body, 16385))
	closed := response.Body.Close()
	var got struct {
		Authenticated bool `json:"authenticated"`
		Session       *struct {
			ID string `json:"id"`
		} `json:"session"`
	}
	if err != nil || closed != nil || json.Unmarshal(payload, &got) != nil || !got.Authenticated || got.Session == nil || response.Header.Get("X-Session-Version") == "" {
		t.Fatal("session read failed", response.StatusCode)
	}
	return got.Session.ID, response.Header.Get("X-Session-Version")
}
