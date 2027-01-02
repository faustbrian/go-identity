//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	"github.com/faustbrian/go-identity/reference"
)

// TestReferencePostgresConfiguredOIDCSigninTokenMFAHTTP signs a linked user
// with a confirmed TOTP factor in through signin-token: the signin answers
// mfa_required with a reveal-once continuation, and only TOTP completion
// with X-MFA-Variant: oauth issues the session.
func TestReferencePostgresConfiguredOIDCSigninTokenMFAHTTP(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, socialOIDCHTTPSigninToken: true, socialOIDCSigninTokenMFA: true, mfaEnrollment: true}, true)
}

// The same OAuth MFA graph with popup signin: popup complete hands the
// enrolled user's challenge to the opener, which completes it with the popup
// flow's browser.
func TestReferencePostgresConfiguredOIDCPopupMFAHTTP(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, socialOIDCHTTPSigninToken: true, socialOIDCSigninTokenMFA: true, socialOIDCHTTPPopup: true, mfaEnrollment: true}, true)
}

// configureReferenceSocialMFA selects the OAuth MFA challenge and its TOTP
// completion with their own issuer, and the oauth HTTP completion route.
func configureReferenceSocialMFA(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if c.SocialOAuth == nil || c.SocialOAuth.Signin == nil {
		t.Fatal("OAuth MFA needs social signin")
	}
	issuer := c.PasswordSignup.Issuer
	issuer.Audience = c.SocialOAuth.Signin.Completion.Audience
	issuer.Crypto.Issuer = c.SocialOAuth.Origin
	issuer.Crypto.Limits.MaxCaveats = 16
	verifier, err := capability.NewHMACSHA256Verifier(bytes.Repeat([]byte{119}, 32))
	if err != nil {
		t.Fatal(err)
	}
	issuer.Crypto.Resolver, err = capability.NewKeySet([]capability.Key{{Issuer: issuer.Crypto.Issuer, ID: "reference-signup", Verifier: verifier}})
	if err != nil {
		t.Fatal(err)
	}
	counters := c.PasswordSignup.Counters
	policy := *counters.CommandCounters
	// Social signin composes only over durable admission; there is no
	// Velocity-only graph to bind to.
	if c.DurableAdmission == nil {
		t.Fatal("OAuth MFA fixture requires durable admission")
	}
	policy.Policy, policy.Keys = c.DurableAdmission.Policy, c.DurableAdmission.Keys
	counters.Schema = c.DurableAdmission.Schema
	// configureReferenceSocialSigninHTTP replaced the durable policy after
	// the MFA enrollment fixture bound its counters to the earlier one;
	// composition copies only the final durable owner into Velocity.
	if c.MFAEnrollment != nil && c.MFAEnrollment.Native.Counters.CommandCounters != nil {
		enrollment := *c.MFAEnrollment.Native.Counters.CommandCounters
		enrollment.Policy, enrollment.Keys = c.DurableAdmission.Policy, c.DurableAdmission.Keys
		c.MFAEnrollment.Native.Counters.CommandCounters = &enrollment
		enabled, err := enrollment.Policy.Admit("identity.mfa.enable")
		if err != nil {
			t.Fatal(err)
		}
		c.MFAEnrollment.Native.Counters.PolicyVersion = enabled.PolicyVersion
	}
	counters.CommandCounters = &policy
	admitted, err := policy.Policy.Admit("identity.mfa.totp-verify")
	if err != nil {
		t.Fatal(err)
	}
	counters.PolicyVersion = admitted.PolicyVersion
	recoveryUse, err := policy.Policy.Admit("identity.mfa.recovery-use")
	if err != nil {
		t.Fatal(err)
	}
	recoveryCounters := counters
	recoveryCounters.PolicyVersion = recoveryUse.PolicyVersion
	c.SocialOAuth.Signin.MFA = &reference.SocialOAuthMFAConfiguration{
		Recovery:   &reference.PasswordRecoveryConfiguration{MaximumDuration: c.OTP.Timeout, ConfigurationID: "reference-oauth-recovery-v1", PolicyID: "oauth-recovery", Counters: recoveryCounters, RiskKeys: c.OTP.RiskKeys, VerificationKeys: map[uint32][32]byte{1: {182}}, ActiveEnvelopeKeyID: "issue-envelope"},
		Challenge:  oauthpg.SigninMFAConfig{AllowedMethods: []string{"totp", "recovery-code"}, Lifetime: time.Minute, MaxAttempts: 3, IssuerURL: c.SocialOAuth.Origin, Issuer: issuer, Custody: c.PasswordSignup.Preparation},
		Completion: reference.MagicLinkTOTPConfiguration{MaximumDuration: c.OTP.Timeout, ConfigurationID: "reference-oauth-totp-v1", PolicyID: "oauth-totp", Counters: counters, RiskKeys: c.OTP.RiskKeys, ComparisonKey: [32]byte{196}, ComparisonKeyVersion: 1, ActiveEnvelopeKeyID: "issue-envelope"},
	}
	c.HTTPMFA = &reference.HTTPMFAConfiguration{OAuthTOTPVerify: true, OAuthRecoveryUse: true, ActorID: c.SocialOAuth.Signin.ActorID, PolicyRevision: authorization.Revision(c.SocialOAuth.Coordinator.AdmissionPolicy.PolicyVersion), VerificationNamespace: "reference-oauth-totp-http", VerificationKey: [32]byte{187}}
}

// proveReferenceSocialSigninTokenMFAHTTP drives the composed public server:
// a signin-token for the MFA-enrolled linked user issues no session, its
// fresh mfa_required reveals the continuation once, a wrong code is refused
// and the right code with X-MFA-Variant: oauth issues the session.
func proveReferenceSocialSigninTokenMFAHTTP(t *testing.T, ctx context.Context, base *http.Client, endpoint, origin string, provider *referenceSocialOIDCIssuer, user identity.UserID, c reference.StoreConfiguration, d reference.ReferenceDependencies, server *reference.Server, factor mfa.FactorID, secret []byte, recoveryCodes []string) {
	t.Helper()
	recoveryCode := recoveryCodes[0]
	// The factor and secret come from the user's genuine HTTPS enrollment
	// earlier in this journey, which enrollReferenceOAuthMFATOTP proved was
	// charged once through identity.mfa.enable; the OAuth MFA signin below
	// completes with it.
	if c.DurableAdmission == nil {
		t.Fatal("OAuth MFA graph without durable admission")
	}
	// A graph without the OAuth recovery-code completion must not seal
	// "recovery-code" into its continuations: composition refuses that
	// selection rather than hand out a method no route completes.
	uncovered := c
	uncoveredSignin, socialOAuth, socialMFA, httpMFA := *c.SocialOAuth.Signin, *c.SocialOAuth, *c.SocialOAuth.Signin.MFA, *c.HTTPMFA
	socialMFA.Recovery, httpMFA.OAuthRecoveryUse = nil, false
	uncoveredSignin.MFA, socialOAuth.Signin, uncovered.SocialOAuth, uncovered.HTTPMFA = &socialMFA, &uncoveredSignin, &socialOAuth, &httpMFA
	if !slices.Equal(socialMFA.Challenge.AllowedMethods, []string{"totp", "recovery-code"}) {
		t.Fatal("OAuth MFA fixture no longer selects recovery codes", socialMFA.Challenge.AllowedMethods)
	}
	if _, err := reference.ComposeStores(uncovered, d); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("a graph without OAuth recovery completion selected recovery-code", err)
	}
	var active bool
	if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT encrypted_secret IS NOT NULL AND confirmed_at IS NOT NULL FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3`, otpTenant, string(user), string(factor)).Scan(&active); err != nil || !active {
		t.Fatal("the genuinely enrolled factor is not confirmed", err)
	}
	// Readiness requires the single origin CHECK to admit every selected
	// origin, not only the OAuth signin: dropping a base origin, or the OAuth
	// origin itself, must stop readiness, and restoring it must restore it.
	if r := server.Readiness(ctx); !r.Ready {
		t.Fatal("OAuth MFA graph not ready", r.Failures)
	}
	var originConstraint, definition string
	if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT conname,pg_catalog.pg_get_constraintdef(oid) FROM pg_catalog.pg_constraint WHERE conrelid='identity_mfa.continuations'::regclass AND contype='c' AND conname LIKE 'continuations_origin_purpose%'`).Scan(&originConstraint, &definition); err != nil {
		t.Fatal("installed origin CHECK", err)
	}
	var installed []string
	for _, m := range regexp.MustCompile(`'(identity\.[a-z.-]+)'`).FindAllStringSubmatch(definition, -1) {
		if !slices.Contains(installed, m[1]) {
			installed = append(installed, m[1])
		}
	}
	baseIndex := slices.IndexFunc(installed, func(p string) bool { return p != "identity.oauth.callback" })
	if !slices.Contains(installed, "identity.oauth.callback") || baseIndex < 0 {
		t.Fatal("installed origin CHECK lacks the OAuth or a base origin", definition)
	}
	alter := func(def string) {
		t.Helper()
		if _, err := d.PostgreSQL.Raw().Exec(ctx, `ALTER TABLE identity_mfa.continuations DROP CONSTRAINT `+originConstraint+`, ADD CONSTRAINT `+originConstraint+` `+def); err != nil {
			t.Fatal("replace the origin CHECK", err)
		}
	}
	for _, dropped := range []string{installed[baseIndex], "identity.oauth.callback"} {
		var kept []string
		for _, p := range installed {
			if p != dropped {
				kept = append(kept, "'"+p+"'")
			}
		}
		alter("CHECK (origin_purpose IN (" + strings.Join(kept, ",") + "))")
		if r := server.Readiness(ctx); r.Ready || !slices.Contains(r.Failures, reference.ReadinessCode("schema_incompatible")) {
			t.Fatal("readiness accepted an origin CHECK without", dropped, r.Failures)
		}
		alter(definition)
		if r := server.Readiness(ctx); !r.Ready {
			t.Fatal("restored origin CHECK did not restore readiness", r.Failures)
		}
	}
	// Readiness fails closed on the origin CHECK's shape: an exclusion that
	// still names every origin refuses one of them, so it is incompatible.
	var all []string
	for _, p := range installed {
		all = append(all, "'"+p+"'")
	}
	for _, shaped := range []string{
		"CHECK (origin_purpose IN (" + strings.Join(all, ",") + ") AND origin_purpose <> 'identity.oauth.callback')",
		"CHECK (NOT (origin_purpose IN ('identity.unrelated')) OR origin_purpose IN (" + strings.Join(all, ",") + "))",
	} {
		alter(shaped)
		if r := server.Readiness(ctx); r.Ready || !slices.Contains(r.Failures, reference.ReadinessCode("schema_incompatible")) {
			t.Fatal("readiness accepted an exclusion-shaped origin CHECK", shaped, r.Failures)
		}
		alter(definition)
		if r := server.Readiness(ctx); !r.Ready {
			t.Fatal("restored origin CHECK did not restore readiness", r.Failures)
		}
	}
	// Readiness also requires the session issuance CHECK to admit every MFA
	// completion purpose: one missing purpose once failed every completion at
	// session issue while the graph reported ready.
	var issuances, issuanceDefinition string
	if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT conrelid::regclass::text,pg_catalog.pg_get_constraintdef(oid) FROM pg_catalog.pg_constraint WHERE contype='c' AND conname='session_issuances_purpose_oauth_mfa_v2'`).Scan(&issuances, &issuanceDefinition); err != nil {
		t.Fatal("installed OAuth MFA issuance CHECK", err)
	}
	reissue := func(def string) {
		t.Helper()
		if _, err := d.PostgreSQL.Raw().Exec(ctx, `ALTER TABLE `+issuances+` DROP CONSTRAINT session_issuances_purpose_oauth_mfa_v2, ADD CONSTRAINT session_issuances_purpose_oauth_mfa_v2 `+def); err != nil {
			t.Fatal("replace the issuance CHECK", err)
		}
	}
	for _, missing := range []string{"identity.mfa.totp-verify", "identity.mfa.security-key-assert-verify"} {
		without := regexp.MustCompile(`,\s*'`+regexp.QuoteMeta(missing)+`'::text|'`+regexp.QuoteMeta(missing)+`'::text,\s*`).ReplaceAllString(issuanceDefinition, "")
		if without == issuanceDefinition {
			t.Fatal("issuance CHECK does not list", missing, issuanceDefinition)
		}
		reissue(without)
		if r := server.Readiness(ctx); r.Ready || !slices.Contains(r.Failures, reference.ReadinessCode("schema_incompatible")) {
			t.Fatal("readiness accepted an issuance CHECK without", missing, r.Failures)
		}
		reissue(issuanceDefinition)
		if r := server.Readiness(ctx); !r.Ready {
			t.Fatal("restored issuance CHECK did not restore readiness", r.Failures)
		}
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := *base
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	post := func(path string, body any, headers map[string]string) (*http.Response, []byte) {
		t.Helper()
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+path, bytes.NewReader(encoded))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		for name, value := range headers {
			r.Header.Set(name, value)
		}
		out, err := client.Do(r)
		if err != nil {
			t.Fatal("configured OAuth MFA public request", err)
		}
		wire, err := io.ReadAll(io.LimitReader(out.Body, 16385))
		out.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		return out, wire
	}
	sessions := func() int {
		t.Helper()
		var n int
		if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT count(*) FROM session_store.session_issuances WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	preauth, wire := post("/v1/session/preauth-issue", map[string]any{"method": "oauth", "remember": false}, nil)
	var flow struct {
		FlowID string `json:"flowID"`
	}
	if preauth.StatusCode != 200 || json.Unmarshal(wire, &flow) != nil || flow.FlowID == "" {
		t.Fatal("public OAuth original browser issuance failed", preauth.StatusCode)
	}
	callback := origin + "/social/complete"
	start, wire := post("/v1/oauth/signin-start", map[string]any{"mode": "token", "flowID": flow.FlowID, "provider": "reference-oidc", "callback": callback, "errorCallback": origin + "/social/error", "scopes": []string{"openid", "profile"}, "signupDisabled": true, "remember": false}, map[string]string{"Idempotency-Key": "reference-http-token-mfa"})
	var started struct{ State, Nonce string }
	if start.StatusCode != 200 || json.Unmarshal(wire, &started) != nil || len(started.State) != 43 {
		t.Fatal("public token-mode initiation failed", start.StatusCode)
	}
	before := sessions()
	token := provider.platformIDToken(t, "stable-provider-subject", started.Nonce)
	signin := map[string]any{"state": started.State, "idToken": string(token), "audience": referencePlatformAudience}
	out, wire := post("/v1/oauth/signin-token", signin, map[string]string{"Idempotency-Key": "reference-signin-token-mfa"})
	var challenge struct {
		Status             string
		Replayed           bool
		ChallengeID        string
		ChallengeMethods   []string
		ChallengeExpiresAt string
	}
	proofWire := out.Header.Get("X-MFA-Token")
	if out.StatusCode != 200 || json.Unmarshal(wire, &challenge) != nil || challenge.Status != "mfa_required" || challenge.Replayed || !slices.Equal(challenge.ChallengeMethods, []string{"recovery-code", "totp"}) || proofWire == "" || len(out.Cookies()) != 0 {
		t.Fatal("an MFA-enrolled signin-token did not answer a fresh continuation", out.StatusCode, string(wire))
	}
	if strings.Contains(string(wire), proofWire) || sessions() != before {
		t.Fatal("the continuation leaked its bearer or issued a session")
	}
	// The same key and token replay the continuation without its bearer.
	again, wire := post("/v1/oauth/signin-token", signin, map[string]string{"Idempotency-Key": "reference-signin-token-mfa"})
	var replay struct {
		Status           string
		Replayed         bool
		ChallengeID      string
		ChallengeMethods []string
	}
	// The replay names the methods sealed into the continuation.
	if again.StatusCode != 200 || json.Unmarshal(wire, &replay) != nil || replay.Status != "mfa_required" || !replay.Replayed || replay.ChallengeID != challenge.ChallengeID || !slices.Equal(replay.ChallengeMethods, challenge.ChallengeMethods) || again.Header.Get("X-MFA-Token") != "" || len(again.Cookies()) != 0 {
		t.Fatal("a replayed signin-token did not name the same continuation without its bearer", again.StatusCode, string(wire))
	}
	// Those are exactly the methods sealed into the continuation's stored
	// original scope.
	var scopeWire []byte
	if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT original_scope FROM identity_mfa.continuations WHERE tenant_id=$1 AND continuation_id=$2 AND origin_purpose='identity.oauth.callback'`, otpTenant, replay.ChallengeID).Scan(&scopeWire); err != nil {
		t.Fatal("read the sealed OAuth continuation scope", err)
	}
	var sealed struct {
		Scope struct{ AllowedMethods []string }
	}
	if json.Unmarshal(scopeWire, &sealed) != nil || !slices.Equal(replay.ChallengeMethods, sealed.Scope.AllowedMethods) {
		t.Fatal("the replay did not name the sealed methods", replay.ChallengeMethods, sealed.Scope.AllowedMethods)
	}
	clear(scopeWire)
	clear(token)
	// A second signin from the same browser commits its own challenge and
	// consumes its own flow. Neither continuation completes with the other
	// signin's flow or bearer: the child must come from the challenge derived
	// from its own signin, which consumed exactly that flow.
	other, wire := post("/v1/session/preauth-issue", map[string]any{"method": "oauth", "remember": false}, nil)
	var otherFlow struct {
		FlowID string `json:"flowID"`
	}
	if other.StatusCode != 200 || json.Unmarshal(wire, &otherFlow) != nil || otherFlow.FlowID == "" || otherFlow.FlowID == flow.FlowID {
		t.Fatal("second OAuth browser flow failed", other.StatusCode)
	}
	otherStart, wire := post("/v1/oauth/signin-start", map[string]any{"mode": "token", "flowID": otherFlow.FlowID, "provider": "reference-oidc", "callback": callback, "errorCallback": origin + "/social/error", "scopes": []string{"openid", "profile"}, "signupDisabled": true, "remember": false}, map[string]string{"Idempotency-Key": "reference-http-token-mfa-other"})
	var otherStarted struct{ State, Nonce string }
	if otherStart.StatusCode != 200 || json.Unmarshal(wire, &otherStarted) != nil || len(otherStarted.State) != 43 {
		t.Fatal("second token-mode initiation failed", otherStart.StatusCode)
	}
	otherToken := provider.platformIDToken(t, "stable-provider-subject", otherStarted.Nonce)
	otherOut, wire := post("/v1/oauth/signin-token", map[string]any{"state": otherStarted.State, "idToken": string(otherToken), "audience": referencePlatformAudience}, map[string]string{"Idempotency-Key": "reference-signin-token-mfa-other"})
	clear(otherToken)
	var otherChallenge struct{ Status, ChallengeID string }
	otherProof := otherOut.Header.Get("X-MFA-Token")
	if otherOut.StatusCode != 200 || json.Unmarshal(wire, &otherChallenge) != nil || otherChallenge.Status != "mfa_required" || otherProof == "" || otherChallenge.ChallengeID == challenge.ChallengeID {
		t.Fatal("the second signin did not commit its own continuation", otherOut.StatusCode, string(wire))
	}
	// Codes are stepped from database time, the verifier's clock; the
	// accepted completion takes the factor's next admissible step.
	code := func(offset int64) string {
		t.Helper()
		var now time.Time
		if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			t.Fatal("database time unavailable", err)
		}
		return passwordMFAFixtureCode(secret, now.Add(time.Duration(offset)*30*time.Second))
	}
	verifyWith := func(command, variant, value, flowID, challengeID, proof string) (*http.Response, []byte) {
		t.Helper()
		headers := map[string]string{}
		if variant != "" {
			headers["X-MFA-Variant"] = variant
		}
		return post("/v1/mfa/totp-verify", map[string]any{"commandID": command, "preAuthID": flowID, "challengeID": challengeID, "factorID": string(factor), "token": proof, "code": value, "callbackURL": callback, "trustDevice": false}, headers)
	}
	// The browser now holds the second flow's cookie; the second signin's
	// continuation is the one this browser can complete.
	verify := func(command, variant, value string) (*http.Response, []byte) {
		return verifyWith(command, variant, value, otherFlow.FlowID, otherChallenge.ChallengeID, otherProof)
	}
	for name, cross := range map[string][3]string{
		"first bearer, first flow":   {flow.FlowID, challenge.ChallengeID, proofWire},
		"first bearer, second flow":  {otherFlow.FlowID, challenge.ChallengeID, proofWire},
		"second bearer, first flow":  {flow.FlowID, otherChallenge.ChallengeID, otherProof},
		"second bearer, first child": {otherFlow.FlowID, challenge.ChallengeID, otherProof},
	} {
		command, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		crossed, _ := verifyWith(string(command), "oauth", code(0), cross[0], cross[1], cross[2])
		if crossed.StatusCode == http.StatusOK || len(crossed.Cookies()) != 0 || sessions() != before {
			t.Fatal("an OAuth continuation completed with another signin's flow or bearer:", name, crossed.StatusCode)
		}
	}
	// Without the oauth variant the route never reaches the OAuth owner.
	missing, _ := verify("BQUFBQUFBQUFBQUFBQUFBQ", "", code(0))
	if missing.StatusCode != http.StatusBadRequest || len(missing.Cookies()) != 0 || sessions() != before {
		t.Fatal("TOTP completion without X-MFA-Variant: oauth reached the OAuth owner", missing.StatusCode)
	}
	// A wrong code is the counted generic denial, never an outage: a non-200
	// check alone once hid an unavailable counter reservation here.
	wrong, wrongWire := verify("BgYGBgYGBgYGBgYGBgYGBg", "oauth", code(7))
	var refused struct {
		SignedIn      bool
		CommitOutcome string
		Error         string
	}
	if wrong.StatusCode != http.StatusForbidden || json.Unmarshal(wrongWire, &refused) != nil || refused.SignedIn || refused.Error != "denied" || refused.CommitOutcome != "not_committed" || len(wrong.Cookies()) != 0 || sessions() != before {
		t.Fatal("a wrong TOTP code was not the generic denial", wrong.StatusCode, string(wrongWire))
	}
	done, wire := verify("BwcHBwcHBwcHBwcHBwcHBw", "oauth", referenceNextTOTPCode(t, ctx, d.PostgreSQL, factor, secret))
	var signed struct {
		SignedIn  bool
		SessionID string
	}
	if done.StatusCode != 200 || json.Unmarshal(wire, &signed) != nil || !signed.SignedIn || signed.SessionID == "" || len(done.Cookies()) == 0 || done.Header.Get("X-CSRF-Token") == "" {
		t.Fatal("the right TOTP code did not complete the OAuth signin", done.StatusCode, string(wire))
	}
	if sessions() != before+1 {
		t.Fatal("OAuth MFA completion did not issue exactly one session")
	}
	var method, purpose string
	if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT record->'Authentication'->'Proof'->>'Method',record->'Authentication'->'Proof'->>'Purpose' FROM session_store.sessions WHERE tenant_id=$1 AND session_id=$2`, otpTenant, signed.SessionID).Scan(&method, &purpose); err != nil || method != "oauth" || purpose != "identity.oauth.mfa-primary" {
		t.Fatal("the issued session lost its OAuth MFA primary provenance", method, purpose, err)
	}
	// The consumed continuation cannot be completed again.
	reused, _ := verify("CAgICAgICAgICAgICAgICA", "oauth", code(0))
	if reused.StatusCode == http.StatusOK || len(reused.Cookies()) != 0 || sessions() != before+1 {
		t.Fatal("a consumed OAuth continuation completed again", reused.StatusCode)
	}
	// A further OAuth signin completes with one of the enrollment's recovery
	// codes under X-MFA-Variant: oauth, issuing an OAuth-primary session.
	third, wire := post("/v1/session/preauth-issue", map[string]any{"method": "oauth", "remember": false}, nil)
	var thirdFlow struct {
		FlowID string `json:"flowID"`
	}
	if third.StatusCode != 200 || json.Unmarshal(wire, &thirdFlow) != nil || thirdFlow.FlowID == "" {
		t.Fatal("third OAuth browser flow failed", third.StatusCode)
	}
	thirdStart, wire := post("/v1/oauth/signin-start", map[string]any{"mode": "token", "flowID": thirdFlow.FlowID, "provider": "reference-oidc", "callback": callback, "errorCallback": origin + "/social/error", "scopes": []string{"openid", "profile"}, "signupDisabled": true, "remember": false}, map[string]string{"Idempotency-Key": "reference-http-token-mfa-recovery"})
	var thirdStarted struct{ State, Nonce string }
	if thirdStart.StatusCode != 200 || json.Unmarshal(wire, &thirdStarted) != nil || len(thirdStarted.State) != 43 {
		t.Fatal("recovery token-mode initiation failed", thirdStart.StatusCode)
	}
	thirdToken := provider.platformIDToken(t, "stable-provider-subject", thirdStarted.Nonce)
	thirdOut, wire := post("/v1/oauth/signin-token", map[string]any{"state": thirdStarted.State, "idToken": string(thirdToken), "audience": referencePlatformAudience}, map[string]string{"Idempotency-Key": "reference-signin-token-mfa-recovery"})
	clear(thirdToken)
	var thirdChallenge struct {
		Status, ChallengeID string
		ChallengeMethods    []string
	}
	thirdProof := thirdOut.Header.Get("X-MFA-Token")
	if thirdOut.StatusCode != 200 || json.Unmarshal(wire, &thirdChallenge) != nil || thirdChallenge.Status != "mfa_required" || thirdProof == "" || !slices.Contains(thirdChallenge.ChallengeMethods, "recovery-code") {
		t.Fatal("the recovery signin did not offer a recovery code", thirdOut.StatusCode, string(wire))
	}
	recoverWith := func(command, variant, code string) (*http.Response, []byte) {
		t.Helper()
		headers := map[string]string{}
		if variant != "" {
			headers["X-MFA-Variant"] = variant
		}
		return post("/v1/mfa/recovery-use", map[string]any{"commandID": command, "preAuthID": thirdFlow.FlowID, "continuationID": thirdChallenge.ChallengeID, "token": thirdProof, "recoveryCode": code, "callbackURL": callback}, headers)
	}
	recover := func(command, variant string) (*http.Response, []byte) {
		t.Helper()
		return recoverWith(command, variant, recoveryCode)
	}
	if missing, _ := recover("CQkJCQkJCQkJCQkJCQkJCQ", ""); missing.StatusCode == http.StatusOK || sessions() != before+1 {
		t.Fatal("recovery-use without X-MFA-Variant: oauth reached the OAuth owner", missing.StatusCode)
	}
	// Another signin's browser never completes this continuation: the fence
	// refuses it before any recovery-code charge, so the code stays usable.
	crossed, _ := post("/v1/mfa/recovery-use", map[string]any{"commandID": "DAwMDAwMDAwMDAwMDAwMDA", "preAuthID": flow.FlowID, "continuationID": thirdChallenge.ChallengeID, "token": thirdProof, "recoveryCode": recoveryCode, "callbackURL": callback}, map[string]string{"X-MFA-Variant": "oauth"})
	if crossed.StatusCode == http.StatusOK || len(crossed.Cookies()) != 0 || sessions() != before+1 {
		t.Fatal("an OAuth recovery continuation completed with another signin's browser", crossed.StatusCode)
	}
	// A wrong, well-formed code is the counted generic denial, never an
	// outage: a non-200 check alone could hide an unavailable recovery
	// counter reservation.
	last := recoveryCode[len(recoveryCode)-1]
	substitute := recoveryCode[0]
	if substitute == last {
		substitute = recoveryCode[strings.IndexFunc(recoveryCode, func(r rune) bool { return byte(r) != last })]
	}
	wrongRecovery, wrongWire := recoverWith("Dg4ODg4ODg4ODg4ODg4ODg", "oauth", recoveryCode[:len(recoveryCode)-1]+string(substitute))
	var recoveryRefused struct {
		SignedIn      bool
		CommitOutcome string
		Error         string
	}
	if wrongRecovery.StatusCode != http.StatusForbidden || json.Unmarshal(wrongWire, &recoveryRefused) != nil || recoveryRefused.SignedIn || recoveryRefused.Error != "denied" || recoveryRefused.CommitOutcome != "not_committed" || len(wrongRecovery.Cookies()) != 0 || sessions() != before+1 {
		t.Fatal("a wrong recovery code was not the generic denial", wrongRecovery.StatusCode, string(wrongWire))
	}
	recovered, wire := recover("CgoKCgoKCgoKCgoKCgoKCg", "oauth")
	var recoveredOut struct {
		SignedIn  bool
		SessionID string
	}
	if recovered.StatusCode != 200 || json.Unmarshal(wire, &recoveredOut) != nil || !recoveredOut.SignedIn || recoveredOut.SessionID == "" || len(recovered.Cookies()) == 0 {
		t.Fatal("a recovery code did not complete the OAuth signin", recovered.StatusCode, string(wire))
	}
	if sessions() != before+2 {
		t.Fatal("OAuth recovery-code completion did not issue exactly one session")
	}
	if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT record->'Authentication'->'Proof'->>'Method',record->'Authentication'->'Proof'->>'Purpose' FROM session_store.sessions WHERE tenant_id=$1 AND session_id=$2`, otpTenant, recoveredOut.SessionID).Scan(&method, &purpose); err != nil || method != "oauth" || purpose != "identity.oauth.mfa-primary" {
		t.Fatal("the recovery-code session lost its OAuth MFA primary provenance", method, purpose, err)
	}
	// The recovery code was burnt: the same code cannot complete again.
	if again, _ := recover("CwsLCwsLCwsLCwsLCwsLCw", "oauth"); again.StatusCode == http.StatusOK || sessions() != before+2 {
		t.Fatal("a consumed OAuth recovery continuation completed again", again.StatusCode)
	}
	completed := before + 2
	if c.HTTPSocialOAuth.Popup {
		if len(recoveryCodes) < 3 {
			t.Fatal("the popup MFA journey needs a third unspent recovery code", len(recoveryCodes))
		}
		provePopupMFAHTTP(t, base, endpoint, origin, callback, factor, secret, recoveryCodes[2], d, sessions, completed)
		completed += 2
	}
	proveRedirectMFAHandoffHTTP(t, base, endpoint, origin, callback, factor, secret, recoveryCodes[1], d, sessions, completed)
}

// unspentTOTPCode is the first TOTP step after the factor's last spent one,
// once the database clock admits it within skew: database time, never the
// test's clock.
func unspentTOTPCode(t *testing.T, d reference.ReferenceDependencies, factor mfa.FactorID, secret []byte) string {
	t.Helper()
	for range 70 {
		var last, now int64
		if err := d.PostgreSQL.Raw().QueryRow(t.Context(), `SELECT last_step, floor(extract(epoch from clock_timestamp())/30)::bigint FROM identity_mfa.totp_factors WHERE factor_id=$1`, string(factor)).Scan(&last, &now); err != nil {
			t.Fatal("factor step unavailable", err)
		}
		if now+1 > last {
			return passwordMFAFixtureCode(secret, time.Unix((last+1)*30, 0))
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatal("no unspent TOTP step became admissible")
	return ""
}

// startRedirectMFAHandoff runs one redirect signin of the enrolled user up
// to the handoff: a 303 to the app callback carrying the continuation, the
// bearer only in the handoff cookie, which the browser's jar now holds.
func startRedirectMFAHandoff(t *testing.T, base *http.Client, endpoint, origin, callback, key string, sessions func() int, before int) (*referencePopupBrowser, url.Values, *http.Cookie, string) {
	t.Helper()
	b := newReferencePopupBrowser(t, t.Context(), base, endpoint, origin)
	start := b.post("/v1/oauth/signin-start", origin, map[string]any{"flowID": b.flowID, "provider": "reference-oidc", "callback": callback, "errorCallback": origin + "/social/error", "scopes": []string{"openid", "profile"}, "signupDisabled": true, "remember": false}, map[string]string{"Idempotency-Key": key})
	var started struct{ RedirectURI string }
	err := json.NewDecoder(start.Body).Decode(&started)
	_ = start.Body.Close()
	if start.StatusCode != http.StatusOK || err != nil || started.RedirectURI == "" {
		t.Fatal("redirect-mode initiation failed", start.StatusCode, err)
	}
	authorization := b.get(started.RedirectURI)
	_ = authorization.Body.Close()
	if authorization.StatusCode != http.StatusSeeOther {
		t.Fatal("the provider did not navigate back", authorization.StatusCode)
	}
	callbackURL := authorization.Header.Get("Location")
	landed := b.get(callbackURL)
	_ = landed.Body.Close()
	target, err := url.Parse(landed.Header.Get("Location"))
	if landed.StatusCode != http.StatusSeeOther || err != nil || target.String() == "" {
		t.Fatal("the redirect callback did not hand the challenge off", landed.StatusCode)
	}
	q := target.Query()
	if strings.Split(target.String(), "?")[0] != callback || q.Get("status") != "mfa_required" || q.Get("challengeID") == "" || q.Get("challengeMethods") != "recovery-code totp" || q.Get("challengeExpiresAt") == "" || sessions() != before {
		t.Fatal("the handoff redirect lost the continuation or issued a session", target.String())
	}
	var handoff *http.Cookie
	for _, cookie := range landed.Cookies() {
		if cookie.Name == "__Secure-identity_mfa_handoff" {
			handoff = cookie
		} else if cookie.Name != "__Host-identity_oauth_state" && strings.Contains(cookie.Name, "session") {
			t.Fatal("the handoff issued a session cookie", cookie.Name)
		}
	}
	if handoff == nil || handoff.Value == "" || handoff.Path != "/v1/mfa" || handoff.Domain != "" || !handoff.Secure || !handoff.HttpOnly || handoff.SameSite != http.SameSiteLaxMode || handoff.MaxAge < 1 || handoff.MaxAge > 300 || strings.Contains(target.String(), handoff.Value) {
		t.Fatal("the handoff cookie is missing or weakened", handoff)
	}
	return b, q, handoff, callbackURL
}

// completeMFAHandoffWithRecoveryCode completes a handed-off OAuth MFA
// continuation with a recovery code: recovery-use with X-MFA-Variant: oauth
// and no body token, the bearer coming from the browser's handoff cookie.
// It signs in once and clears the cookie; the spent continuation then issues
// nothing: its replay is a definite 403 denied with commitOutcome none.
func completeMFAHandoffWithRecoveryCode(t *testing.T, b *referencePopupBrowser, origin, callback string, q url.Values, handoff *http.Cookie, recoveryCode string, sessions func() int, before int) {
	t.Helper()
	recover := func(command string) (*http.Response, []byte) {
		t.Helper()
		out := b.post("/v1/mfa/recovery-use", origin, map[string]any{"commandID": command, "preAuthID": b.flowID, "continuationID": q.Get("challengeID"), "recoveryCode": recoveryCode, "callbackURL": callback}, map[string]string{"X-MFA-Variant": "oauth"})
		wire, err := io.ReadAll(out.Body)
		_ = out.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		return out, wire
	}
	done, wire := recover("FxcXFxcXFxcXFxcXFxcXFw")
	var signed struct{ SignedIn bool }
	if done.StatusCode != http.StatusOK || json.Unmarshal(wire, &signed) != nil || !signed.SignedIn || sessions() != before+1 {
		t.Fatal("the handoff cookie did not complete the continuation with a recovery code", done.StatusCode, string(wire))
	}
	cleared := false
	for _, set := range done.Header.Values("Set-Cookie") {
		cleared = cleared || strings.HasPrefix(set, "__Secure-identity_mfa_handoff=;") && strings.Contains(set, "Max-Age=0")
	}
	if !cleared {
		t.Fatal("the recovery-code sign-in did not clear the handoff cookie")
	}
	// Replay protection: the same browser presents the spent bearer again in
	// its handoff cookie with the same code.
	mfaPath, err := url.Parse(b.endpoint + "/v1/mfa")
	if err != nil {
		t.Fatal(err)
	}
	b.client.Jar.SetCookies(mfaPath, []*http.Cookie{{Name: handoff.Name, Value: handoff.Value, Path: "/v1/mfa", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}})
	again, againWire := recover("GBgYGBgYGBgYGBgYGBgYGA")
	var replayed struct {
		SignedIn      bool
		CommitOutcome string
		Error         string
	}
	if json.Unmarshal(againWire, &replayed) != nil || again.StatusCode != http.StatusForbidden || replayed.Error != "denied" || replayed.CommitOutcome != "none" || replayed.SignedIn || sessions() != before+1 {
		t.Fatal("a spent recovery-code continuation was not the pinned replay refusal", again.StatusCode, string(againWire))
	}
}

// proveRedirectMFAHandoffHTTP signs the enrolled user in through the redirect
// callback: it answers a 303 to the app callback carrying status=mfa_required
// and the continuation, never the bearer, which goes only into the Secure
// HttpOnly Lax handoff cookie scoped to /v1/mfa. The browser sends that
// cookie to the oauth TOTP arm with no body token, another browser is
// refused, and the sign-in clears the cookie.
func proveRedirectMFAHandoffHTTP(t *testing.T, base *http.Client, endpoint, origin, callback string, factor mfa.FactorID, secret []byte, recoveryCode string, d reference.ReferenceDependencies, sessions func() int, before int) {
	t.Helper()
	b, q, handoff, callbackURL := startRedirectMFAHandoff(t, base, endpoint, origin, callback, "reference-redirect-mfa", sessions, before)
	// Replaying the provider's callback hands off no second bearer.
	again := b.get(callbackURL)
	_ = again.Body.Close()
	for _, cookie := range again.Cookies() {
		if cookie.Name == "__Secure-identity_mfa_handoff" && cookie.Value != "" {
			t.Fatal("a replayed redirect callback handed off a second bearer")
		}
	}
	if sessions() != before {
		t.Fatal("a replayed redirect callback issued a session")
	}
	code := unspentTOTPCode(t, d, factor, secret)
	verify := func(browser *referencePopupBrowser, command string) *http.Response {
		t.Helper()
		return browser.post("/v1/mfa/totp-verify", origin, map[string]any{"commandID": command, "preAuthID": b.flowID, "challengeID": q.Get("challengeID"), "factorID": string(factor), "code": code, "callbackURL": callback, "trustDevice": false}, map[string]string{"X-MFA-Variant": "oauth"})
	}
	// Another browser holds neither the handoff cookie nor this flow.
	other := newReferencePopupBrowser(t, t.Context(), base, endpoint, origin)
	crossed := verify(other, "EhISEhISEhISEhISEhISEg")
	_ = crossed.Body.Close()
	if crossed.StatusCode == http.StatusOK || sessions() != before {
		t.Fatal("another browser completed the redirect MFA continuation", crossed.StatusCode)
	}
	// A stolen handoff cookie without its flow: the same bearer in another
	// browser is refused by the consumed-browser fence before the code is
	// compared, so the flow's own browser still completes with that code.
	thief := newReferencePopupBrowser(t, t.Context(), base, endpoint, origin)
	target, err := url.Parse(endpoint + "/v1/mfa/totp-verify")
	if err != nil {
		t.Fatal(err)
	}
	thief.client.Jar.SetCookies(target, []*http.Cookie{{Name: handoff.Name, Value: handoff.Value, Path: "/v1/mfa", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}})
	stolen := verify(thief, "FBQUFBQUFBQUFBQUFBQUFA")
	stolenWire, err := io.ReadAll(stolen.Body)
	_ = stolen.Body.Close()
	var stolenOut struct {
		SignedIn      bool
		CommitOutcome string
		Error         string
	}
	// The bearer reached the owner, so only the consumed-browser fence can
	// refuse it: the 403 denial before any command runs (commitOutcome none), not the
	// 400 a request without any bearer gets.
	if err != nil || stolen.StatusCode != http.StatusForbidden || json.Unmarshal(stolenWire, &stolenOut) != nil || stolenOut.SignedIn || stolenOut.Error != "denied" || stolenOut.CommitOutcome != "none" || len(stolen.Cookies()) > 1 || sessions() != before {
		t.Fatal("a stolen handoff cookie was not refused by the consumed-browser fence", stolen.StatusCode, string(stolenWire))
	}
	// The browser's own jar sends the handoff cookie to /v1/mfa.
	done := verify(b, "ExMTExMTExMTExMTExMTEw")
	doneWire, err := io.ReadAll(done.Body)
	_ = done.Body.Close()
	var signed struct{ SignedIn bool }
	if err != nil || done.StatusCode != http.StatusOK || json.Unmarshal(doneWire, &signed) != nil || !signed.SignedIn || sessions() != before+1 {
		t.Fatal("the redirect browser did not complete its MFA continuation from the handoff cookie", done.StatusCode, string(doneWire))
	}
	cleared := false
	for _, set := range done.Header.Values("Set-Cookie") {
		cleared = cleared || strings.HasPrefix(set, "__Secure-identity_mfa_handoff=;") && strings.Contains(set, "Max-Age=0")
	}
	if !cleared {
		t.Fatal("the sign-in did not clear the handoff cookie")
	}
	// A second redirect signin completes with a recovery code from its
	// handoff cookie.
	recovering, rq, recoveringHandoff, _ := startRedirectMFAHandoff(t, base, endpoint, origin, callback, "reference-redirect-mfa-recovery", sessions, before+1)
	completeMFAHandoffWithRecoveryCode(t, recovering, origin, callback, rq, recoveringHandoff, recoveryCode, sessions, before+1)
}

// provePopupMFAHTTP signs the enrolled user in through popup complete: the
// commit answers mfa_required with the one-time bearer and no session, a
// replay is 409 with no second bearer, another browser cannot complete the
// continuation, and the popup flow's own browser completes it with TOTP.
func provePopupMFAHTTP(t *testing.T, base *http.Client, endpoint, origin, callback string, factor mfa.FactorID, secret []byte, recoveryCode string, d reference.ReferenceDependencies, sessions func() int, before int) {
	t.Helper()
	b := newReferencePopupBrowser(t, t.Context(), base, endpoint, origin)
	start := b.start("reference-popup-mfa")
	popupCallback, _ := b.authorize(start)
	page := b.page(popupCallback, "")
	if page["channel"] != start.channel || page["result"] == "" || page["error"] != "" {
		t.Fatal("the popup page did not carry its sealed result")
	}
	completed := b.complete(origin, start.channel, page["result"], start.ack, nil)
	wire, err := io.ReadAll(completed.Body)
	_ = completed.Body.Close()
	var challenge struct {
		Status           string
		ChallengeID      string
		ChallengeMethods []string
	}
	proof := completed.Header.Get("X-MFA-Token")
	if err != nil || completed.StatusCode != http.StatusOK || json.Unmarshal(wire, &challenge) != nil || challenge.Status != "mfa_required" || challenge.ChallengeID == "" || !slices.Equal(challenge.ChallengeMethods, []string{"recovery-code", "totp"}) || proof == "" || strings.Contains(string(wire), proof) || len(completed.Cookies()) != 0 || sessions() != before {
		t.Fatal("popup complete did not hand the enrolled user's challenge to the opener", completed.StatusCode, string(wire))
	}
	replay := b.complete(origin, start.channel, page["result"], start.ack, nil)
	if replay.Header.Get("X-MFA-Token") != "" {
		t.Fatal("a replayed popup completion repeated the MFA bearer")
	}
	referencePopupRefused(t, replay, http.StatusConflict, "replayed", "a completed popup MFA transaction completed again")
	// The signin-token journey already spent the factor's admissible steps.
	value := unspentTOTPCode(t, d, factor, secret)
	verify := func(browser *referencePopupBrowser, command string) *http.Response {
		t.Helper()
		return browser.post("/v1/mfa/totp-verify", origin, map[string]any{"commandID": command, "preAuthID": b.flowID, "challengeID": challenge.ChallengeID, "factorID": string(factor), "token": proof, "code": value, "callbackURL": callback, "trustDevice": false}, map[string]string{"X-MFA-Variant": "oauth"})
	}
	// Another browser holds a different flow cookie: the consumed-browser
	// fence refuses it before the code is compared or spent.
	other := newReferencePopupBrowser(t, t.Context(), base, endpoint, origin)
	crossed := verify(other, "EBAQEBAQEBAQEBAQEBAQEA")
	_ = crossed.Body.Close()
	if crossed.StatusCode == http.StatusOK || len(crossed.Cookies()) != 0 || sessions() != before {
		t.Fatal("another browser completed the popup MFA continuation", crossed.StatusCode)
	}
	done := verify(b, "EREREREREREREREREREREQ")
	doneWire, err := io.ReadAll(done.Body)
	_ = done.Body.Close()
	var signed struct{ SignedIn bool }
	if err != nil || done.StatusCode != http.StatusOK || json.Unmarshal(doneWire, &signed) != nil || !signed.SignedIn || len(done.Cookies()) == 0 || sessions() != before+1 {
		t.Fatal("the popup flow's browser did not complete its MFA continuation with TOTP", done.StatusCode, string(doneWire))
	}
	provePopupMFARecoveryHTTP(t, base, endpoint, origin, callback, recoveryCode, sessions, before+1)
}

// provePopupMFARecoveryHTTP completes a second popup signin's OAuth MFA
// continuation with a recovery code: recovery-use with X-MFA-Variant: oauth,
// the popup's X-MFA-Token as the body token and the challenge ID as the
// continuation. It signs in once; presenting the spent bearer again is a
// definite 403 denied with commitOutcome none.
func provePopupMFARecoveryHTTP(t *testing.T, base *http.Client, endpoint, origin, callback, recoveryCode string, sessions func() int, before int) {
	t.Helper()
	b := newReferencePopupBrowser(t, t.Context(), base, endpoint, origin)
	start := b.start("reference-popup-mfa-recovery")
	popupCallback, _ := b.authorize(start)
	page := b.page(popupCallback, "")
	if page["channel"] != start.channel || page["result"] == "" || page["error"] != "" {
		t.Fatal("the recovery popup page did not carry its sealed result")
	}
	completed := b.complete(origin, start.channel, page["result"], start.ack, nil)
	wire, err := io.ReadAll(completed.Body)
	_ = completed.Body.Close()
	var challenge struct {
		Status      string
		ChallengeID string
	}
	proof := completed.Header.Get("X-MFA-Token")
	if err != nil || completed.StatusCode != http.StatusOK || json.Unmarshal(wire, &challenge) != nil || challenge.Status != "mfa_required" || challenge.ChallengeID == "" || proof == "" || sessions() != before {
		t.Fatal("popup complete did not hand the recovery journey's challenge to the opener", completed.StatusCode, string(wire))
	}
	recover := func(command string) (*http.Response, []byte) {
		t.Helper()
		out := b.post("/v1/mfa/recovery-use", origin, map[string]any{"commandID": command, "preAuthID": b.flowID, "continuationID": challenge.ChallengeID, "token": proof, "recoveryCode": recoveryCode, "callbackURL": callback}, map[string]string{"X-MFA-Variant": "oauth"})
		body, err := io.ReadAll(out.Body)
		_ = out.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		return out, body
	}
	done, doneWire := recover("GRkZGRkZGRkZGRkZGRkZGQ")
	var signed struct{ SignedIn bool }
	if done.StatusCode != http.StatusOK || json.Unmarshal(doneWire, &signed) != nil || !signed.SignedIn || len(done.Cookies()) == 0 || sessions() != before+1 {
		t.Fatal("the popup flow's browser did not complete its MFA continuation with a recovery code", done.StatusCode, string(doneWire))
	}
	again, againWire := recover("GhoaGhoaGhoaGhoaGhoaGg")
	var replayed struct {
		SignedIn      bool
		CommitOutcome string
		Error         string
	}
	if json.Unmarshal(againWire, &replayed) != nil || again.StatusCode != http.StatusForbidden || replayed.Error != "denied" || replayed.CommitOutcome != "none" || replayed.SignedIn || len(again.Cookies()) != 0 || sessions() != before+1 {
		t.Fatal("a spent popup recovery-code continuation was not the pinned replay refusal", again.StatusCode, string(againWire))
	}
}
