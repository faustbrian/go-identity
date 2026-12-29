//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- RFC 6238 test vector algorithm, not a security boundary.
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	"github.com/faustbrian/go-identity/reference"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// TestReferencePostgresConfiguredOIDCSigninTokenMFAHTTP signs a linked user
// with a confirmed TOTP factor in through signin-token: the signin answers
// mfa_required with a reveal-once continuation, and only TOTP completion
// with X-MFA-Variant: oauth issues the session.
func TestReferencePostgresConfiguredOIDCSigninTokenMFAHTTP(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, socialOIDCHTTPSigninToken: true, socialOIDCSigninTokenMFA: true, mfaEnrollment: true}, true)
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
	c.SocialOAuth.Signin.MFA = &reference.SocialOAuthMFAConfiguration{
		Challenge:  oauthpg.SigninMFAConfig{AllowedMethods: []string{"totp"}, Lifetime: time.Minute, MaxAttempts: 3, IssuerURL: c.SocialOAuth.Origin, Issuer: issuer, Custody: c.PasswordSignup.Preparation},
		Completion: reference.MagicLinkTOTPConfiguration{MaximumDuration: c.OTP.Timeout, ConfigurationID: "reference-oauth-totp-v1", PolicyID: "oauth-totp", Counters: counters, RiskKeys: c.OTP.RiskKeys, ComparisonKey: [32]byte{196}, ComparisonKeyVersion: 1, ActiveEnvelopeKeyID: "issue-envelope"},
	}
	c.HTTPMFA = &reference.HTTPMFAConfiguration{OAuthTOTPVerify: true, ActorID: c.SocialOAuth.Signin.ActorID, PolicyRevision: authorization.Revision(c.SocialOAuth.Coordinator.AdmissionPolicy.PolicyVersion), VerificationNamespace: "reference-oauth-totp-http", VerificationKey: [32]byte{187}}
}

// proveReferenceSocialSigninTokenMFAHTTP drives the composed public server:
// a signin-token for the MFA-enrolled linked user issues no session, its
// fresh mfa_required reveals the continuation once, a wrong code is refused
// and the right code with X-MFA-Variant: oauth issues the session.
func proveReferenceSocialSigninTokenMFAHTTP(t *testing.T, ctx context.Context, base *http.Client, endpoint, origin string, provider *referenceSocialOIDCIssuer, user identity.UserID, c reference.StoreConfiguration, d reference.ReferenceDependencies, server *reference.Server) {
	t.Helper()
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
	seedOAuthMFATOTP(t, ctx, c, d, user)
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
	if out.StatusCode != 200 || json.Unmarshal(wire, &challenge) != nil || challenge.Status != "mfa_required" || challenge.Replayed || len(challenge.ChallengeMethods) != 1 || challenge.ChallengeMethods[0] != "totp" || proofWire == "" || len(out.Cookies()) != 0 {
		t.Fatal("an MFA-enrolled signin-token did not answer a fresh continuation", out.StatusCode, string(wire))
	}
	if strings.Contains(string(wire), proofWire) || sessions() != before {
		t.Fatal("the continuation leaked its bearer or issued a session")
	}
	// The same key and token replay the continuation without its bearer.
	again, wire := post("/v1/oauth/signin-token", signin, map[string]string{"Idempotency-Key": "reference-signin-token-mfa"})
	var replay struct {
		Status      string
		Replayed    bool
		ChallengeID string
	}
	if again.StatusCode != 200 || json.Unmarshal(wire, &replay) != nil || replay.Status != "mfa_required" || !replay.Replayed || replay.ChallengeID != challenge.ChallengeID || again.Header.Get("X-MFA-Token") != "" || len(again.Cookies()) != 0 {
		t.Fatal("a replayed signin-token did not name the same continuation without its bearer", again.StatusCode, string(wire))
	}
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
	// Install the RFC 6238 test secret under the factor's own encryption
	// context, as the native enrollment owner would.
	proof, err := capability.ParseProof(proofWire, capability.DefaultLimits())
	if err != nil {
		t.Fatal("continuation bearer malformed", err)
	}
	verifier, err := capability.NewService(c.SocialOAuth.Signin.MFA.Challenge.Issuer.Crypto)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := verifier.Verify(ctx, proof, "identity.mfa.complete", c.SocialOAuth.Signin.MFA.Challenge.Issuer.Audience)
	if err != nil {
		t.Fatal("continuation signature", err)
	}
	factors, err := mfapg.NewTOTPFactorReader(d.PostgreSQL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := factors.Read(ctx, grant, c.SocialOAuth.Origin, "AwMDAwMDAwMDAwMDAwMDAw")
	if err != nil {
		t.Fatal("owned enrollment snapshot", err)
	}
	binding, err := snapshot.EncryptionContext()
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(d.EnvelopeKeys)
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("12345678901234567890")
	defer clear(secret)
	sealed, err := crypto.Encrypt(ctx, envelope.EncryptRequest{KeyReference: "issue-envelope", Context: binding, Plaintext: secret})
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := sealed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.PostgreSQL.Raw().Exec(ctx, `UPDATE identity_mfa.totp_factors SET encrypted_secret=$1 WHERE tenant_id=$2 AND factor_id=$3`, ciphertext, otpTenant, "AwMDAwMDAwMDAwMDAwMDAw"); err != nil {
		t.Fatal(err)
	}
	clear(ciphertext)
	code := func(offset int64) string {
		var step [8]byte
		binary.BigEndian.PutUint64(step[:], uint64(time.Now().Unix()/30+offset))
		h := hmac.New(sha1.New, secret)
		_, _ = h.Write(step[:])
		digest := h.Sum(nil)
		at := int(digest[len(digest)-1] & 15)
		value := (binary.BigEndian.Uint32(digest[at:at+4]) & 0x7fffffff) % 1000000
		return fmt.Sprintf("%06d", value)
	}
	verifyWith := func(command, variant, value, flowID, challengeID, proof string) (*http.Response, []byte) {
		t.Helper()
		headers := map[string]string{}
		if variant != "" {
			headers["X-MFA-Variant"] = variant
		}
		return post("/v1/mfa/totp-verify", map[string]any{"commandID": command, "preAuthID": flowID, "challengeID": challengeID, "factorID": "AwMDAwMDAwMDAwMDAwMDAw", "token": proof, "code": value, "callbackURL": callback, "trustDevice": false}, headers)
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
	done, wire := verify("BwcHBwcHBwcHBwcHBwcHBw", "oauth", code(0))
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
}
