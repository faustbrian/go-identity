//go:build integration

package postgres

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"testing"
	"time"

	coreoidc "github.com/coreos/go-oidc/v3/oidc"
	auth "github.com/faustbrian/go-authentication/v2"
	identifier "github.com/faustbrian/go-identifier/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/oauth/onetap"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// Only signing-key distribution and the documented velocity boundary are local
// test seams. Directory creation, MFA initialization, original browser/grant,
// signed claims, admission, session, audit, lifecycle and retry use real owners.
func TestOneTapAssertionSignupAtomicFirstAccountAndDenials(t *testing.T) {
	ctx, pool, previous, _, completionConfig, signing, config := oneTapNativeCallbackFixtureWithStart(t, true)
	for _, source := range []migrations.Source{
		kernel.IdentifierNormalizationMigrationSource{Base: kernel.MigrationSource{}, Version: 70},
		kernel.IdentifierMutationMigrationSource{Base: kernel.MigrationSource{}, Version: 71},
		mfapg.OneTapSignupMigrationSource{Base: mfapg.MigrationSource{Version: 54}, Version: 73, ValidationVersion: 74},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if step.Version() >= 70 {
				if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
					t.Fatal("install signup prerequisite", step.Name(), err)
				}
			}
		}
	}
	subjectHistory, err := (kernel.SSOOIDCSubjectAvailabilityMigrationSource{Base: kernel.MigrationSource{}, Version: 72}).LoadOffline(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, subjectHistory[len(subjectHistory)-1].UpSQL()); err != nil {
		t.Fatal(err)
	}
	// Linux clocks carry nanoseconds; PostgreSQL keeps microseconds. Pin a
	// sub-microsecond clock so the callback deadline proves its truncation.
	config.Issuance.Clock = oneTapSubMicrosecondClock{}
	provider, err := oauth.NewOIDCProviderWithClaims(oauth.OIDCConfig{ID: "test-issuer", Version: 7, Issuer: "https://issuer.example", AuthorizationEndpoint: "https://issuer.example/authorize", TokenEndpoint: "https://issuer.example/token", RedirectURI: oneTapStartOrigin + "/assertion/callback", ClientID: "onetap-original-client", ClientSecret: []byte("unused-test-secret"), ClientAuthentication: oauth.ClientSecretPost, Scopes: []string{"openid", "email"}, Algorithms: []string{"RS256"}, Clock: config.Issuance.Clock, Timeout: time.Second, KeySet: &coreoidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&signing.PublicKey}}}, oauth.OIDCClaimProjectionConfig{Names: []string{"email", "email_verified"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.Close)
	config.Provider = provider
	profile, err := identifier.NewNormalizationProfile(identifier.NormalizationProfileSpec{ID: "onetap-email-v1", Version: 1, Unicode: identifier.UnicodeNormalizationNFC, CaseFold: true, MaximumBytes: 4096})
	if err != nil {
		t.Fatal(err)
	}
	address, err := email.NewAddressParser(email.AddressPolicy{MaximumBytes: 4096, Canonicalization: profile, PreserveDisplay: true})
	if err != nil {
		t.Fatal(err)
	}
	start, complete, err := NewAssertionOneTapSignupServices(pool, OneTapSignupConfig{Start: config, Completion: completionConfig, Address: address, Domain: kernel.OAuthSignupDomainConfig{ComparisonProfile: "onetap-email-v1", CurrentIdentifierKeyVersion: 1, RetainedIdentifierKeys: map[uint32][32]byte{1: {91}}}, PolicyVersion: 3})
	if err != nil {
		var invalid identity.InvalidInputError
		errors.As(err, &invalid)
		t.Fatal("construct explicit first-account pair", invalid.Field, err)
	}
	if start.profile == previous.profile {
		t.Fatal("signup borrowed existing-linked profile authority")
	}
	if derived, err := start.profileAt(config.Issuance.PolicyVersion); err != nil || derived != start.profile {
		t.Fatal("the derived current-version signup profile is not the service profile", err)
	}
	if linked, err := NewAssertionOneTapCompletionService(start, completionConfig); err == nil || linked != nil {
		t.Fatal("signup Start enabled existing-linked fallback")
	}
	request := func(key, subject, mail string, verified bool) (OneTapBrowserStart, OneTapAssertionCallbackRequest) {
		t.Helper()
		_, input := oneTapStartIntegrationRequest(t, key)
		started, err := start.Start(ctx, input)
		flow, ok := started.Browser()
		if err != nil || !ok {
			t.Fatal("start original signup flow", err)
		}
		cookie, err := flow.Token.Reveal()
		if err != nil {
			t.Fatal(err)
		}
		return flow, OneTapAssertionCallbackRequest{FlowID: flow.FlowID, FlowCookie: auth.NewBearerCredential(cookie), Network: netip.MustParseAddr("192.0.2.19"), Device: "trusted-onetap-signup-browser", Callback: onetap.AssertionCallback{Origin: flow.Origin, CSRFCookies: []string{"signup-csrf"}, CSRFBody: []string{"signup-csrf"}, Assertion: oauth.SignedAssertion{IDToken: oneTapSignupAssertion(t, signing, flow, subject, mail, verified)}}}
	}
	counts := func() [5]int {
		t.Helper()
		var result [5]int
		err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.users),(SELECT count(*) FROM identity.accounts),(SELECT count(*) FROM identity_mfa.factor_authorities),(SELECT count(*) FROM onetap_sessions.sessions),(SELECT count(*) FROM onetap_sessions.session_issuances)`).Scan(&result[0], &result[1], &result[2], &result[3], &result[4])
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	baseline := counts()
	unverifiedFlow, unverified := request("onetap-signup-unverified", "unverified-subject", "unverified@example.test", false)
	refused, err := complete.AssertionCallback(ctx, unverified)
	if err == nil || refused.Session.CommitOutcome != identity.CommitOutcomeNotCommitted {
		t.Fatal("signed unverified email did not settle terminal denial", refused.Session.CommitOutcome, err)
	}
	oneTapNativeCallbackNoDelivery(t, refused)
	var terminal, erased bool
	flowBytes, _ := base64.RawURLEncoding.DecodeString(string(unverifiedFlow.FlowID))
	commandBytes, _ := base64.RawURLEncoding.DecodeString(string(refused.Session.CommandID))
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT state='aborted' AND terminal_class='denied' AND preparation_ciphertext IS NULL FROM identity.commands WHERE command_id=$1),(SELECT proof_ciphertext IS NULL AND erased_at IS NOT NULL FROM onetap_oauth.onetap_callback_grants WHERE flow_id=$2)`, commandBytes, flowBytes).Scan(&terminal, &erased); err != nil || !terminal || !erased {
		t.Fatal("refusal lost original terminal receipt or grant erasure", err)
	}
	retry, _ := complete.AssertionCallback(ctx, unverified)
	oneTapNativeCallbackNoDelivery(t, retry)
	var deniedEffects bool
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*)=1 FROM audit.identity_command_bindings WHERE command_id=$1) AND (SELECT count(*)=0 FROM public.identity_outbox_bindings WHERE command_id=$1)`, commandBytes).Scan(&deniedEffects); err != nil || !deniedEffects {
		t.Fatal("unverified denial/retry lost its sole audit or created lifecycle effects", err)
	}
	if counts() != baseline {
		t.Fatal("unverified denial or retry created identity/session authority")
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version) VALUES($1,'onetap-user','pending-mail','email','pending@example.test',false,false,1,1,1)`, oneTapStartTenant); err != nil {
		t.Fatal(err)
	}
	_, pending := request("onetap-signup-pending", "new-pending-subject", "pending@example.test", true)
	denied, err := complete.AssertionCallback(ctx, pending)
	if err == nil || denied.Session.CommitOutcome != identity.CommitOutcomeNotCommitted {
		t.Fatal("pending mailbox became signup or incumbent signin", err)
	}
	oneTapNativeCallbackNoDelivery(t, denied)
	retry, _ = complete.AssertionCallback(ctx, pending)
	oneTapNativeCallbackNoDelivery(t, retry)
	if retry.Session.CommandID != denied.Session.CommandID || retry.Session.CommitOutcome != identity.CommitOutcomeNotCommitted {
		t.Fatal("pending mailbox retry changed its original terminal outcome")
	}
	if counts() != baseline {
		t.Fatal("pending mailbox denial created or linked an identity")
	}
	flow, happy := request("onetap-signup-happy", "fresh-signup-subject", "Fresh@Example.Test", true)
	_, original, _, err := start.readOneTapCallbackBrowser(ctx, flow.FlowID, happy.FlowCookie, complete.config.FlowKeys)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := start.loadOneTapCallbackGrant(ctx, original)
	if err != nil {
		t.Fatal(err)
	}
	foreign := happy
	foreign.Callback.CSRFBody = []string{"foreign-csrf"}
	denied, err = complete.AssertionCallback(ctx, foreign)
	if err == nil {
		t.Fatal("foreign CSRF created an account")
	}
	oneTapNativeCallbackNoDelivery(t, denied)
	result, err := complete.AssertionCallback(ctx, happy)
	if err != nil || result.Session.CommitOutcome != identity.CommitOutcomeCommitted || result.Session.Replayed {
		t.Fatal("original One Tap signup did not commit", result.Session.CommitOutcome, err)
	}
	spec, err := result.Session.Session.Bindings()
	if err != nil || spec.UserID == "onetap-user" || spec.UserID == "" || spec.Authentication.Proof.Subject != string(spec.UserID) {
		t.Fatal("signup did not authenticate the new exact identity", err)
	}
	if _, err := result.Session.Token.Reveal(); err != nil {
		t.Fatal("fresh signup bearer missing", err)
	}
	if _, err := result.CSRF.Reveal(); err != nil {
		t.Fatal("fresh signup CSRF missing", err)
	}
	var exact bool
	if err := pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity.users u JOIN identity.identifiers i USING(tenant_id,user_id) JOIN identity.accounts a USING(tenant_id,user_id) JOIN identity_mfa.factor_authorities m USING(tenant_id,user_id) WHERE u.tenant_id=$1 AND u.user_id=$2 AND u.version=1 AND i.canonical_value='fresh@example.test' AND i.verified AND i.normalization_profile='onetap-email-v1' AND a.provider='test-issuer' AND a.issuer='https://issuer.example' AND a.subject='fresh-signup-subject' AND a.linked AND m.version=1 AND m.active_factors=0 AND m.initialized_purpose='identity.oauth.onetap-callback' AND m.initialized_command_id=$3)`, oneTapStartTenant, string(spec.UserID), decodeOneTapCommandID(t, result.Session.CommandID)).Scan(&exact); err != nil || !exact {
		t.Fatal("new identity/mail/issuer/MFA lost original command binding", err)
	}
	var flowState string
	if err := pool.Raw().QueryRow(ctx, `SELECT state FROM onetap_sessions.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2`, oneTapStartTenant, string(flow.FlowID)).Scan(&flowState); err != nil || flowState != "consumed" {
		t.Fatal("signup did not consume original browser", err)
	}
	wanted := baseline
	wanted[0]++
	wanted[1]++
	wanted[2]++
	wanted[3]++
	wanted[4]++
	if counts() != wanted {
		t.Fatal("signup effects not exact", counts(), wanted)
	}
	oneTapNativeCallbackState(t, ctx, pool, flow.FlowID, grant.Grant.CapabilityID, result.Session.CommandID, true)
	retry, _ = complete.AssertionCallback(ctx, happy)
	oneTapNativeCallbackNoDelivery(t, retry)
	if counts() != wanted {
		t.Fatal("signup retry duplicated effects")
	}
	oneTapNativeCallbackState(t, ctx, pool, flow.FlowID, grant.Grant.CapabilityID, result.Session.CommandID, true)
}

func decodeOneTapCommandID(t *testing.T, id identity.CommandID) []byte {
	t.Helper()
	value, err := base64.RawURLEncoding.DecodeString(string(id))
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func oneTapSignupAssertion(t *testing.T, key *rsa.PrivateKey, flow OneTapBrowserStart, subject, mail string, verified bool) []byte {
	t.Helper()
	now := time.Now().UTC()
	payload, err := json.Marshal(map[string]any{"iss": "https://issuer.example", "sub": subject, "aud": flow.ClientID, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "nonce": flow.Nonce, "email": mail, "email_verified": verified})
	if err != nil {
		t.Fatal(err)
	}
	message := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT","kid":"test-key"}`)) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(message))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return []byte(message + "." + base64.RawURLEncoding.EncodeToString(signature))
}

// oneTapSubMicrosecondClock reports real time with a nanosecond remainder,
// as Linux clocks do, on every platform.
type oneTapSubMicrosecondClock struct{}

func (oneTapSubMicrosecondClock) Now() time.Time {
	return time.Now().Truncate(time.Microsecond).Add(123 * time.Nanosecond)
}
