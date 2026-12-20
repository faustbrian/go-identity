//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	coreoidc "github.com/coreos/go-oidc/v3/oidc"
	"github.com/faustbrian/go-identity/email"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/reference"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

func TestReferencePostgresConfiguredOneTapAssertionSignupHTTP(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, oneTapSignup: true}, true)
}

func TestReferencePostgresOneTapSignupUsernameMigratedReadiness(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, oneTapSignup: true, oneTapSignupReadiness: true, username: true}, true)
}

func proveReferenceOneTapSignupMigratedReadiness(t *testing.T, ctx context.Context, server *reference.Server, pool *database.Pool) {
	t.Helper()
	var successor bool
	if err := pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_constraint WHERE conrelid='identity_mfa.factor_authorities'::regclass AND conname='factor_authorities_initialized_purpose_onetap_v1' AND convalidated) AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_constraint WHERE conrelid='identity_mfa.factor_authorities'::regclass AND conname='factor_authorities_initialized_purpose_v3')`).Scan(&successor); err != nil || !successor {
		t.Fatal("selected native migration did not replace username factor predecessor", err)
	}
	if ready := server.Readiness(ctx); !ready.Ready {
		t.Fatal("fully migrated co-enabled signup graph is not ready", ready.Failures)
	}
	if _, err := pool.Raw().Exec(ctx, `ALTER TABLE identity_mfa.factor_authorities RENAME CONSTRAINT factor_authorities_initialized_purpose_onetap_v1 TO onetap_signup_fixture_missing`); err != nil {
		t.Fatal(err)
	}
	missing := server.Readiness(ctx)
	if _, err := pool.Raw().Exec(ctx, `ALTER TABLE identity_mfa.factor_authorities RENAME CONSTRAINT onetap_signup_fixture_missing TO factor_authorities_initialized_purpose_onetap_v1`); err != nil {
		t.Fatal(err)
	}
	if missing.Ready || !server.Readiness(ctx).Ready {
		t.Fatal("readiness did not fail closed on missing selected factor successor")
	}
}

func configureReferenceOneTapSignup(t *testing.T, c *reference.StoreConfiguration, origin string, signupReadiness bool) *rsa.PrivateKey {
	t.Helper()
	if signupReadiness {
		// This migration regression selects username signup, not its unrelated
		// signin, availability and rename policy owners.
		c.Username.Signin, c.Username.Availability, c.Username.Rename = false, nil, nil
		c.HTTPUsername.Signin, c.HTTPUsername.Availability, c.HTTPUsername.Rename = false, false, nil
	}
	signing := configureReferenceOneTapProfile(t, c, origin, true)
	provider, err := oauth.NewOIDCProviderWithClaims(oauth.OIDCConfig{ID: "reference-test-issuer", Version: 7, Issuer: "https://issuer.example", AuthorizationEndpoint: "https://issuer.example/authorize", TokenEndpoint: "https://issuer.example/token", RedirectURI: origin + "/assertion/callback", ClientID: "reference-onetap-client", ClientAuthentication: oauth.ClientSecretPost, ClientSecret: []byte("unused-test-only-secret"), Scopes: []string{"openid", "email"}, Algorithms: []string{"RS256"}, Clock: c.Session.Native.Execution.Clock, Timeout: time.Second, KeySet: &coreoidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&signing.PublicKey}}}, oauth.OIDCClaimProjectionConfig{Names: []string{"email", "email_verified"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.Close)
	c.OneTap.Start.Provider = provider
	c.OneTap.Signup = &reference.OneTapSignupConfiguration{PolicyVersion: 3}
	return signing
}

// Every request uses the real selected Reference HTTPS handlers and native
// owners. Only the neutral issuer signing-key distribution is a local seam.
func proveReferenceOneTapSignupTLS(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, baseClient *http.Client, endpoint, origin string, signing *rsa.PrivateKey) {
	t.Helper()
	client := *baseClient
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	call := func(method, path string, body any, key string, cookies []*http.Cookie) (*http.Response, []byte) {
		t.Helper()
		var input io.Reader
		if body != nil {
			wire, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			input = bytes.NewReader(wire)
		}
		req, err := http.NewRequestWithContext(ctx, method, endpoint+path, input)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", origin)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		for _, cookie := range cookies {
			req.AddCookie(cookie)
		}
		response, err := client.Do(req)
		if err != nil {
			t.Fatal("selected One Tap signup HTTPS request", err)
		}
		payload, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		closed := response.Body.Close()
		if err != nil || closed != nil || len(payload) > 16384 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("signup response lost bounded no-store policy")
		}
		return response, payload
	}
	counts := func() [6]int {
		t.Helper()
		var result [6]int
		schema := pgx.Identifier{c.Session.Native.Execution.Repository.Schema}.Sanitize()
		query := `SELECT (SELECT count(*) FROM identity.users WHERE tenant_id=$1),(SELECT count(*) FROM identity.accounts WHERE tenant_id=$1),(SELECT count(*) FROM identity.credential_references WHERE tenant_id=$1),(SELECT count(*) FROM identity_mfa.factor_authorities WHERE tenant_id=$1),(SELECT count(*) FROM ` + schema + `.sessions WHERE tenant_id=$1),(SELECT count(*) FROM ` + schema + `.session_issuances WHERE tenant_id=$1)`
		if err := deps.PostgreSQL.Raw().QueryRow(ctx, query, otpTenant).Scan(&result[0], &result[1], &result[2], &result[3], &result[4], &result[5]); err != nil {
			t.Fatal(err)
		}
		return result
	}
	baseline := counts()
	var validated bool
	if err := deps.PostgreSQL.Raw().QueryRow(ctx, `SELECT convalidated FROM pg_catalog.pg_constraint WHERE conname='factor_authorities_initialized_purpose_onetap_v1' AND conrelid='identity_mfa.factor_authorities'::regclass`).Scan(&validated); err != nil || !validated {
		t.Fatal("selected One Tap signup migration not validated", err)
	}
	preauth, _ := call(http.MethodPost, "/v1/session/preauth-issue", map[string]string{"method": "password"}, "", nil)
	var device *http.Cookie
	for _, cookie := range preauth.Cookies() {
		if cookie.Name == "__Host-identity_device" {
			device = cookie
		}
	}
	if preauth.StatusCode != 200 || device == nil {
		t.Fatal("real preauth did not deliver signed device", preauth.StatusCode)
	}
	start := func(key string) (referenceOneTapPopupStart, *http.Cookie) {
		t.Helper()
		response, payload := call(http.MethodPost, "/v1/oauth/onetap-start", map[string]any{"button": map[string]string{"type": "standard", "theme": "outline", "size": "large"}}, key, []*http.Cookie{device})
		var flow referenceOneTapPopupStart
		if response.StatusCode != 200 || json.Unmarshal(payload, &flow) != nil || len(flow.Nonce) != 43 || flow.ClientID != c.OneTap.Start.Provider.Profile().ClientID || len(response.Cookies()) != 1 {
			t.Fatal("selected signup Start did not retain original browser", response.StatusCode)
		}
		cookie := response.Cookies()[0]
		if cookie.Name != "__Host-identity_flow" || !cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" || bytes.Contains(payload, []byte(cookie.Value)) {
			t.Fatal("signup Start disclosed or changed browser cookie")
		}
		return flow, cookie
	}
	csrf := &http.Cookie{Name: "g_csrf_token", Value: "neutral-signup-double-submit", Path: "/", Secure: true}
	body := func(flow referenceOneTapPopupStart, subject, mail string, verified bool) map[string]string {
		return map[string]string{"flowId": flow.FlowID, "credential": referenceOneTapSignupCredential(t, signing, flow, subject, mail, verified), "g_csrf_token": csrf.Value, "client_id": flow.ClientID}
	}
	deny := func(input map[string]string, cookies []*http.Cookie) {
		t.Helper()
		response, payload := call(http.MethodPost, "/v1/oauth/onetap-callback", input, "", cookies)
		if response.StatusCode == 200 || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" || response.Header.Get("Location") != "" || bytes.Contains(payload, []byte(input["credential"])) {
			t.Fatal("denied signup disclosed credentials or signed in", response.StatusCode)
		}
		if counts() != baseline {
			t.Fatal("denied signup or replay changed original identity/session effects", counts(), baseline)
		}
	}
	unverified, unverifiedCookie := start("reference-onetap-signup-unverified")
	unverifiedBody := body(unverified, "unverified-reference-subject", "unverified-onetap@example.test", false)
	deny(unverifiedBody, []*http.Cookie{device, unverifiedCookie, csrf})
	deny(unverifiedBody, []*http.Cookie{device, unverifiedCookie, csrf})
	var pendingUser string
	if err := deps.PostgreSQL.Raw().QueryRow(ctx, `SELECT user_id FROM identity.users WHERE tenant_id=$1 ORDER BY user_id LIMIT 1`, otpTenant).Scan(&pendingUser); err != nil {
		t.Fatal(err)
	}
	if _, err := deps.PostgreSQL.Raw().Exec(ctx, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version) VALUES($1,$2,'onetap-pending-mail','email','pending-onetap@example.test',false,false,1,1,1)`, otpTenant, pendingUser); err != nil {
		t.Fatal(err)
	}
	pending, pendingCookie := start("reference-onetap-signup-pending")
	pendingBody := body(pending, "pending-reference-subject", "pending-onetap@example.test", true)
	deny(pendingBody, []*http.Cookie{device, pendingCookie, csrf})
	deny(pendingBody, []*http.Cookie{device, pendingCookie, csrf})
	flow, original := start("reference-onetap-signup-happy")
	happy := body(flow, "fresh-reference-subject", "New-OneTap@Example.Test", true)
	wrongCSRF := *csrf
	wrongCSRF.Value = "foreign-double-submit"
	deny(happy, []*http.Cookie{device, original, &wrongCSRF})
	deny(happy, []*http.Cookie{device, pendingCookie, csrf})
	response, payload := call(http.MethodPost, "/v1/oauth/onetap-callback", happy, "", []*http.Cookie{device, original, csrf})
	var outcome struct {
		Status string `json:"status"`
	}
	issued := response.Cookies()
	if response.StatusCode != 200 || json.Unmarshal(payload, &outcome) != nil || outcome.Status != "signed_in" || len(issued) != 2 {
		t.Fatal("selected Reference signup did not authenticate fresh identity", response.StatusCode)
	}
	for _, cookie := range issued {
		if !cookie.Secure || cookie.Path != "/" || cookie.Domain != "" || cookie.Name == original.Name || cookie.Value == original.Value || bytes.Contains(payload, []byte(cookie.Value)) {
			t.Fatal("signup lost credential custody")
		}
	}
	var user string
	mailbox, err := c.PasswordSignup.Native.Address.Parse(email.AddressInput("New-OneTap@Example.Test"))
	if err != nil {
		t.Fatal(err)
	}
	if err := deps.PostgreSQL.Raw().QueryRow(ctx, `SELECT u.user_id FROM identity.users u JOIN identity.identifiers i USING(tenant_id,user_id) JOIN identity.accounts a USING(tenant_id,user_id) JOIN identity_mfa.factor_authorities m USING(tenant_id,user_id) WHERE u.tenant_id=$1 AND i.canonical_value=$2 AND i.verified AND a.provider='reference-test-issuer' AND a.issuer='https://issuer.example' AND a.subject='fresh-reference-subject' AND a.linked AND m.version=1 AND m.active_factors=0 AND m.initialized_purpose='identity.oauth.onetap-callback'`, otpTenant, mailbox.Canonical().Record().Value).Scan(&user); err != nil || user == "" || user == pendingUser {
		t.Fatal("selected signup lost fresh mailbox/account/MFA identity", err)
	}
	get, read := call(http.MethodGet, "/v1/session/get", nil, "", issued)
	var principal struct {
		Authenticated bool `json:"authenticated"`
		Principal     struct {
			UserID string `json:"userID"`
		} `json:"principal"`
	}
	if get.StatusCode != 200 || json.Unmarshal(read, &principal) != nil || !principal.Authenticated || principal.Principal.UserID != user {
		t.Fatal("fresh signup bearer failed real shared session getter", get.StatusCode)
	}
	wanted := baseline
	for i := range wanted {
		wanted[i]++
	}
	if counts() != wanted {
		t.Fatal("signup did not commit exact new effects", counts(), wanted)
	}
	replay, replayBody := call(http.MethodPost, "/v1/oauth/onetap-callback", happy, "", []*http.Cookie{device, original, csrf})
	if replay.StatusCode == 200 || len(replay.Cookies()) != 0 || replay.Header.Get("X-CSRF-Token") != "" || bytes.Contains(replayBody, []byte(happy["credential"])) || counts() != wanted {
		t.Fatal("signup replay redelivered credentials or duplicated effects", replay.StatusCode)
	}
	var exact bool
	sessionSchema := pgx.Identifier{c.Session.Native.Execution.Repository.Schema}.Sanitize()
	flowBytes, _ := base64.RawURLEncoding.DecodeString(flow.FlowID)
	if err := deps.PostgreSQL.Raw().QueryRow(ctx, `SELECT (SELECT state='consumed' FROM `+sessionSchema+`.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2) AND (SELECT proof_ciphertext IS NULL AND erased_at IS NOT NULL FROM identity_onetap.onetap_callback_grants WHERE tenant_id=$1 AND flow_id=$3) AND (SELECT count(*)=1 FROM `+sessionSchema+`.session_issuances WHERE tenant_id=$1 AND user_id=$4 AND purpose='identity.oauth.onetap-callback')`, otpTenant, flow.FlowID, flowBytes, user).Scan(&exact); err != nil || !exact {
		t.Fatal("signup lost exact original browser/grant/session effects", err)
	}
}

func referenceOneTapSignupCredential(t *testing.T, key *rsa.PrivateKey, flow referenceOneTapPopupStart, subject, mail string, verified bool) string {
	t.Helper()
	now := time.Now().UTC()
	payload, err := json.Marshal(map[string]any{"iss": "https://issuer.example", "sub": subject, "aud": flow.ClientID, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "nonce": flow.Nonce, "email": mail, "email_verified": verified})
	if err != nil {
		t.Fatal(err)
	}
	message := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT","kid":"reference-onetap"}`)) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(message))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return message + "." + base64.RawURLEncoding.EncodeToString(signature)
}
