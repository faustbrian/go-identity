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
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	rp "github.com/coreos/go-oidc/v3/oidc"
	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"
)

type referenceAuthorizationPreloginFixture struct {
	selection oauthpg.AuthorizationPreloginConfig
}

func TestReferencePostgresPublicOIDCAuthorizationPreloginHTTPS(t *testing.T) {
	requireReferenceAuthorizationPreloginCluster(t)
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, oauthAuthorizationPrelogin: new(referenceAuthorizationPreloginFixture),
	})
}

func requireReferenceAuthorizationPreloginCluster(t *testing.T) {
	t.Helper()
	root := os.Getenv("IDENTITY_REFERENCE_POSTGRES_ROOT")
	port, err := strconv.ParseUint(os.Getenv("IDENTITY_REFERENCE_POSTGRES_PORT"), 10, 16)
	if err != nil || port == 0 || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		t.Fatal("explicit owned Reference PostgreSQL root and port required")
	}
	for _, path := range []string{root, filepath.Join(root, "data"), filepath.Join(root, "socket")} {
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
			t.Fatal("private mode0700 Reference PostgreSQL directory required")
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, "host="+filepath.Join(root, "socket")+" port="+strconv.FormatUint(port, 10)+" user=postgres dbname=postgres sslmode=disable")
	if err != nil {
		t.Fatal("owned Reference PostgreSQL private socket unavailable")
	}
	defer conn.Close(ctx)
	var directory string
	var version, roles int
	if err := conn.QueryRow(ctx, `SELECT current_setting('data_directory'),current_setting('server_version_num')::integer,
 (SELECT count(*) FROM pg_roles WHERE rolname IN ('audit_writer','audit_reader','audit_retention'))`).Scan(&directory, &version, &roles); err != nil || directory != filepath.Join(root, "data") || version < 180000 || version >= 190000 || roles != 0 {
		t.Fatal("Reference PostgreSQL ownership/version/unused audit role preflight denied")
	}
}

func (p *referenceAuthorizationPreloginFixture) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	// Select the original signing authority's required five-minute bound before
	// installing any key. This is not a second runtime signer or a renewed flow.
	signing, err := oauth.NewSigningAuthority(clock.System{}, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	c.OAuthPublicOIDC.SigningAuthority = signing
	var material [32]byte
	if _, err := rand.Read(material[:]); err != nil {
		t.Fatal(err)
	}
	key, err := session.NewDigestKey(31, material[:])
	clear(material[:])
	if err != nil {
		t.Fatal(err)
	}
	p.selection = oauthpg.AuthorizationPreloginConfig{ActorID: c.PasswordSignup.PreAuth.ActorID,
		LookupKeys: []session.DigestKey{key}, ActiveLookupKeyVersion: 31}
}

func (p *referenceAuthorizationPreloginFixture) compose(c reference.StoreConfiguration, d reference.ReferenceDependencies) (reference.StoreSet, error) {
	return reference.ComposeStoresWithOAuthPublicOIDCPrelogin(c, d, p.selection)
}

type referenceAuthorizationPreloginSnapshot struct {
	state, version              string
	record, command             []byte
	grants, effects, lifecycles int
}

func (p *referenceAuthorizationPreloginFixture) prove(t *testing.T, ctx context.Context, c reference.StoreConfiguration, d reference.ReferenceDependencies, features reference.FeatureSet, client *http.Client, origin string, original []*http.Cookie, originalCSRF string, fresh func(...string) ([]*http.Cookie, string), readSession func([]*http.Cookie) bool) {
	t.Helper()
	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request := func(method, path, body string) *http.Request {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, method, origin+path, strings.NewReader(body))
		if err != nil {
			t.Fatal("construct local selected authorization request")
		}
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		return r
	}
	call := func(r *http.Request, want int) ([]byte, http.Header) {
		t.Helper()
		response, err := browser.Do(r)
		if err != nil {
			t.Fatal("selected authorization HTTPS transport", r.URL.Path, err)
		}
		defer response.Body.Close()
		wire, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		if err != nil || len(wire) > 16384 || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("selected authorization lost bounded verified HTTPS response")
		}
		if want != 0 && response.StatusCode != want || want == 0 && response.StatusCode < 400 {
			t.Fatalf("%s %s: status=%d wanted=%d", r.Method, r.URL.Path, response.StatusCode, want)
		}
		if want == 0 && (response.Header.Get("Set-Cookie") != "" || response.Header.Get("Location") != "" || bytes.Contains(wire, []byte(`"continuation"`)) || bytes.Contains(wire, []byte(`"authorize_context"`))) {
			t.Fatal("denied authorization disclosed or renewed original custody")
		}
		return wire, response.Header
	}
	admin, err := features.OAuthPublicOIDCAdministration()
	if err != nil {
		t.Fatal("original public issuer administration unavailable", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := admin.InstallSigningKey(ctx, "reference-prelogin-key", key); err != nil {
		t.Fatal("install original issuer key", err)
	}
	call(request(http.MethodGet, "/.well-known/jwks.json", ""), http.StatusOK)
	if err := admin.ActivateSigningKey(ctx, "reference-prelogin-key"); err != nil {
		t.Fatal("activate originally published issuer key", err)
	}
	attrs, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	sessionWire := func(cookies []*http.Cookie) string {
		t.Helper()
		for _, cookie := range cookies {
			if cookie.Name == attrs.Name {
				return cookie.Value
			}
		}
		t.Fatal("genuine signin omitted original session cookie")
		return ""
	}
	csrf, err := session.ParseCSRFToken(originalCSRF)
	if err != nil {
		t.Fatal(err)
	}
	requestKey, _ := identity.NewIdempotencyKey([]byte("reference-public-prelogin-client"))
	created, err := admin.CreateClient(ctx, oauth.ClientManagementRequest{
		Owner: c.OAuthPublicOIDC.Protocol.ManagedClients.Owner, TenantID: otpTenant,
		Session: auth.NewBearerCredential(sessionWire(original)), CSRF: csrf, Origin: origin, Network: "127.0.0.1",
		RequestKey: requestKey, Public: true, Redirects: []string{referenceOIDCRedirect}, Scopes: []string{"openid"},
	})
	if err != nil || created.Completion.Outcome != identity.CommitOutcomeCommitted || !created.Client.Public {
		t.Fatal("current manager could not create actual public registration", err)
	}
	clientID := created.Client.ID
	verifier := oauth2.GenerateVerifier()
	query := url.Values{"response_type": {"code"}, "scope": {"openid"}, "client_id": {clientID}, "redirect_uri": {referenceOIDCRedirect},
		"resource": {c.OAuthPublicOIDC.Protocol.Resource}, "state": {"original-prelogin-state"}, "nonce": {"original-prelogin-nonce"},
		"code_challenge": {oauth2.S256ChallengeFromVerifier(verifier)}, "code_challenge_method": {"S256"}, "prompt": {"consent"}}
	query.Set("redirect_uri", "https://unrelated.example/callback")
	call(request(http.MethodGet, "/oauth2/authorize?"+query.Encode(), ""), 0)
	query.Set("redirect_uri", referenceOIDCRedirect)
	wire, headers := call(request(http.MethodGet, "/oauth2/authorize?"+query.Encode(), ""), http.StatusOK)
	var issued struct {
		Outcome string    `json:"outcome"`
		Context string    `json:"authorize_context"`
		Expires time.Time `json:"expires_at"`
	}
	if json.Unmarshal(wire, &issued) != nil || issued.Outcome != "login_required" || issued.Context == "" || !issued.Expires.After(time.Now()) {
		t.Fatal("anonymous browser did not receive original signed login transaction")
	}
	var flowCookie *http.Cookie
	for _, cookie := range (&http.Response{Header: headers}).Cookies() {
		if cookie.Name == session.OAuthAuthorizationPreAuthCookieName {
			flowCookie = cookie
		}
	}
	if flowCookie == nil || !flowCookie.Secure || !flowCookie.HttpOnly || flowCookie.Domain != "" || flowCookie.Path != "/" || flowCookie.SameSite != http.SameSiteLaxMode || flowCookie.MaxAge < 1 || flowCookie.MaxAge > 300 || flowCookie.Expires.After(issued.Expires) {
		t.Fatal("selected original flow lost its distinct host-only bounded cookie")
	}
	// Decode only a correlation selector for assertions against our private
	// fixture. The real HTTP owner independently verifies the compact signature.
	parts := strings.Split(issued.Context, ".")
	if len(parts) != 3 {
		t.Fatal("original authorize context was not compact signed custody")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	var correlation struct {
		Flow identity.PreAuthTransactionID `json:"flow"`
	}
	if err != nil || json.Unmarshal(payload, &correlation) != nil || correlation.Flow == "" {
		t.Fatal("original flow correlation unavailable")
	}
	schema := pgx.Identifier{c.OAuthPublicOIDC.Schema}.Sanitize()
	sessionSchema := pgx.Identifier{c.Session.Native.Execution.Repository.Schema}.Sanitize()
	snapshot := func() referenceAuthorizationPreloginSnapshot {
		t.Helper()
		var out referenceAuthorizationPreloginSnapshot
		err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT state,version::text,record,command_id,
 (SELECT count(*) FROM `+schema+`.grants WHERE client_id=$3),
 (SELECT count(*) FROM `+schema+`.effects e JOIN `+schema+`.grants g ON g.grant_id=e.grant_id WHERE g.client_id=$3 AND e.operation_id='identity.oauth-server.authorize'),
 (SELECT count(*) FROM public.outbox_messages WHERE topic='grant.created.v1')
 FROM `+sessionSchema+`.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2`, string(otpTenant), string(correlation.Flow), clientID).
			Scan(&out.state, &out.version, &out.record, &out.command, &out.grants, &out.effects, &out.lifecycles)
		if err != nil {
			t.Fatal("read exact original authorization state", err)
		}
		return out
	}
	before := snapshot()
	requireUnchanged := func() {
		t.Helper()
		after := snapshot()
		if after.state != "issued" || after.version != "1" || !bytes.Equal(after.record, before.record) || after.grants != 0 || after.effects != 0 || after.lifecycles != before.lifecycles {
			t.Fatal("denial/rollback consumed flow or created/renewed OAuth authority")
		}
	}
	if before.state != "issued" || before.version != "1" || before.grants != 0 || before.effects != 0 {
		t.Fatal("prelogin issuance itself granted OAuth authority")
	}
	display := func(cookie *http.Cookie, contextWire string) *http.Request {
		r := request(http.MethodGet, "/v1/oauth-server/client-get-public-prelogin?clientID="+url.QueryEscape(clientID), "")
		r.Header.Set("X-OAuth-Authorize-Context", contextWire)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		return r
	}
	wire, _ = call(display(flowCookie, issued.Context), http.StatusOK)
	var projection map[string]any
	if json.Unmarshal(wire, &projection) != nil || len(projection) != 1 || projection["client_id"] != clientID {
		t.Fatal("prelogin display exceeded its smaller public projection")
	}
	call(display(nil, issued.Context), 0)
	// This actual password signin happens after anonymous context issuance;
	// its normal flow cookie must not overwrite OAuth's independent custody.
	cookies, wireCSRF := fresh()
	if !readSession(cookies) || sessionWire(cookies) == sessionWire(original) {
		t.Fatal("resume requires a genuine later password session")
	}
	for _, cookie := range cookies {
		if cookie.Name == flowCookie.Name {
			t.Fatal("password signin replaced OAuth's independent flow cookie")
		}
	}
	resumeBody, _ := json.Marshal(map[string]string{"client_id": clientID, "authorize_context": issued.Context})
	resume := func(browserCookies []*http.Cookie, synchronizer string) *http.Request {
		r := request(http.MethodPost, "/oauth2/continue", string(resumeBody))
		r.Header.Set("Origin", origin)
		r.Header.Set("X-CSRF-Token", synchronizer)
		for _, cookie := range browserCookies {
			r.AddCookie(cookie)
		}
		r.AddCookie(flowCookie)
		return r
	}
	revoked, revokedCSRF := fresh()
	proveReferenceClientMutationSignout(t, ctx, client, origin, origin, revoked, revokedCSRF)
	if readSession(revoked) {
		t.Fatal("ordinary signout retained revoked browser authority")
	}
	for _, variant := range []string{"wrong origin", "wrong CSRF", "revoked session", "missing session"} {
		denied := resume(cookies, wireCSRF)
		switch variant {
		case "wrong origin":
			denied.Header.Set("Origin", "https://unrelated.example")
		case "wrong CSRF":
			denied.Header.Set("X-CSRF-Token", originalCSRF)
		case "revoked session":
			denied = resume(revoked, revokedCSRF)
		case "missing session":
			denied = resume(nil, wireCSRF)
		}
		call(denied, 0)
		requireUnchanged()
	}
	if _, err := d.PostgreSQL.Raw().Exec(ctx, `ALTER TABLE audit.records ADD CONSTRAINT refuse_reference_prelogin CHECK(action<>'identity.oauth_server.authorize')`); err != nil {
		t.Fatal(err)
	}
	call(resume(cookies, wireCSRF), 0)
	requireUnchanged()
	if _, err := d.PostgreSQL.Raw().Exec(ctx, `ALTER TABLE audit.records DROP CONSTRAINT refuse_reference_prelogin`); err != nil {
		t.Fatal(err)
	}
	wire, _ = call(resume(cookies, wireCSRF), http.StatusOK)
	var consent struct {
		Outcome, Continuation string
		Expires               time.Time `json:"expires_at"`
	}
	if json.Unmarshal(wire, &consent) != nil || consent.Outcome != "consent_required" || consent.Continuation == "" || consent.Expires.After(issued.Expires) {
		t.Fatal("original signed login did not become bounded native consent")
	}
	after := snapshot()
	if after.state != "consumed" || after.version != "3" || !bytes.Equal(after.record, before.record) || after.grants != 1 || after.effects != 1 || after.lifecycles != before.lifecycles+1 {
		t.Fatal("original flow consumption and OAuth interaction did not commit atomically")
	}
	call(resume(cookies, wireCSRF), 0)
	call(display(flowCookie, issued.Context), 0)
	selected, err := features.OAuthAuthorizationPrelogin()
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(after.command))
	if err != nil {
		t.Fatal("original consuming command unavailable")
	}
	recovered, err := selected.RecoverAuthorization(ctx, oauthpg.RecoveryRequest{OperationID: session.OAuthAuthorizationPreAuthAction,
		CommandID: command, ClientID: clientID, TenantID: otpTenant, Session: auth.NewBearerCredential(sessionWire(cookies))})
	if err != nil || recovered.Outcome != identity.CommitOutcomeCommitted || recovered.CommandID != command {
		t.Fatal("original coordinator did not recover historical committed interaction", err)
	}
	if final := snapshot(); final.version != after.version || final.grants != after.grants || final.effects != after.effects || final.lifecycles != after.lifecycles {
		t.Fatal("replay/display/recovery mutated committed authority")
	}
	approval, _ := json.Marshal(map[string]any{"client_id": clientID, "continuation": consent.Continuation, "approve": true})
	approve := request(http.MethodPost, "/oauth2/continue", string(approval))
	approve.Header.Set("Origin", origin)
	approve.Header.Set("X-CSRF-Token", wireCSRF)
	for _, cookie := range cookies {
		approve.AddCookie(cookie)
	}
	_, headers = call(approve, http.StatusSeeOther)
	location, err := url.Parse(headers.Get("Location"))
	if err != nil || location.Scheme+"://"+location.Host+location.Path != referenceOIDCRedirect || location.Query().Get("state") != "original-prelogin-state" || location.Query().Get("iss") != origin || location.Query().Get("code") == "" {
		t.Fatal("consent lost original exact RP request/redirect")
	}
	rpCtx := rp.ClientContext(ctx, &browser)
	provider, err := rp.NewProvider(rpCtx, origin)
	if err != nil {
		t.Fatal("independent RP could not discover original issuer", err)
	}
	assertReferencePublicOIDCMetadata(t, provider, origin)
	oauthConfig := oauth2.Config{ClientID: clientID, RedirectURL: referenceOIDCRedirect, Endpoint: provider.Endpoint()}
	oauthConfig.Endpoint.AuthStyle = oauth2.AuthStyleInParams
	token, err := oauthConfig.Exchange(context.WithValue(rpCtx, oauth2.HTTPClient, &browser), location.Query().Get("code"), oauth2.VerifierOption(verifier))
	if err != nil || token.AccessToken == "" || token.RefreshToken == "" {
		t.Fatal("independent public S256 exchange failed", err)
	}
	idWire, _ := token.Extra("id_token").(string)
	verified, err := provider.Verifier(&rp.Config{ClientID: clientID}).Verify(rpCtx, idWire)
	if err != nil || verified.Subject == "" || verified.Nonce != "original-prelogin-nonce" {
		t.Fatal("independent RP rejected original signed ID token", err)
	}
	info, err := provider.UserInfo(rpCtx, oauth2.StaticTokenSource(token))
	if err != nil || info.Subject != verified.Subject {
		t.Fatal("selected composite lost original bearer UserInfo authority", err)
	}
	if !readSession(original) || !readSession(cookies) {
		t.Fatal("selected OAuth interaction replaced or revoked ordinary password sessions")
	}
}
