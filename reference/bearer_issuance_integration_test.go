//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	authorization "github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const referenceBearerLifetime = 2 * time.Minute
const referenceBearerTargetOrigin = "https://bearer-target.example"

type referenceBearerIssuanceFixture struct {
	transport     session.BearerTransport
	unknownCommit bool
	fault         *completionCommitFault
}

func (p *referenceBearerIssuanceFixture) configure(t *testing.T, ctx context.Context, c *reference.StoreConfiguration, deps *reference.ReferenceDependencies, pool *database.Pool) {
	t.Helper()
	issuer := c.PasswordSignup.Issuer
	issuer.Audience = c.Session.Native.Validation.Audience
	target, err := session.NewBearerIssuanceTarget(referenceBearerTargetOrigin, issuer.Audience, p.transport)
	if err != nil {
		t.Fatal("selected bearer target construction failed")
	}
	c.Session.BearerIssuanceHistory = true
	c.HTTPSession.BearerIssuance = &reference.HTTPSessionBearerIssuanceConfiguration{Target: target, Issuer: issuer,
		Preparation: c.PasswordSignup.Preparation, Deployment: "reference-bearer-issuance", EnvelopeKey: "issue-envelope"}
	// This exact SQL is bearerAliasPayloadInsertSQL at the authenticated native
	// 0102a9c3 source. The hook observes only this owning mutation, never arguments.
	insert := "INSERT INTO " + pgx.Identifier{c.Session.Native.Execution.Repository.Schema}.Sanitize() + ".bearer_alias_payloads(tenant_id,command_id,user_id,source_session_id,source_version,audience,digest_version,digest,expires_at) VALUES($1,$2,$3,$4,$5::numeric,$6,$7,$8,$9)"
	deps.PostgreSQL = p.selectFaultPool(t, ctx, pool, insert)
}

func TestReferencePostgresBearerIssuanceHTTPS(t *testing.T) {
	for _, transport := range []session.BearerTransport{session.BearerTransportBody, session.BearerTransportResponseHeader} {
		t.Run(string(transport), func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true,
				bearerIssuance:   &referenceBearerIssuanceFixture{transport: transport},
			})
		})
	}
}

func TestReferencePostgresBearerIssuanceHTTPSUnknownCommit(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true,
		bearerIssuance: &referenceBearerIssuanceFixture{
			transport: session.BearerTransportBody, unknownCommit: true,
		},
	})
}

// Select before composing the graph, while still disarmed. The caller supplies
// the exact owning INSERT shape from its immutable native source; no statement
// arguments, credentials or received frame bytes are logged or retained here.
func (p *referenceBearerIssuanceFixture) selectFaultPool(t *testing.T, ctx context.Context, original *database.Pool, owningInsert string) *database.Pool {
	t.Helper()
	if !p.unknownCommit {
		return original
	}
	if owningInsert == "" {
		t.Fatal("unknown bearer issuance requires the frozen native owning INSERT")
	}
	p.fault = &completionCommitFault{}
	pool, err := database.Connect(ctx, database.Config{DSN: original.Raw().Config().ConnConfig.ConnString(), MaxConns: 4, Configure: func(config *database.PoolConfig) error {
		config.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeDescribeExec
		config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, e := p.fault.dial(ctx, network, address)
			if e != nil {
				return nil, e
			}
			return &referenceBearerIssueCommitConn{completionCommitConn: conn.(*completionCommitConn), owningInsert: []byte(owningInsert)}, nil
		}
		return nil
	}})
	if err != nil {
		t.Fatal("bearer issuance commit-ack fault pool construction failed")
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if e := pool.Close(bounded); e != nil {
			t.Error("bearer issuance fault pool cleanup failed")
		}
	})
	return pool
}

type referenceBearerIssueCommitConn struct {
	*completionCommitConn
	owningInsert []byte
}

func (c *referenceBearerIssueCommitConn) Write(wire []byte) (int, error) {
	if c.fault.armed.Load() && bytes.Contains(wire, c.owningInsert) {
		c.mutation.Store(true)
	}
	return c.completionCommitConn.Write(wire)
}

// The native owner checks these permissions against the actual source before
// and during its command. The fixture adds only the two requested operations;
// ordinary signup, verification and password comparison keep their own policy.
type referenceBearerIssuancePolicy struct{}

func (referenceBearerIssuancePolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	if string(r.Tenant) == otpTenant && c.PolicyRevision == 9 && r.Subject.Kind == authorization.SubjectUser {
		if r.Action == "session:bearer-issue" && r.Resource.Type == "session" && r.Resource.ID != "" {
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
		ownUser := r.Resource.Type == "identity.user" && string(r.Resource.ID) == string(r.Subject.ID)
		requestAdmission := r.Resource.Type == "identity.request-admission" && string(r.Resource.ID) == string(r.Action)
		if ownUser || requestAdmission {
			switch r.Action {
			case "identity.session.bearer-authorize", "identity.session.bearer-issue":
				return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
			}
		}
	}
	return (referenceRegistrationPolicy{}).Decide(ctx, c)
}

// Base is a disposable local TLS listener. Origin is its explicit configured
// deployment authority. The parent chooses the selected bearer GET endpoint;
// this helper neither installs a route nor substitutes an HTTP callback.
type referenceBearerHTTPSEndpoint struct {
	client    *http.Client
	base      string
	origin    string
	getOrigin bool
}

// Call only from afterEmailSignin, which has verified the address and compared
// the real password. The original cookie and stored synchronizer are retained
// verbatim across authorize retries; no user, proof or source is fabricated.
func (p *referenceBearerIssuanceFixture) prove(t *testing.T, ctx context.Context, c reference.StoreConfiguration, pool *database.Pool, source, target referenceBearerHTTPSEndpoint, selected session.BearerIssuanceTarget, tenant identity.TenantID, user identity.UserID, cookies []*http.Cookie, originalCSRF string) session.Token {
	t.Helper()
	if p == nil || selected.Transport() != p.transport || selected.Origin() != target.origin || c.Session == nil || c.PasswordSignin == nil || len(cookies) != 1 || originalCSRF == "" {
		t.Fatal("bearer issuance proof requires the genuine selected browser and target")
	}
	if _, err := session.ParseCSRFToken(originalCSRF); err != nil {
		t.Fatal("bearer issuance proof lacks the original stored synchronizer")
	}
	for _, endpoint := range []referenceBearerHTTPSEndpoint{source, target} {
		u, err := url.Parse(endpoint.origin)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || endpoint.client == nil || !strings.HasPrefix(endpoint.base, "https://") {
			t.Fatal("bearer issuance proof requires real local TLS and exact configured origins")
		}
	}
	cookiePolicy, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil || cookies[0].Name != cookiePolicy.Name || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].Domain != "" || cookies[0].Path != "/" {
		t.Fatal("bearer issuance proof lacks the genuine host-only password cookie")
	}
	originalToken, err := session.ParseToken(cookies[0].Value)
	if err != nil {
		t.Fatal("bearer issuance proof lacks the genuine source session token")
	}
	cookieCredential, err := session.NewCredential(session.CredentialCookie, originalToken)
	if err != nil {
		t.Fatal("bearer issuance source credential is invalid")
	}
	validation := c.Session.Native.Validation
	validation.Clock = c.Session.Native.Execution.Clock
	nativeConfig := sessionpg.SessionServiceConfig{Repository: c.Session.Native.Execution.Repository, Profile: c.PasswordSignin.Native.Profile, Validation: validation}
	ordinary, err := sessionpg.NewSessionService(pool, nativeConfig)
	if err != nil {
		t.Fatal("original native browser reader construction failed")
	}
	bearerReader, err := sessionpg.NewBearerSessionService(pool, nativeConfig, selected.Audience())
	if err != nil {
		t.Fatal("selected native bearer reader construction failed")
	}
	sourceInput := session.GetRequest{TenantID: tenant, Credential: cookieCredential}
	nativeBefore, err := ordinary.Get(ctx, sourceInput)
	if err != nil || !nativeBefore.Authenticated {
		t.Fatal("original native password source is not authenticated")
	}
	beforeSpec, err := nativeBefore.Session.Bindings()
	if err != nil || beforeSpec.UserID != user || beforeSpec.TenantID != tenant {
		t.Fatal("original native password source identifies the wrong subject")
	}

	call := func(endpoint referenceBearerHTTPSEndpoint, method, path, key, csrf, bearer string, sentCookies []*http.Cookie, body any) (*http.Response, []byte) {
		t.Helper()
		var input io.Reader
		if body != nil {
			wire, e := json.Marshal(body)
			if e != nil {
				t.Fatal("bearer issuance HTTPS request encoding failed")
			}
			input = bytes.NewReader(wire)
		}
		request, e := http.NewRequestWithContext(ctx, method, endpoint.base+path, input)
		if e != nil {
			t.Fatal("bearer issuance HTTPS request construction failed")
		}
		authority, _ := url.Parse(endpoint.origin)
		request.Host = authority.Host
		if method != http.MethodGet || endpoint.getOrigin {
			request.Header.Set("Origin", endpoint.origin)
		}
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		if csrf != "" {
			request.Header.Set("X-CSRF-Token", csrf)
		}
		if bearer != "" {
			request.Header.Set("Authorization", "Bearer "+bearer)
		}
		for _, cookie := range sentCookies {
			request.AddCookie(cookie)
		}
		client := *endpoint.client
		client.Jar = nil
		client.Timeout = 5 * time.Second
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		response, e := client.Do(request)
		if e != nil {
			t.Fatal("bearer issuance HTTPS request failed")
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		sourceLogout := endpoint.origin == source.origin && method == http.MethodPost && path == "/v1/session/signout" && response.StatusCode == http.StatusOK
		if readErr != nil || closeErr != nil || len(wire) > 16384 || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || !sourceLogout && len(response.Header.Values("Set-Cookie")) != 0 {
			t.Fatal("bearer issuance response lost bounded non-cacheable cookie-free delivery")
		}
		return response, wire
	}
	read := func(endpoint referenceBearerHTTPSEndpoint, bearer string, sentCookies []*http.Cookie, want bool) sessionhttp.GetResponse {
		t.Helper()
		response, wire := call(endpoint, http.MethodGet, "/v1/session/get", "", "", bearer, sentCookies, nil)
		var out sessionhttp.GetResponse
		if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &out) != nil || out.Authenticated != want {
			t.Fatal("selected session GET returned the wrong authentication state", response.StatusCode)
		}
		if want && (out.Principal == nil || out.Principal.TenantID != tenant || out.Principal.UserID != user || out.Session == nil || out.Session.ID != beforeSpec.SessionID) {
			t.Fatal("selected session GET did not preserve the original source identity")
		}
		if !want && (out.Principal != nil || out.Session != nil) {
			t.Fatal("unauthenticated bearer GET disclosed source metadata")
		}
		return out
	}
	assertNoCredential := func(response *http.Response, wire []byte) {
		t.Helper()
		var fields map[string]json.RawMessage
		if json.Unmarshal(wire, &fields) != nil {
			t.Fatal("denied bearer response was not bounded JSON")
		}
		for _, name := range []string{"access_token", "continuation", "token", "bearer"} {
			if _, present := fields[name]; present {
				t.Fatal("denied bearer response disclosed credential custody")
			}
		}
		if response.Header.Get("X-Identity-Session-Bearer") != "" || response.Header.Get("X-Identity-Session-Bearer-Expires-At") != "" {
			t.Fatal("denied bearer response disclosed credential headers")
		}
	}

	before := read(source, "", cookies, true)
	// Ordinary GET intentionally omits native versions; use the actual primary
	// source already authenticated above, not a synthetic transport header.
	intent := map[string]any{"sessionID": before.Session.ID, "sessionVersion": beforeSpec.Version, "audience": selected.Audience(), "origin": selected.Origin(), "lifetimeSeconds": int(referenceBearerLifetime / time.Second), "transport": selected.Transport()}
	started := time.Now()
	response, wire := call(source, http.MethodPost, "/v1/session/bearer-authorize", "reference-bearer-original", originalCSRF, "", cookies, intent)
	var authorized struct {
		Continuation string    `json:"continuation"`
		ExpiresAt    time.Time `json:"expires_at"`
		IssuePath    string    `json:"issue_path"`
	}
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &authorized) != nil || authorized.Continuation == "" || authorized.IssuePath != "/v1/session/bearer-issue" || !started.Before(authorized.ExpiresAt) || authorized.ExpiresAt.After(time.Now().Add(time.Minute)) || authorized.ExpiresAt.After(before.Session.ExpiresAt) || bytes.Contains(wire, []byte(cookies[0].Value)) || response.Header.Get("X-Identity-Session-Bearer") != "" {
		t.Fatal("genuine browser authorization did not reveal one bounded continuation", response.StatusCode)
	}
	response, wire = call(source, http.MethodPost, "/v1/session/bearer-authorize", "reference-bearer-original", originalCSRF, "", cookies, intent)
	if response.StatusCode != http.StatusConflict {
		t.Fatal("same-key browser authorization did not preserve one-shot delivery", response.StatusCode)
	}
	assertNoCredential(response, wire)

	issueBody := map[string]string{"continuation": authorized.Continuation}
	if p.unknownCommit {
		if p.fault == nil || p.fault.hit.Load() {
			t.Fatal("unknown bearer issue requires its unused genuine commit-ack hook")
		}
		p.fault.armed.Store(true)
		response, wire = call(target, http.MethodPost, authorized.IssuePath, "", "", "", cookies, issueBody)
		p.fault.armed.Store(false)
		assertNoCredential(response, wire)
		var failure map[string]string
		if response.StatusCode != http.StatusServiceUnavailable || !p.fault.hit.Load() || json.Unmarshal(wire, &failure) != nil || len(failure) != 1 || failure["error"] != "outcome_unknown" {
			t.Fatal("genuine lost issue COMMIT acknowledgement did not withhold the bearer", response.StatusCode, "fault observed", p.fault.hit.Load())
		}
		response, wire = call(target, http.MethodPost, authorized.IssuePath, "", "", "", cookies, issueBody)
		if response.StatusCode != http.StatusConflict {
			t.Fatal("retry after the observed lost commit did not retain one-shot delivery", response.StatusCode)
		}
		assertNoCredential(response, wire)
		after := read(source, "", cookies, true)
		if *after.Session != *before.Session {
			t.Fatal("unknown issue changed the original browser session")
		}
		return session.Token{}
	}
	issuedAfter := time.Now()
	response, wire = call(target, http.MethodPost, authorized.IssuePath, "", "", "", cookies, issueBody)
	if response.StatusCode != http.StatusOK {
		t.Fatal("authorized one-use continuation did not issue a bearer", response.StatusCode)
	}
	exposed := strings.Split(response.Header.Get("Access-Control-Expose-Headers"), ",")
	if response.Header.Get("Access-Control-Allow-Credentials") != "" {
		t.Fatal("bearer issuance granted ambient CORS credentials")
	}
	if selected.Transport() == session.BearerTransportResponseHeader {
		if len(exposed) != 2 || !strings.EqualFold(strings.TrimSpace(exposed[0]), "X-Identity-Session-Bearer") || !strings.EqualFold(strings.TrimSpace(exposed[1]), "X-Identity-Session-Bearer-Expires-At") {
			t.Fatal("selected header transport did not expose exactly its two bearer response fields")
		}
	} else if response.Header.Get("Access-Control-Expose-Headers") != "" {
		t.Fatal("body transport exposed bearer response headers")
	}
	var bearer string
	var expires time.Time
	if selected.Transport() == session.BearerTransportBody {
		var issued struct {
			TokenType   string    `json:"token_type"`
			AccessToken string    `json:"access_token"`
			ExpiresAt   time.Time `json:"expires_at"`
		}
		if json.Unmarshal(wire, &issued) != nil || issued.TokenType != "Bearer" || issued.AccessToken == "" || response.Header.Get("X-Identity-Session-Bearer") != "" || response.Header.Get("X-Identity-Session-Bearer-Expires-At") != "" {
			t.Fatal("body transport did not retain exclusive JSON bearer custody")
		}
		bearer, expires = issued.AccessToken, issued.ExpiresAt
	} else {
		bearer = response.Header.Get("X-Identity-Session-Bearer")
		expires, err = time.Parse(time.RFC3339Nano, response.Header.Get("X-Identity-Session-Bearer-Expires-At"))
		if err != nil || bearer == "" || len(wire) != 0 {
			t.Fatal("header transport did not retain exclusive exposed bearer custody")
		}
	}
	if bearer == cookies[0].Value || bearer == authorized.Continuation || !issuedAfter.Before(expires) || expires.After(time.Now().Add(referenceBearerLifetime)) || expires.After(before.Session.ExpiresAt) || expires.After(before.Session.AbsoluteExpiresAt) {
		t.Fatal("issued bearer changed source custody or extended authorized lifetime")
	}
	token, err := session.ParseToken(bearer)
	if err != nil {
		t.Fatal("issued bearer is not an opaque native session credential")
	}
	credential, err := session.NewCredential(session.CredentialBearer, token)
	if err != nil {
		t.Fatal("issued bearer cannot form the selected native credential")
	}
	alias, err := bearerReader.Get(ctx, session.GetRequest{TenantID: tenant, Credential: credential})
	if err != nil || !alias.Authenticated || alias.ValidateAt(expires) == nil {
		t.Fatal("selected native bearer did not retain the exclusive authorized expiry")
	}
	aliasSpec, err := alias.Session.Bindings()
	beforeAuthority, beforeErr := beforeSpec.Authority.Bindings()
	aliasAuthority, aliasErr := aliasSpec.Authority.Bindings()
	if err != nil || beforeErr != nil || aliasErr != nil || aliasSpec.SessionID != beforeSpec.SessionID || aliasSpec.FamilyID != beforeSpec.FamilyID || aliasSpec.Version != beforeSpec.Version || aliasSpec.UserID != beforeSpec.UserID || aliasSpec.Audience != selected.Audience() || aliasSpec.Authentication != beforeSpec.Authentication || aliasAuthority != beforeAuthority {
		t.Fatal("selected native bearer changed original subject, family or authority")
	}
	aliasHTTP := read(target, bearer, nil, true)
	if *aliasHTTP.Session != *before.Session {
		t.Fatal("bearer GET changed original source session metadata")
	}
	read(target, "", cookies, false)
	if wrong, e := ordinary.Get(ctx, session.GetRequest{TenantID: tenant, Credential: credential}); e != nil || wrong.Authenticated {
		t.Fatal("ordinary native browser reader accepted the bearer alias")
	}
	response, wire = call(target, http.MethodPost, authorized.IssuePath, "", "", "", cookies, issueBody)
	if response.StatusCode != http.StatusConflict {
		t.Fatal("issuance replay did not reject credential redelivery", response.StatusCode)
	}
	assertNoCredential(response, wire)
	after := read(source, "", cookies, true)
	if *after.Session != *before.Session {
		t.Fatal("bearer issuance or replay changed the original browser session")
	}
	nativeAfter, err := ordinary.Get(ctx, sourceInput)
	afterSpec, bindingErr := nativeAfter.Session.Bindings()
	afterAuthority, authorityErr := afterSpec.Authority.Bindings()
	// Snapshot wrappers own immutable storage independently on each read. Compare
	// their complete public bindings before comparing the remaining scalar record.
	afterSpec.Authority = beforeSpec.Authority
	if err != nil || bindingErr != nil || authorityErr != nil || !nativeAfter.Authenticated || afterAuthority != beforeAuthority || afterSpec != beforeSpec {
		t.Fatal("bearer issuance changed original native source authority")
	}
	response, wire = call(source, http.MethodPost, "/v1/session/signout", "", originalCSRF, "", cookies, map[string]string{})
	if response.StatusCode != http.StatusOK || !bytes.Contains(wire, []byte(`"signedOut":true`)) {
		t.Fatal("original browser could not revoke its current source session", response.StatusCode)
	}
	deletions := response.Cookies()
	if len(deletions) != 1 || deletions[0].Name != cookies[0].Name || deletions[0].Value != "" || deletions[0].MaxAge >= 0 || !deletions[0].Secure || !deletions[0].HttpOnly || deletions[0].Domain != "" || deletions[0].Path != "/" {
		t.Fatal("original source signout did not retain its exact host-only deletion tuple")
	}
	read(target, bearer, nil, false)
	if revoked, e := bearerReader.Get(ctx, session.GetRequest{TenantID: tenant, Credential: credential}); e != nil || revoked.Authenticated {
		t.Fatal("selected bearer reader retained authority after original source logout")
	}
	return token
}

func proveReferenceBearerIssuanceUnselected(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, config reference.ReferenceConfig, workers []deliverypg.WorkerConfig, token session.Token) {
	t.Helper()
	selected := *c.HTTPSession
	selected.BearerIssuance = nil
	c.HTTPSession = &selected
	stores, err := reference.ComposeStores(c, deps)
	if err != nil {
		t.Fatal("compose graph with bearer issuance disabled", err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if e := stores.Close(bounded); e != nil {
			t.Error("disabled bearer graph cleanup failed")
		}
	})
	providers, err := reference.ComposeProviders(stores)
	if err != nil {
		t.Fatal(err)
	}
	work, err := reference.ComposeWorkers(stores, providers, workers...)
	if err != nil {
		t.Fatal(err)
	}
	features, err := reference.ComposeFeatures(stores, providers, work)
	if err != nil {
		t.Fatal(err)
	}
	server, err := reference.NewServer(config, deps, features)
	if err != nil {
		t.Fatal(err)
	}
	// Retain the native optional history on the same populated database, without
	// applying a second migration or leaving bearer transport selected.
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("initialize retained bearer history", err)
	}
	if ready := server.Readiness(ctx); !ready.Ready {
		t.Fatal("disabling bearer issuance removed retained-history readiness", ready.Failures)
	}
	listener := httptest.NewTLSServer(server.Handler())
	t.Cleanup(listener.Close)
	for _, operation := range []string{"bearer-authorize", "bearer-issue"} {
		path := "/v1/session/" + operation
		if bytes.Contains(server.OpenAPI().JSON(), []byte(path)) {
			t.Fatal("disabled bearer issuance advertised its route")
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, listener.URL+path, bytes.NewBufferString("{}"))
		if err != nil {
			t.Fatal(err)
		}
		r.Host = "bearer-target.example"
		r.Header.Set("Origin", referenceBearerTargetOrigin)
		r.Header.Set("Content-Type", "application/json")
		out, err := listener.Client().Do(r)
		if err != nil {
			t.Fatal("disabled bearer route request failed")
		}
		_ = out.Body.Close()
		if out.StatusCode != http.StatusNotFound || len(out.Cookies()) != 0 || out.Header.Get("X-Identity-Session-Bearer") != "" {
			t.Fatal("disabled bearer issuance still responded", out.StatusCode)
		}
	}
	if bearer, err := token.Reveal(); err == nil {
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, listener.URL+"/v1/session/get", nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Host = "bearer-target.example"
		r.Header.Set("Authorization", "Bearer "+bearer)
		out, err := listener.Client().Do(r)
		if err != nil {
			t.Fatal("disabled alias GET request failed")
		}
		_ = out.Body.Close()
		if out.StatusCode != http.StatusBadRequest || len(out.Cookies()) != 0 {
			t.Fatal("unselected GET accepted the bearer credential channel", out.StatusCode)
		}
	}
}
