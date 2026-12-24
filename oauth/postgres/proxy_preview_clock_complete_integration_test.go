//go:build integration

package postgres

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	oauthproxy "github.com/faustbrian/go-identity/oauth/proxy"
	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"
)

// proxyPreviewStatementClockTrails makes the preview database's unqualified
// statement_timestamp(), which the preview store reads and settles with, trail
// the shared test server by lag for new connections: the preview database
// trailing the production database that issued the binding. It returns the
// undo.
func proxyPreviewStatementClockTrails(t *testing.T, preview proxyPreviewSessionFixture, lag time.Duration) func() {
	t.Helper()
	ctx, pool := preview.ctx, preview.pool.Raw()
	var name string
	if err := pool.QueryRow(ctx, `SELECT current_database()`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `CREATE SCHEMA IF NOT EXISTS clock_shift;
CREATE OR REPLACE FUNCTION clock_shift.statement_timestamp() RETURNS timestamptz LANGUAGE sql STABLE AS $$ SELECT pg_catalog.statement_timestamp()-interval '`+lag.String()+`' $$;
ALTER DATABASE `+pgx.Identifier{name}.Sanitize()+` SET search_path = clock_shift, pg_catalog, "$user", public`); err != nil {
		t.Fatal("shift preview statement clock", err)
	}
	pool.Reset()
	return func() {
		if _, err := pool.Exec(ctx, `ALTER DATABASE `+pgx.Identifier{name}.Sanitize()+` RESET search_path`); err != nil {
			t.Error("restore preview statement clock", err)
		}
		pool.Reset()
	}
}

// TestProxyPreviewCompleteAcrossDatabaseClocks drives a real proxy flow in
// which the preview trails production by four seconds: the preview store's
// statement clock and the preview capability service's clock run behind the
// production database that issued the binding. Complete reads the binding,
// verifies the preview grant and settles it on the preview database, and the
// stored settled_at precedes the production issued_at.
func TestProxyPreviewCompleteAcrossDatabaseClocks(t *testing.T) {
	const callbackURI = "https://production.example/oauth/callback"
	const clientID = "proxy-test-client"
	var calls atomic.Int32
	var signed atomic.Pointer[string]
	var challengeDigest [32]byte
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := signed.Load()
		if calls.Add(1) != 1 || token == nil || r.Method != http.MethodPost || r.URL.Path != "/token" || r.ParseForm() != nil ||
			r.PostForm.Get("code") != "fixture-code" || r.PostForm.Get("redirect_uri") != callbackURI {
			t.Error("unexpected or repeated provider exchange")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		verifierHash := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if sha256.Sum256([]byte(base64.RawURLEncoding.EncodeToString(verifierHash[:]))) != challengeDigest {
			t.Error("exchange did not use the original native S256 verifier")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "provider-only-fixture", "id_token": *token, "token_type": "Bearer", "expires_in": 120})
	}))
	t.Cleanup(server.Close)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := oauth.NewOIDCProvider(oauth.OIDCConfig{
		ID: "oidc-test", Version: 7, Issuer: server.URL, AuthorizationEndpoint: server.URL + "/authorize",
		TokenEndpoint: server.URL + "/token", RedirectURI: callbackURI, ClientID: clientID,
		ClientAuthentication: oauth.PublicClient, Scopes: []string{"openid"}, Algorithms: []string{"ES256"},
		KeySet: &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}, Clock: clock.System{}, HTTPClient: server.Client(), Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.Close)
	production := newProxyStartIntegration(t, provider)
	preview := newProxyPreviewSessionFixture(t, production.target, provider)
	lead, err := (ProxyPreviewClockLeadMigrationSource{Schema: preview.service.signin.start.config.Schema, Version: 62}).Load(preview.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range lead {
		if _, err := preview.pool.Raw().Exec(preview.ctx, step.UpSQL()); err != nil {
			t.Fatal("install preview clock lead", step.Name(), err)
		}
	}

	flow, cookie := preview.issueBrowser(t, production.request.Remember)
	production.request.TransactionID = flow
	start, err := production.start.Start(production.ctx, production.request)
	if err != nil {
		t.Fatal("production initiation on a leading database clock", err)
	}
	binding, bound := start.Binding()
	authorization, authorized := start.Authorization()
	if !bound || !authorized || binding.TransactionID != flow {
		t.Fatal("production initiation changed the preview browser flow")
	}
	if err := preview.service.Bind(preview.ctx, ProxyPreviewBindRequest{Binding: binding, FlowCookie: cookie,
		Origin: production.target.Origin, Network: "192.0.2.19", Device: "original-preview-browser"}); err != nil {
		t.Fatal("bind a binding issued ahead of the preview database", err)
	}
	providerURL, err := url.Parse(authorization.URL())
	if err != nil {
		t.Fatal(err)
	}
	params := providerURL.Query()
	challengeDigest = binding.PKCEChallengeDigest
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	claims, err := json.Marshal(map[string]any{"iss": server.URL, "sub": proxyPreviewTestSubject, "aud": clientID,
		"nonce": params.Get("nonce"), "iat": now.Add(-time.Second).Unix(), "exp": now.Add(time.Minute).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	signature, err := signer.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}
	compact, err := signature.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	signed.Store(&compact)
	query := url.Values{"code": {"fixture-code"}, "state": {params.Get("state")}, "iss": {server.URL}}.Encode()
	forwarded, err := production.callback.Handle(production.ctx, callbackURI, query)
	if err != nil {
		t.Fatal("production callback", err)
	}
	handoff := forwarded.Envelope()
	defer clear(handoff)
	// From here the preview trails production by four seconds; whole-second
	// truncation of issued_at and the steps since Start keep a lead within the bound.
	const lag = 4 * time.Second
	defer proxyPreviewStatementClockTrails(t, preview, lag)()
	preview.completion.start.config.Capability.Crypto.Clock = func() time.Time { return time.Now().Add(-lag) }
	service, err := NewProxyPreviewService(preview.completion, preview.config)
	if err != nil {
		t.Fatal(err)
	}
	request := ProxyPreviewCallbackRequest{FlowID: flow,
		Handoff: oauthproxy.PreviewCompletionRequest{Origin: production.target.Origin, FlowCookie: cookie, Envelope: handoff},
		Network: "192.0.2.20", Device: "original-preview-browser"}
	result, err := service.Complete(preview.ctx, request)
	if err != nil || result.Session.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("preview completion refused a binding issued ahead of the preview database", err)
	}
	var issued, settled time.Time
	if err := preview.pool.Raw().QueryRow(preview.ctx, `SELECT issued_at,settled_at FROM `+rpQuotedSchema(preview.service.signin.start.config.Schema)+`.proxy_preview_bindings WHERE version=2`).Scan(&issued, &settled); err != nil {
		t.Fatal("read settled preview binding", err)
	}
	if !settled.Before(issued) || issued.Sub(settled) > identity.MaximumStampLead {
		t.Fatalf("settled_at %v is not within the lead before issued_at %v", settled, issued)
	}
	t.Logf("preview settled_at %v precedes production issued_at %v by %v", settled, issued, issued.Sub(settled))
}
