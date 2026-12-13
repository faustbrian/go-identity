//go:build integration

package reference_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	"github.com/jackc/pgx/v5"
)

func TestNativeStoredDiscordRefresh(t *testing.T) {
	for _, mode := range []string{"rotation", "changed-authority", "missing-successor"} {
		t.Run(mode, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, socialProviderRefresh: "rotation",
				socialDiscordRefresh: &referenceDiscordRefreshFixture{mode: mode},
			}, true)
		})
	}
}

// Reuse the genuine registration/session/migration graph, but compose only the
// native public owners for Discord. No Reference refresh endpoint is installed.
type referenceDiscordRefreshFixture struct {
	mode, challenge, redirect string
	mu                        sync.Mutex
	codeSends, userInfoSends  int
	refreshTokens             []string
}

func (f *referenceDiscordRefreshFixture) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if r.Host != "discord.com" || r.URL.RawQuery != "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/api/v10/users/@me" {
		f.userInfoSends++
		if r.Header.Get("Authorization") != "Bearer synthetic-discord-initial-access" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"id": referenceDiscordLinkedSubject})
		return
	}
	if r.Method != http.MethodPost || r.URL.Path != "/api/oauth2/token" || r.Header.Get("Authorization") != "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if r.ParseForm() != nil || r.PostForm.Get("client_id") != "native-discord-refresh-client" || r.PostForm.Get("client_secret") != "synthetic-discord-client-secret" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		f.codeSends++
		digest := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if f.codeSends != 1 || r.PostForm.Get("code") != "synthetic-discord-code" || r.PostForm.Get("redirect_uri") != f.redirect ||
			base64.RawURLEncoding.EncodeToString(digest[:]) != f.challenge {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "synthetic-discord-initial-access", "refresh_token": "synthetic-discord-refresh-v1", "token_type": "Bearer", "expires_in": 600, "scope": "identify"})
	case "refresh_token":
		f.refreshTokens = append(f.refreshTokens, r.PostForm.Get("refresh_token"))
		want, successor := "synthetic-discord-refresh-v1", "synthetic-discord-refresh-v2"
		if len(f.refreshTokens) == 2 {
			want, successor = "synthetic-discord-refresh-v2", "synthetic-discord-refresh-v3"
		}
		// Native Refresh presents the retained grant without requesting a new scope.
		// The separate response policy still requires Discord to report identify.
		if len(f.refreshTokens) > 2 || r.PostForm.Get("refresh_token") != want || r.PostForm.Has("scope") || r.PostForm.Has("code") || r.PostForm.Has("code_verifier") || r.PostForm.Has("redirect_uri") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		response := map[string]any{"access_token": "synthetic-discord-successor-access", "token_type": "Bearer", "expires_in": 120, "scope": "identify"}
		if f.mode != "missing-successor" {
			response["refresh_token"] = successor
		}
		_ = json.NewEncoder(w).Encode(response)
	default:
		w.WriteHeader(http.StatusBadRequest)
	}
}

func (f *referenceDiscordRefreshFixture) assertCalls(t *testing.T, refreshTokens ...string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.codeSends != 1 || f.userInfoSends != 1 || !slices.Equal(f.refreshTokens, refreshTokens) {
		t.Fatalf("Discord code/UserInfo/refresh call counts changed: %d/%d/%d", f.codeSends, f.userInfoSends, len(f.refreshTokens))
	}
}

func proveNativeStoredDiscordRefresh(t *testing.T, ctx context.Context, c reference.StoreConfiguration, d reference.ReferenceDependencies,
	origin string, f *referenceDiscordRefreshFixture, user identity.UserID, cookies []*http.Cookie, wireCSRF string,
	fresh func(...string) ([]*http.Cookie, string)) {
	t.Helper()
	if c.SocialOAuth == nil || f == nil || len(cookies) != 1 {
		t.Fatal("genuine PostgreSQL social graph and authenticated password session required")
	}
	f.redirect = origin + "/native/discord/callback"
	provider, err := oauth.NewOAuth2UserInfoProviderWithPolicy(oauth.OAuth2UserInfoConfig{
		ID: "discord", Version: 1, Issuer: "https://discord.com",
		AuthorizationEndpoint: "https://discord.com/api/oauth2/authorize", TokenEndpoint: "https://discord.com/api/oauth2/token",
		UserInfoEndpoint: "https://discord.com/api/v10/users/@me", RedirectURI: f.redirect,
		ClientID: "native-discord-refresh-client", ClientSecret: []byte("synthetic-discord-client-secret"), ClientAuthentication: oauth.ClientSecretPost,
		Scopes: []string{"identify"}, SubjectClaim: "id", SubjectEncoding: oauth.OAuth2DiscordSnowflakeSubject,
		HTTPClient: referenceDiscordTLS(t, http.HandlerFunc(f.serve)), Timeout: 2 * time.Second,
	}, oauth.OAuth2DiscordOAuthAppPolicy)
	if err != nil {
		t.Fatal("construct exact synthetic verified-TLS Discord profile", err)
	}
	t.Cleanup(provider.Close)
	n := *c.SocialOAuth
	validation := c.Session.Native.Validation
	validation.Clock = c.Session.Native.Execution.Clock
	link, err := oauthpg.NewLinkService(d.PostgreSQL, oauthpg.LinkServiceConfig{
		Schema: n.Schema, ConfigurationID: "native-discord-refresh-v1", PolicyID: n.PolicyID, Origin: origin,
		Providers: []oauth.Provider{provider}, CallbackAllowlist: n.CallbackAllowlist,
		Session:  sessionpg.SessionServiceConfig{Repository: c.Session.Native.Execution.Repository, Profile: c.PasswordSignin.Native.Profile, Validation: validation},
		CSRFKeys: c.Session.CSRFKeys, Coordinator: n.Coordinator, Counters: n.Counters,
		Capability: n.Issuer, CapabilityPreparation: c.PasswordSignup.Preparation, MaximumDuration: n.MaximumDuration, StateLifetime: n.StateLifetime,
		AuditRetentionPolicyVersion: c.Session.Native.Execution.AuditRetentionVersion,
		IntentKey:                   n.IntentKey, CurrentStateKeyVersion: n.CurrentStateKeyVersion, StateKeys: n.StateKeys,
		CurrentPKCEKeyVersion: n.CurrentPKCEKeyVersion, PKCECommitmentKeys: n.PKCECommitmentKeys, CurrentEnvelopeKey: n.CurrentEnvelopeKey, EnvelopeKeys: n.EnvelopeKeys,
	})
	if err != nil {
		t.Fatal("compose native Discord link", err)
	}
	csrf, err := session.ParseCSRFToken(wireCSRF)
	if err != nil {
		t.Fatal(err)
	}
	bearer := auth.NewBearerCredential(cookies[0].Value)
	app, err := oauth.NewValidatedCallbackURL(n.CallbackAllowlist[0], n.CallbackAllowlist)
	if err != nil {
		t.Fatal(err)
	}
	failure, err := oauth.NewValidatedCallbackURL(n.CallbackAllowlist[1], n.CallbackAllowlist)
	if err != nil {
		t.Fatal(err)
	}
	scopes, _ := oauth.NewScopeSet([]string{"identify"})
	key, _ := identity.NewIdempotencyKey([]byte("native-discord-refresh-link"))
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{
		Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)},
		Action: "identity.account.link-start", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)},
		Environment: authorization.Environment{Time: time.Now().UTC()},
	}}
	start, err := link.LinkStart(ctx, oauth.LinkStartRequest{TenantID: otpTenant, Provider: "discord", Callback: app, ErrorCallback: failure,
		Scopes: scopes, SignupDisabled: true, IdempotencyKey: key, Session: bearer, CSRFToken: csrf, Caller: caller, Origin: origin, Network: "127.0.0.1"})
	if err != nil {
		t.Fatal("real native Discord explicit link start", err)
	}
	query := start.RedirectURI.Query()
	if query.Get("scope") != "identify" || query.Get("code_challenge_method") != "S256" || len(query.Get("code_challenge")) != 43 {
		t.Fatal("native Discord link lost exact identify/PKCE selection")
	}
	f.mu.Lock()
	f.challenge = query.Get("code_challenge")
	f.mu.Unlock()
	callback, err := oauth.ParseOAuth2QueryCallbackWithPolicy(ctx,
		(url.Values{"code": {"synthetic-discord-code"}, "state": {query.Get("state")}, "iss": {"https://discord.com"}}).Encode(),
		f.redirect, provider.OAuth2Profile(), oauth.OAuth2DiscordOAuthAppPolicy)
	if err != nil {
		t.Fatal(err)
	}
	defer callback.Destroy()
	linked, err := link.Callback(ctx, oauth.CallbackRequest{Callback: callback, TenantID: otpTenant, Session: bearer, Origin: origin, Network: "127.0.0.1"})
	account, ok := linked.Outcome.Identity()
	if err != nil || !ok || account.UserID != user || account.ProviderID != "discord" || account.ProviderSubject != referenceDiscordLinkedSubject || account.Outcome != "link" {
		t.Fatal("real Discord exchange did not persist exact existing-owner account", err)
	}
	f.assertCalls(t)
	refresh, err := oauthpg.NewProviderRefreshService(link, []string{"discord"})
	if err != nil {
		t.Fatal("explicit native Discord stored refresh selection", err)
	}
	caller.Request.Action = "identity.account.refresh-token"
	caller.Request.Resource = authorization.Resource{Type: "identity.account", ID: authorization.ResourceID(account.AccountID)}
	request := oauthpg.ProviderRefreshRequest{TenantID: otpTenant, Account: account.AccountID, ExpectedVersion: 1, Session: bearer,
		CSRFToken: csrf, Caller: caller, Origin: origin, Network: "127.0.0.1"}
	if got, err := refresh.Refresh(ctx, request); err == nil || got != (oauthpg.ProviderRefreshResult{}) {
		t.Fatal("pre-link session retained refresh authority")
	}
	f.assertCalls(t)
	freshSession := func() {
		t.Helper()
		cookies, wire := fresh()
		if len(cookies) != 1 {
			t.Fatal("missing current password-authenticated session")
		}
		request.Session = auth.NewBearerCredential(cookies[0].Value)
		request.CSRFToken, err = session.ParseCSRFToken(wire)
		if err != nil {
			t.Fatal(err)
		}
	}
	freshSession()
	invalid := request
	invalid.ExpectedVersion = 2
	if got, err := refresh.Refresh(ctx, invalid); err == nil || got != (oauthpg.ProviderRefreshResult{}) {
		t.Fatal("noncurrent stored grant version was admitted")
	}
	f.assertCalls(t)
	if f.mode == "changed-authority" {
		if _, err := d.PostgreSQL.Raw().Exec(ctx, `UPDATE identity.accounts SET social_link_version=social_link_version+1 WHERE tenant_id=$1 AND account_id=$2`, otpTenant, string(account.AccountID)); err != nil {
			t.Fatal("change synthetic authoritative account version", err)
		}
		if got, err := refresh.Refresh(ctx, request); err == nil || got != (oauthpg.ProviderRefreshResult{}) {
			t.Fatal("changed authoritative link used the predecessor grant")
		}
		f.assertCalls(t)
		return
	}
	table := pgx.Identifier{n.Schema, "token_sets"}.Sanitize()
	sessionTable := pgx.Identifier{c.Session.Native.Execution.Repository.Schema, "sessions"}.Sanitize()
	counts := func() [3]int {
		t.Helper()
		var result [3]int
		if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.users),(SELECT count(*) FROM identity.accounts),(SELECT count(*) FROM `+sessionTable+`)`).Scan(&result[0], &result[1], &result[2]); err != nil {
			t.Fatal(err)
		}
		return result
	}
	readVault := func() (string, []byte, int64) {
		t.Helper()
		var version string
		var ciphertext []byte
		var linkVersion int64
		if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT v.version::text,v.token_ciphertext,a.social_link_version::bigint FROM `+table+` v JOIN identity.accounts a USING(tenant_id,user_id,account_id) WHERE v.tenant_id=$1 AND v.account_id=$2`, otpTenant, string(account.AccountID)).Scan(&version, &ciphertext, &linkVersion); err != nil {
			t.Fatal(err)
		}
		return version, ciphertext, linkVersion
	}
	beforeCounts := counts()
	version, originalCiphertext, originalLink := readVault()
	defer clear(originalCiphertext)
	if version != "1" || len(originalCiphertext) == 0 {
		t.Fatal("real link did not produce encrypted initial custody")
	}
	first, err := refresh.Refresh(ctx, request)
	if f.mode == "missing-successor" {
		var unknown identity.UnknownCommitError
		if !errors.As(err, &unknown) || unknown.CommandID == "" || first != (oauthpg.ProviderRefreshResult{}) {
			t.Fatal("missing successor did not preserve original unknown outcome", err)
		}
		var repeated identity.UnknownCommitError
		if got, err := refresh.Refresh(ctx, request); !errors.As(err, &repeated) || repeated.CommandID != unknown.CommandID || got != (oauthpg.ProviderRefreshResult{}) {
			t.Fatal("missing-successor replay lost its original unknown correlation", err)
		}
		version, ciphertext, linkVersion := readVault()
		defer clear(ciphertext)
		if version != "1" || !slices.Equal(ciphertext, originalCiphertext) || linkVersion != originalLink || counts() != beforeCounts {
			t.Fatal("unknown refresh changed existing custody, authority or identity/session cardinality")
		}
		f.assertCalls(t, "synthetic-discord-refresh-v1")
		return
	}
	if err != nil || first.CommandID == "" || first.BeforeVersion != 1 || first.AfterVersion != 2 || first.Rejected || first.AccessExpiresAt.IsZero() {
		t.Fatal("native Discord refresh did not commit v1 to v2", err)
	}
	assertReceipt := func(want oauthpg.ProviderRefreshResult) {
		t.Helper()
		got, err := refresh.Refresh(ctx, request)
		if err != nil || got != want || counts() != beforeCounts {
			t.Fatal("exact refresh replay changed receipt or created identity/session state", err)
		}
	}
	assertReceipt(first)
	f.assertCalls(t, "synthetic-discord-refresh-v1")
	version, nextCiphertext, nextLink := readVault()
	defer clear(nextCiphertext)
	if version != "2" || nextLink != originalLink+1 || slices.Equal(nextCiphertext, originalCiphertext) {
		t.Fatal("first refresh did not atomically advance encrypted custody and social-link authority")
	}
	request.ExpectedVersion = 2
	second, err := refresh.Refresh(ctx, request)
	if err != nil || second.CommandID == "" || second.CommandID == first.CommandID || second.BeforeVersion != 2 || second.AfterVersion != 3 || second.Rejected || second.AccessExpiresAt.IsZero() {
		t.Fatal("native Discord refresh did not consume stored successor for v2 to v3", err)
	}
	assertReceipt(second)
	request.ExpectedVersion = 1
	assertReceipt(first)
	f.assertCalls(t, "synthetic-discord-refresh-v1", "synthetic-discord-refresh-v2")
	version, lastCiphertext, lastLink := readVault()
	defer clear(lastCiphertext)
	if version != "3" || lastLink != originalLink+2 || slices.Equal(lastCiphertext, nextCiphertext) {
		t.Fatal("second refresh did not preserve exact durable version lineage")
	}
}
