//go:build integration

package reference_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	rp "github.com/coreos/go-oidc/v3/oidc"
	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
	password "github.com/faustbrian/go-password/v2"
)

const referenceOIDCRedirect = "https://rp.example/callback"
const referenceOIDCOwner = "reference-issuer"

type referenceConfidentialOIDCPolicy struct {
	manager             atomic.Pointer[authorization.SubjectID]
	profile             bool
	consentReads        bool
	clientReads         bool
	clientUpdate        bool
	clientDelete        bool
	clientRotateSecret  bool
	consentDelete       bool
	consentUpdate       bool
	consentReadDisabled atomic.Bool
	clientReadDisabled  atomic.Bool
}

func (p *referenceConfidentialOIDCPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	if r.Tenant == otpTenant && c.PolicyRevision == 9 && r.Subject.Kind == authorization.SubjectUser && r.Subject.ID != "" {
		ownUser := r.Resource.Type == "identity.user" && r.Resource.ID == authorization.ResourceID(r.Subject.ID)
		switch r.Action {
		case "identity.oauth-server.client-get", "identity.oauth-server.client-list":
			manager := p.manager.Load()
			platform := r.Resource.Type == "oauth.platform" && r.Resource.ID == referenceOIDCOwner
			if p.clientReads && !p.clientReadDisabled.Load() && manager != nil && r.Subject.ID == *manager && platform {
				return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
			}
		case "identity.oauth-server.consent-get", "identity.oauth-server.consent-list":
			if p.consentReads && ownUser && !p.consentReadDisabled.Load() {
				return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
			}
		case "identity.oauth-server.consent-delete":
			if p.consentDelete && ownUser {
				return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
			}
		case "identity.oauth-server.consent-update", "identity.oauth-server.consent-update.recover":
			requestAdmission := r.Resource.Type == "identity.request-admission" && string(r.Resource.ID) == string(r.Action)
			if p.consentUpdate && (ownUser || requestAdmission) {
				return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
			}
		case "identity.profile.get", "identity.profile.update":
			if p.profile && ownUser {
				return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
			}
		case "identity.oauth-server.authorize", "identity.oauth-server.continue", "identity.oauth-server.token", "identity.oauth-server.revoke", "identity.oauth-server.end-session":
			if ownUser {
				return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
			}
		case "identity.oauth-server.client-create", "identity.oauth-server.client-update", "identity.oauth-server.client-delete", "identity.oauth-server.client-rotate-secret":
			if r.Action == "identity.oauth-server.client-update" && !p.clientUpdate ||
				r.Action == "identity.oauth-server.client-delete" && !p.clientDelete ||
				r.Action == "identity.oauth-server.client-rotate-secret" && !p.clientRotateSecret {
				break
			}
			manager := p.manager.Load()
			platform := r.Resource.Type == "oauth.platform" && r.Resource.ID == referenceOIDCOwner
			admission := r.Resource.Type == "identity.request-admission" && string(r.Resource.ID) == string(r.Action)
			if manager != nil && r.Subject.ID == *manager && (ownUser || platform || admission) {
				return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
			}
		}
	}
	return (referenceRegistrationPolicy{}).Decide(ctx, c)
}

func TestReferencePostgresManagedConfidentialOIDCHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, oauthConfidentialOIDC: true})
}

// The confidential OIDC issuer with JWT access issues ES256 at+jwt tokens
// signed by its one authority, whose sub is the ID token's sub.
func TestReferencePostgresManagedConfidentialOIDCJWTAccessHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, oauthConfidentialOIDC: true, oauthConfidentialOIDCJWT: true})
}

func configureReferenceConfidentialOIDC(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	issuer, err := oauth.NewIssuer(origin)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := oauth.NewPlatformOwner(referenceOIDCOwner)
	if err != nil {
		t.Fatal(err)
	}
	scopes, err := oauth.NewScopeCatalog([]string{"identity:read"})
	if err != nil {
		t.Fatal(err)
	}
	openid, err := oauth.NewOIDCScopeCatalog([]string{"openid"})
	if err != nil {
		t.Fatal(err)
	}
	var tokenMaterial, intent, requestMaterial, subjectKey [32]byte
	for _, key := range []*[32]byte{&tokenMaterial, &intent, &requestMaterial, &subjectKey} {
		if _, err := rand.Read(key[:]); err != nil {
			t.Fatal("OIDC fixture entropy unavailable")
		}
	}
	tokenKey, err := oauth.NewTokenDigestKey(1, tokenMaterial[:])
	clear(tokenMaterial[:])
	if err != nil {
		t.Fatal(err)
	}
	requestKeys, err := kernel.NewRequestKeyConfig(referenceOIDCOwner, requestMaterial, c.OTP.RequestKeys.Policy)
	clear(requestMaterial[:])
	if err != nil {
		t.Fatal(err)
	}
	signing, err := oauth.NewSigningAuthority(clock.System{}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	configured := oauth.Client{ID: "reference-configured-oauth", Owner: owner, Version: 1, AuthenticationMethod: "client_secret_basic",
		Redirects: []string{referenceOIDCRedirect}, Scopes: scopes.Scopes(), Resource: "https://resource.example"}
	configuredToken, err := oauth.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	configuredWire, err := configuredToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	configuredSecret, err := password.NewSecret([]byte(configuredWire))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := oauth.NewClientSecretVerifier(configured.ID, configured.Version, configuredSecret)
	configuredSecret.Destroy()
	if err != nil {
		t.Fatal(err)
	}
	counters := c.PasswordSignup.Counters
	counters.CommandCounters = &risk.CommandCounterPolicyConfig{Policy: registrationRiskPolicy(t, 9, false)}
	counters.EnforceLockouts = true
	c.OAuthConfidentialOIDC = &reference.OAuthConfidentialOIDCConfiguration{
		Protocol: oauth.Config{AccessFormat: oauth.AccessFormatOpaque, Issuer: issuer, Environment: referenceOIDCOwner, Resource: "https://resource.example", Scopes: scopes, OIDCScopes: openid,
			Clients: []oauth.Client{configured}, ClientSecrets: []oauth.ClientSecretVerifier{verifier},
			ManagedClients: &oauth.ManagedClientPolicy{Owner: owner, TenantID: otpTenant, Redirects: []string{referenceOIDCRedirect}, Scopes: scopes, ConfidentialOIDC: true},
			Discovery:      oauth.DiscoveryConfig{Enabled: true, AuthorizationEndpoint: origin + "/oauth2/authorize", TokenEndpoint: origin + "/oauth2/token", RevocationEndpoint: origin + "/oauth2/revoke"},
			Clock:          clock.System{}, MaximumDuration: c.OTP.Timeout, CodeTTL: time.Minute, ContinuationTTL: time.Minute, AccessTTL: time.Minute, RefreshTTL: time.Hour},
		Schema: "oauth_store", TokenKeys: []oauth.TokenDigestKey{tokenKey}, ActiveTokenKeyVersion: 1, IntentKey: intent, ActiveEnvelopeKeyID: "issue-envelope",
		Coordinator: c.PasswordSignup.Native.Coordinator, RequestKeys: requestKeys, PolicyID: referenceOIDCOwner, Counters: counters,
		SigningAuthority: signing, SubjectKey: subjectKey,
	}
	c.HTTPOAuthConfidentialOIDC = &reference.HTTPOAuthConfidentialOIDCConfiguration{Namespace: "reference-confidential-oidc-http", EmergencyMaximumKeys: 128,
		Degraded: func(context.Context, identityhttp.SafeRateEvent) error {
			t.Error("unexpected shared admission degradation")
			return nil
		}}
}

func proveReferenceConfidentialOIDCHTTPS(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, origin string, cookies []*http.Cookie, wireCSRF string, afterTokens ...func(clientID, idToken string)) {
	t.Helper()
	proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, client, origin, cookies, wireCSRF,
		referenceConfidentialOIDCTrial{Redirect: referenceOIDCRedirect, InitializeSigning: true}, afterTokens...)
}

type referenceConfidentialOIDCTrial struct {
	Label, Redirect      string
	SubjectRegistration  *oauth.OIDCSubjectRegistration
	InitializeSigning    bool
	Public               bool
	PublicEmail          bool
	PublicProfile        bool
	EmailUserInfo        bool
	PhoneUserInfo        bool
	SetDisplayName       func(string)
	KeepLiveGrant        func(referenceConsentDeleteGrant)
	ContinueAfterCapture bool
	ExistingClient       *referenceConsentDeleteGrant
	BeforeAuthorization  func(clientID string)
	Prompt               string
	MaxAge               *uint32
	FreshSession         func() ([]*http.Cookie, string)
	AccountSelection     *referenceOIDCAccountSelectionTrial
	// Creator, when set, is a separate single-factor password session that
	// registers the managed client; the trial session then only authorizes.
	Creator *referenceOIDCClientCreator
	// AMR is the expected signed amr; nil expects a password-only pwd.
	AMR []string
}

type referenceOIDCClientCreator struct {
	Cookies []*http.Cookie
	CSRF    string
}

type referenceOIDCTrialAdministration interface {
	CreateClient(context.Context, oauth.ClientManagementRequest) (oauth.ClientManagementResult, error)
	InstallSigningKey(context.Context, string, *ecdsa.PrivateKey) error
	ActivateSigningKey(context.Context, string) error
}

func proveReferenceConfidentialOIDCTrialHTTPS(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, origin string, cookies []*http.Cookie, wireCSRF string, trial referenceConfidentialOIDCTrial, afterTokens ...func(clientID, idToken string)) string {
	t.Helper()
	issuer, err := url.Parse(origin)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" {
		t.Fatal("Reference OIDC proof requires its actual HTTPS issuer")
	}
	var admin referenceOIDCTrialAdministration
	var protocol oauth.Config
	if trial.Public {
		admin, err = features.OAuthPublicOIDCAdministration()
		protocol = c.OAuthPublicOIDC.Protocol
	} else {
		admin, err = features.OAuthConfidentialOIDCAdministration()
		protocol = c.OAuthConfidentialOIDC.Protocol
	}
	if err != nil {
		t.Fatal("selected native OIDC administration unavailable", err)
	}
	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request := func(method, path, contentType, body string) *http.Request {
		t.Helper()
		var payload io.Reader
		if body != "" {
			payload = strings.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, origin+path, payload)
		if err != nil {
			t.Fatal("invalid local OIDC request")
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		return req
	}
	call := func(req *http.Request, want int) ([]byte, http.Header) {
		t.Helper()
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatal("Reference issuer HTTPS request failed", req.URL.Path)
		}
		defer resp.Body.Close()
		got, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
		if err != nil || resp.StatusCode != want {
			t.Fatalf("%s %s: got %d; want %d", req.Method, req.URL.Path, resp.StatusCode, want)
		}
		return got, resp.Header
	}
	if trial.InitializeSigning {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if err := admin.InstallSigningKey(ctx, "reference-key", key); err != nil {
			t.Fatal("install managed issuer signing key", err)
		}
		call(request(http.MethodGet, "/.well-known/jwks.json", "", ""), http.StatusOK)
		if err := admin.ActivateSigningKey(ctx, "reference-key"); err != nil {
			t.Fatal("activate the published signing key", err)
		}
	}
	creatorCookies, creatorCSRF := cookies, wireCSRF
	if trial.Creator != nil {
		creatorCookies, creatorCSRF = trial.Creator.Cookies, trial.Creator.CSRF
	}
	csrf, err := session.ParseCSRFToken(creatorCSRF)
	if err != nil {
		t.Fatal("password signin did not supply the original synchronizer")
	}
	attrs, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	var sessionWire string
	for _, cookie := range creatorCookies {
		if cookie.Name == attrs.Name {
			sessionWire = cookie.Value
		}
	}
	if sessionWire == "" {
		t.Fatal("password signin did not supply the ordinary session cookie")
	}
	scopes := []string{"openid"}
	if trial.EmailUserInfo {
		scopes = append(scopes, "email")
	}
	if trial.PhoneUserInfo {
		scopes = append(scopes, "phone")
	}
	if trial.SetDisplayName != nil {
		scopes = append(scopes, "profile")
	}
	var clientID, secret string
	var clientVersion uint64
	if trial.ExistingClient == nil {
		requestKey, err := identity.NewIdempotencyKey([]byte("reference-managed-oidc-client-create" + trial.Label))
		if err != nil {
			t.Fatal(err)
		}
		created, err := admin.CreateClient(ctx, oauth.ClientManagementRequest{
			Owner: protocol.ManagedClients.Owner, TenantID: otpTenant, Public: trial.Public,
			Session: auth.NewBearerCredential(sessionWire), CSRF: csrf, Origin: origin, Network: "127.0.0.1",
			RequestKey: requestKey, Redirects: []string{trial.Redirect}, Scopes: scopes,
			PostLogoutRedirects: protocol.ManagedClients.PostLogoutRedirects,
			SubjectRegistration: trial.SubjectRegistration,
		})
		if err != nil || created.Completion.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("genuine managed OIDC registration did not commit", err)
		}
		if trial.Public {
			if !created.Client.Public || created.Client.AuthenticationMethod != "none" || created.Secret != (oauth.Token{}) {
				t.Fatal("managed public client did not retain none authentication and absent secret custody")
			}
		} else {
			secret, err = created.Secret.Reveal()
			if err != nil {
				t.Fatal("managed client secret was not revealed once")
			}
		}
		clientID, clientVersion = created.Client.ID, created.Client.Version
	} else {
		clientID, secret, clientVersion = trial.ExistingClient.ClientID, trial.ExistingClient.ClientSecret, trial.ExistingClient.ClientVersion
	}
	if trial.BeforeAuthorization != nil {
		trial.BeforeAuthorization(clientID)
	}
	rpCtx := rp.ClientContext(ctx, &browser)
	provider, err := rp.NewProvider(rpCtx, origin)
	if err != nil || provider.Endpoint().AuthURL != origin+"/oauth2/authorize" || provider.Endpoint().TokenURL != origin+"/oauth2/token" {
		t.Fatal("independent RP could not discover the selected issuer routes")
	}
	if trial.PublicEmail {
		assertReferencePublicEmailOIDCMetadata(t, provider, origin)
	} else if trial.PublicProfile {
		assertReferencePublicProfileOIDCMetadata(t, provider, origin)
	} else if trial.Public && trial.SubjectRegistration != nil {
		assertReferencePublicOIDCMetadataWithSubjects(t, provider, origin, []string{"public", "pairwise"})
	} else if trial.Public {
		assertReferencePublicOIDCMetadata(t, provider, origin)
	}
	verifier := strings.Repeat("a", 43)
	challenge, err := oauth.S256Challenge(verifier)
	if err != nil {
		t.Fatal(err)
	}
	nonce := "reference-nonce" + trial.Label
	prompt := trial.Prompt
	if prompt == "" {
		prompt = "consent"
	}
	query := url.Values{"response_type": {"code"}, "scope": {strings.Join(scopes, " ")}, "client_id": {clientID}, "redirect_uri": {trial.Redirect},
		"resource": {protocol.Resource}, "state": {"reference-state"}, "nonce": {nonce},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"}, "prompt": {prompt}}
	if trial.MaxAge != nil {
		query.Set("max_age", strconv.FormatUint(uint64(*trial.MaxAge), 10))
	}
	start := request(http.MethodGet, "/oauth2/authorize?"+query.Encode(), "", "")
	for _, cookie := range cookies {
		start.AddCookie(cookie)
	}
	if trial.AccountSelection != nil {
		for _, cookie := range trial.AccountSelection.cookies {
			start.AddCookie(cookie)
		}
	}
	wire, _ := call(start, http.StatusOK)
	var interaction struct {
		Outcome, Continuation string
		ExpiresAt             time.Time `json:"expires_at"`
	}
	wantInteraction := "consent_required"
	if trial.FreshSession != nil {
		wantInteraction = "fresh_authentication_required"
	}
	if trial.AccountSelection != nil {
		wantInteraction = "account_selection_required"
	}
	if err := json.Unmarshal(wire, &interaction); err != nil || interaction.Outcome != wantInteraction || interaction.Continuation == "" {
		t.Fatal("ordinary signed-in browser did not receive closed native consent")
	}
	approval, err := json.Marshal(struct {
		ClientID           string `json:"client_id"`
		Continuation       string `json:"continuation"`
		Approve            bool   `json:"approve"`
		SelectionSlot      *uint8 `json:"selection_slot,omitempty"`
		SelectionSessionID string `json:"selection_session_id,omitempty"`
	}{ClientID: clientID, Continuation: interaction.Continuation, Approve: true, SelectionSlot: referenceOIDCSelectionSlot(trial.AccountSelection), SelectionSessionID: referenceOIDCSelectionID(trial.AccountSelection)})
	if err != nil {
		t.Fatal(err)
	}
	var selectedFreshCSRF string
	continueRequest := func(cookies []*http.Cookie, csrf string) *http.Request {
		req := request(http.MethodPost, "/oauth2/continue", "application/json", string(approval))
		req.Header.Set("Origin", origin)
		req.Header.Set("X-CSRF-Token", csrf)
		for _, cookie := range cookies {
			req.AddCookie(cookie)
		}
		if trial.AccountSelection != nil {
			for _, cookie := range trial.AccountSelection.cookies {
				req.AddCookie(cookie)
			}
			req.Header.Set("X-Account-Set-Target-CSRF", trial.AccountSelection.csrf)
			if selectedFreshCSRF != "" {
				req.Header.Set("X-Account-Set-Actor-Slot", "1")
				req.Header.Set("X-Account-Set-Reauthentication-CSRF", selectedFreshCSRF)
			}
		}
		return req
	}
	var authenticatedAt time.Time
	if trial.AccountSelection != nil {
		authenticatedAt = trial.AccountSelection.authenticatedAt
		for _, variant := range []string{"missing target cookie", "wrong target synchronizer"} {
			if variant == "wrong target synchronizer" && trial.AccountSelection.freshSession != nil {
				continue // Reaches native target admission only after genuine B2 below.
			}
			denied := continueRequest(cookies, wireCSRF)
			if variant == "missing target cookie" {
				denied.Header.Del("Cookie")
				for _, cookie := range append(append([]*http.Cookie{}, cookies...), trial.AccountSelection.cookies...) {
					if cookie.Name != "__Host-identity-account-slot-2" {
						denied.AddCookie(cookie)
					}
				}
			} else {
				denied.Header.Set("X-Account-Set-Target-CSRF", wireCSRF)
			}
			wire, headers := call(denied, http.StatusBadRequest)
			var failure struct {
				Error string `json:"error"`
			}
			if json.Unmarshal(wire, &failure) != nil || failure.Error != "invalid_grant" || headers.Get("Location") != "" || headers.Get("Set-Cookie") != "" {
				t.Fatal("selection denial disclosed original custody or redirected")
			}
		}
	}
	if trial.FreshSession != nil {
		denial, headers := call(continueRequest(cookies, wireCSRF), http.StatusForbidden)
		var failure struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(denial, &failure) != nil || failure.Error != "login_required" || headers.Get("Location") != "" || headers.Get("Set-Cookie") != "" {
			t.Fatal("old session did not receive closed fresh-authentication denial")
		}
		cookies, wireCSRF = trial.FreshSession()
		if wireCSRF == "" || !time.Now().Before(interaction.ExpiresAt) {
			t.Fatal("fresh login did not complete inside the original protected deadline")
		}
		authenticatedAt = referenceOIDCSessionAuthenticationTime(t, ctx, features, cookies, attrs.Name, sessionWire)
	}
	if choice := trial.AccountSelection; choice != nil && choice.freshSession != nil {
		var denied []byte
		var denialHeaders http.Header
		denyOldAuthentication := func() { denied, denialHeaders = call(continueRequest(cookies, wireCSRF), http.StatusForbidden) }
		if choice.expireInProtectedWork != nil {
			choice.expireInProtectedWork(denyOldAuthentication)
		} else {
			denyOldAuthentication()
		}
		var failure struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(denied, &failure) != nil || failure.Error != "login_required" || denialHeaders.Get("Location") != "" || denialHeaders.Get("Set-Cookie") != "" {
			t.Fatal("selected enrolled B did not require genuine new authentication")
		}
		cookies, selectedFreshCSRF = choice.freshSession()
		if selectedFreshCSRF == "" || !time.Now().Before(interaction.ExpiresAt) {
			t.Fatal("selected genuine B2 did not retain original interaction deadline")
		}
		authenticatedAt = referenceOIDCSessionAuthenticationTime(t, ctx, features, cookies, attrs.Name, sessionWire)
		for _, variant := range []string{"old B synchronizer", "wrong target synchronizer", "wrong original slot"} {
			wrong := continueRequest(cookies, wireCSRF)
			switch variant {
			case "old B synchronizer":
				wrong.Header.Set("X-Account-Set-Reauthentication-CSRF", choice.csrf)
			case "wrong target synchronizer":
				wrong.Header.Set("X-Account-Set-Target-CSRF", wireCSRF)
			case "wrong original slot":
				wrong.Header.Set("X-Account-Set-Actor-Slot", "2")
			}
			denied, denialHeaders = call(wrong, http.StatusBadRequest)
			if json.Unmarshal(denied, &failure) != nil || failure.Error != "invalid_grant" || denialHeaders.Get("Location") != "" || denialHeaders.Get("Set-Cookie") != "" {
				t.Fatal("selected fresh proof lost independent original/target custody", variant)
			}
		}
	}
	wire, headers := call(continueRequest(cookies, wireCSRF), http.StatusSeeOther)
	if trial.AccountSelection != nil {
		denied, replayHeaders := call(continueRequest(cookies, wireCSRF), http.StatusBadRequest)
		var failure struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(denied, &failure) != nil || failure.Error != "invalid_grant" || replayHeaders.Get("Location") != "" || replayHeaders.Get("Set-Cookie") != "" {
			t.Fatal("selection continuation replay disclosed a second authorization")
		}
	}
	location, err := url.Parse(headers.Get("Location"))
	expectedRedirect, expectedErr := url.Parse(trial.Redirect)
	if err != nil || expectedErr != nil || len(wire) != 0 || location.Host != expectedRedirect.Host || location.Scheme != expectedRedirect.Scheme || location.Path != expectedRedirect.Path ||
		location.Query().Get("state") != "reference-state" || location.Query().Get("iss") != origin || location.Query().Get("code") == "" {
		t.Fatal("consent did not return the exact guarded RP callback")
	}
	formRequest := func(path string, form url.Values) *http.Request {
		if trial.Public {
			form.Set("client_id", clientID)
		}
		req := request(http.MethodPost, path, "application/x-www-form-urlencoded", form.Encode())
		if !trial.Public {
			req.SetBasicAuth(clientID, secret)
		}
		return req
	}
	type tokenResult struct {
		Access    string `json:"access_token"`
		Refresh   string `json:"refresh_token"`
		ID        string `json:"id_token"`
		ExpiresIn int64  `json:"expires_in"`
	}
	var issued, rotated tokenResult
	issueStarted := time.Now()
	wire, _ = call(formRequest("/oauth2/token", url.Values{"grant_type": {"authorization_code"}, "code": {location.Query().Get("code")},
		"redirect_uri": {trial.Redirect}, "code_verifier": {verifier}}), http.StatusOK)
	if json.Unmarshal(wire, &issued) != nil || issued.ID == "" || issued.Access == "" || issued.Refresh == "" {
		t.Fatal("S256 exchange did not return fresh ID, access and refresh tokens")
	}
	idToken, err := provider.Verifier(&rp.Config{ClientID: clientID}).Verify(rpCtx, issued.ID)
	if err != nil || idToken.Nonce != nonce || idToken.Subject == "" {
		t.Fatal("independent RP did not verify issuer, signature, audience and nonce")
	}
	var idClaims map[string]json.RawMessage
	if err := idToken.Claims(&idClaims); err != nil {
		t.Fatal("decode independently verified ID token claims", err)
	}
	if !authenticatedAt.IsZero() {
		var claim int64
		if json.Unmarshal(idClaims["auth_time"], &claim) != nil || claim != authenticatedAt.Unix() {
			t.Fatal("signed auth_time did not match the newly authenticated password session")
		}
	}
	wantAMR := []string{"pwd"}
	if trial.AMR != nil {
		wantAMR = trial.AMR
	}
	var amr []string
	if json.Unmarshal(idClaims["amr"], &amr) != nil || !slices.Equal(amr, wantAMR) {
		t.Fatal("signed amr did not name the original session's methods", amr)
	}
	for _, name := range []string{"email", "email_verified", "name", "phone_number", "phone_number_verified"} {
		if _, present := idClaims[name]; present {
			t.Fatal("independently verified ID token disclosed an optional UserInfo claim", name)
		}
	}
	userInfo := func(access string, status int, expected map[string]any) {
		t.Helper()
		req := request(http.MethodGet, "/oauth2/userinfo", "", "")
		req.Header.Set("Authorization", "Bearer "+access)
		wire, _ := call(req, status)
		var claims map[string]any
		if json.Unmarshal(wire, &claims) != nil {
			t.Fatal("decode bearer-only HTTPS UserInfo claims")
		}
		if status != http.StatusOK {
			for _, name := range []string{"sub", "email", "email_verified", "name", "phone_number", "phone_number_verified"} {
				if _, present := claims[name]; present {
					t.Fatal("denied bearer UserInfo disclosed account claims")
				}
			}
			return
		}
		if len(claims) != len(expected)+1 || claims["sub"] != idToken.Subject {
			t.Fatal("bearer UserInfo changed the independently verified subject or emitted unexpected claims")
		}
		for key, value := range expected {
			if claims[key] != value {
				t.Fatal("consented bearer UserInfo did not return the expected current claim", key)
			}
		}
	}
	var expected map[string]any
	if trial.EmailUserInfo {
		expected = map[string]any{"email": "registered@example.invalid", "email_verified": true}
	}
	if trial.PhoneUserInfo {
		expected = map[string]any{"phone_number": "+12025550123", "phone_number_verified": true}
	}
	jwtAccess := c.OAuthConfidentialOIDC != nil && c.OAuthConfidentialOIDC.Protocol.AccessFormat == oauth.AccessFormatJWT
	checkJWT := func(name, access string) {
		t.Helper()
		parts := strings.Split(access, ".")
		if len(parts) != 3 {
			t.Fatal("JWT access token is not a compact JWS", name)
		}
		header, _ := base64.RawURLEncoding.DecodeString(parts[0])
		payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
		var claims map[string]any
		if string(header) != `{"alg":"ES256","typ":"at+jwt","kid":"reference-key"}` || json.Unmarshal(payload, &claims) != nil ||
			claims["sub"] != idToken.Subject || claims["client_id"] != clientID || claims["iss"] != origin {
			t.Fatal("OIDC JWT access header or claims", name, string(header), claims["sub"], idToken.Subject)
		}
		// The ES256 signature verifies with the key the JWKS route serves.
		jwksWire, _ := call(request(http.MethodGet, "/.well-known/jwks.json", "", ""), http.StatusOK)
		var jwks oauth.JWKS
		if json.Unmarshal(jwksWire, &jwks) != nil {
			t.Fatal("decode served JWKS")
		}
		verified := false
		for _, key := range jwks.Keys {
			if key.Kid != "reference-key" || key.Alg != "ES256" {
				continue
			}
			x, _ := base64.RawURLEncoding.DecodeString(key.X)
			y, _ := base64.RawURLEncoding.DecodeString(key.Y)
			served := ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
			signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
			digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
			verified = len(signature) == 64 && ecdsa.Verify(&served, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:]))
		}
		if !verified {
			t.Fatal("OIDC JWT access signature does not verify with the served JWKS key", name)
		}
	}
	if jwtAccess {
		checkJWT("issued", issued.Access)
	}
	userInfo(issued.Access, http.StatusOK, expected)
	if trial.KeepLiveGrant != nil {
		if issued.ExpiresIn <= 0 || issued.ExpiresIn > int64(protocol.AccessTTL/time.Second) {
			t.Fatal("original grant did not return a bounded live access lifetime")
		}
		trial.KeepLiveGrant(referenceConsentDeleteGrant{ClientID: clientID, ClientVersion: clientVersion, ClientSecret: secret, AccessToken: issued.Access, IDToken: issued.ID,
			RefreshToken: issued.Refresh, ValidUntil: issueStarted.Add(time.Duration(issued.ExpiresIn) * time.Second)})
		if !trial.ContinueAfterCapture {
			return idToken.Subject
		}
	}
	if trial.SetDisplayName != nil {
		for _, name := range []string{"First Reference display name", "Changed Reference display name"} {
			trial.SetDisplayName(name)
			userInfo(issued.Access, http.StatusOK, map[string]any{"name": name})
		}
	}
	refresh := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {issued.Refresh}}
	narrowed := trial.EmailUserInfo || trial.PhoneUserInfo || trial.SetDisplayName != nil
	if narrowed {
		refresh.Set("scope", "openid")
	}
	refreshStarted := time.Now()
	wire, _ = call(formRequest("/oauth2/token", refresh), http.StatusOK)
	if json.Unmarshal(wire, &rotated) != nil || rotated.Access == "" || rotated.Access == issued.Access || rotated.Refresh == "" || rotated.Refresh == issued.Refresh {
		t.Fatal("durable refresh did not rotate both credentials")
	}
	if (narrowed || trial.Public) && (rotated.ExpiresIn <= 0 || rotated.ExpiresIn > int64(protocol.AccessTTL/time.Second)) {
		t.Fatal("narrowed refresh did not return a bounded live access lifetime")
	}
	if jwtAccess {
		checkJWT("refresh-rotated", rotated.Access)
	}
	userInfo(rotated.Access, http.StatusOK, nil)
	call(formRequest("/oauth2/revoke", url.Values{"token": {rotated.Refresh}, "token_type_hint": {"refresh_token"}}), http.StatusOK)
	userInfo(rotated.Access, http.StatusUnauthorized, nil)
	if (narrowed || trial.Public) && !time.Now().Before(refreshStarted.Add(time.Duration(rotated.ExpiresIn)*time.Second)) {
		t.Fatal("final bearer expired before its revocation denial could be established")
	}
	for _, after := range afterTokens {
		after(clientID, issued.ID)
	}
	return idToken.Subject
}

func referenceOIDCSessionAuthenticationTime(t *testing.T, ctx context.Context, features reference.FeatureSet, cookies []*http.Cookie, name, previous string) time.Time {
	t.Helper()
	for _, cookie := range cookies {
		if cookie.Name != name {
			continue
		}
		if cookie.Value == previous {
			t.Fatal("fresh login returned the original session")
		}
		token, err := session.ParseToken(cookie.Value)
		if err != nil {
			t.Fatal("fresh login returned no session token")
		}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal(err)
		}
		sessions, err := features.Sessions()
		if err != nil {
			t.Fatal(err)
		}
		current, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
		if err != nil || !current.Authenticated {
			t.Fatal("fresh genuine session not readable", err)
		}
		bindings, err := current.Session.Bindings()
		if err != nil || bindings.Authentication.Proof.Method != "password" || bindings.Authentication.Proof.IssuedAt.IsZero() {
			t.Fatal("fresh session did not retain its native password proof", err)
		}
		return bindings.Authentication.Proof.IssuedAt
	}
	t.Fatal("fresh login did not return the configured issuer cookie")
	return time.Time{}
}
