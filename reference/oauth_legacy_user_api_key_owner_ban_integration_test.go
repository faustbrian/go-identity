//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
)

// Both surfaces use one application policy and the same primary data. Only the
// cookie surface can issue the genuine MFA credential required by AdminUserBan.
type referenceLegacyOwnerBanPolicy struct {
	admin referenceUserStatusAdministrationPolicy
}

func (p *referenceLegacyOwnerBanPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if c.Request.Action == "identity.admin.user-ban" || c.Request.Action == "identity.admin.user-unban" {
		return p.admin.Decide(ctx, c)
	}
	return (referenceOAuthLegacyUserAPIKeyExchangePolicy{}).Decide(ctx, c)
}

func TestReferencePostgresOAuthLegacyUserAPIKeyOwnerBanHTTPS(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second+referenceFixtureSetupTimeout(t))
	defer cancel()
	live := newLiveStoresProfile(t, ctx, false, true)
	admin, deps, worker := otpGraphConfiguration(t, live.config)
	deps.PostgreSQL = live.pool
	configureReferencePreAuth(t, &admin)
	configureReferenceSignin(t, &admin)
	network := httptest.NewUnstartedServer(nil)
	t.Cleanup(network.Close)
	origin := "https://" + network.Listener.Addr().String()
	admin.OTP.PreAuth.Origin = origin
	admin.Velocity.LeaseDuration, admin.Velocity.PrimaryTimeout = 10*time.Second, referenceFixtureSetupTimeout(t)
	admin.HTTPRate = &reference.HTTPRateConfiguration{Namespace: "reference-registration", IdentifierKey: [32]byte{1}, MaximumDuration: time.Second, Timeout: 500 * time.Millisecond, LockTimeout: 250 * time.Millisecond, RollbackTimeout: 250 * time.Millisecond}
	deviceKey, err := session.NewBrowserDeviceKey(1, bytes.Repeat([]byte{107}, 32))
	if err != nil {
		t.Fatal(err)
	}
	deviceCookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_device", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	admin.HTTPPreAuth = &reference.HTTPPreAuthConfiguration{Lifetime: session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute}, Device: &session.BrowserDeviceConfig{Namespace: "reference-registration", Keys: []session.BrowserDeviceKey{deviceKey}, ActiveVersion: 1, Lifetime: 24 * time.Hour, Cookie: deviceCookie}}
	configureReferencePasswordResetPolicy(t, &admin, origin, live.pool, 3, true, false, false)
	policy := &referenceLegacyOwnerBanPolicy{}
	configureReferenceRegistration(t, &admin, origin, policy)
	primary := admin.PasswordSignin.Native
	admin.Session = &reference.SessionConfiguration{Native: sessionpg.SignOutServiceConfig{Execution: sessionpg.IssueExecutorConfig{Repository: primary.Session, Profile: sessionpg.IssueAdmissionConfig(primary.Profile), Coordinator: primary.Coordinator, Authorization: admin.OTP.RequestKeys.Policy.Authorization, Clock: clock.System{}, PolicyID: "session-signout", PolicyVersion: 9, AuditRetentionVersion: 1}, Validation: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: primary.Profile.Audience, MaximumDuration: 2 * time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{primary.Issuance.LookupKey}}, Cookie: primary.Issuance.Cookie, MaximumDuration: 3 * time.Second}, CSRFKeys: []session.CSRFKey{primary.CSRFKey}}
	admin.HTTPSession = &reference.HTTPSessionConfiguration{Transport: session.CredentialCookie, TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)}, RateNamespace: "reference-session", EmergencyMaximumKeys: 128, Degraded: func(context.Context, identityhttp.SafeRateEvent) error {
		t.Error("unexpected shared rate degradation")
		return nil
	}}
	configureReferencePasswordProtection(t, &admin, origin)

	// Copy the native issuer before MFA mutates the administrator's selection.
	// The lean surface owns no signup/reset/MFA migration prefix: the admin
	// surface below declares and applies the complete common MFA history.
	lean := admin
	signin := *admin.PasswordSignin
	signin.Native.Transport, signin.Native.CSRFKey, signin.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	lean.PasswordSignin = &signin
	configureReferenceAPIKey(t, &lean, origin)
	configureReferenceOAuthUserAPIKeySource(t, &lean, origin)
	fixture := configureReferenceOAuthUserAPIKeyExchange(t, &lean, &deps, origin)
	configureReferenceOAuthLegacyUserAPIKeyExchange(t, &lean)
	const targetKey apikey.KeyID = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
	const controlKey apikey.KeyID = "01ARZ3NDEKTSV4RRFFQ69G5FAW"
	lean.APIKey.ValidateCanonicalKeyID = func(ctx context.Context, id apikey.KeyID) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if id != targetKey && id != controlKey {
			return apikey.ErrInvalid
		}
		return nil
	}
	lean.PasswordSignup, lean.PasswordReset = nil, nil
	lean.PasswordVerification, lean.PasswordChange = nil, nil
	lean.HTTPPasswordSignup, lean.HTTPRegistrationVerification, lean.HTTPPasswordSignin = nil, nil, nil
	lean.HTTPPasswordReset, lean.HTTPPasswordVerification, lean.HTTPPasswordChange = nil, nil, nil
	// Browser initiation/reads stay on the admin surface; the bearer issuer
	// retains its supported native preauth and shares the same session store.
	lean.HTTPPreAuth, lean.HTTPSession = nil, nil
	configureReferenceMFAEnrollment(t, &admin, origin)
	configureReferencePasswordMFA(t, &admin, origin)
	configureReferenceUserStatusAdministration(t, &admin)
	selectDurableReferenceAdmission(&admin)
	selectDurableReferenceAdmission(&lean)
	messages := make(chan string, 4)
	deps.DeliverySender = nativeBrowserCodeSender{codes: messages}
	adminStores, err := reference.ComposeStores(admin, deps)
	if err != nil {
		t.Fatal("same-database MFA-cookie administration composition", err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := adminStores.Close(cleanup); err != nil {
			t.Error(err)
		}
	})
	providers, err := reference.ComposeProviders(adminStores)
	if err != nil {
		t.Fatal(err)
	}
	workers, err := reference.ComposeWorkers(adminStores, providers, worker)
	if err != nil {
		t.Fatal(err)
	}
	adminFeatures, err := reference.ComposeFeatures(adminStores, providers, workers)
	if err != nil {
		t.Fatal(err)
	}
	apply := func(stores reference.StoreSet, modules []reference.ModuleID, command string) {
		t.Helper()
		request := applyRequest(t, ctx, stores, modules)
		request.CommandID = identity.CommandID(command)
		request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte(command))
		if err != nil {
			t.Fatal(err)
		}
		out, applyErr := stores.ReferenceMigrationApply(ctx, request)
		for i := 0; i < 10 && applyErr != nil && out.Result.State() == reference.MigrationApplyUnknown && ctx.Err() == nil; i++ {
			out, applyErr = stores.ReferenceMigrationApply(ctx, request)
		}
		if applyErr != nil || out.Result.State() != reference.MigrationApplied {
			t.Fatal("same-database selected migration", applyErr, out.Result.State())
		}
	}
	apply(adminStores, []reference.ModuleID{"identity/postgres", "identity/risk/postgres", "identity/otp/postgres", "identity/session/postgres", "identity/delivery/postgres", "authorization/postgres", "audit/postgres", "outbox/postgres", "outbox/postgres/identity", "rate-limit/postgres", "identity/password/postgres", "identity/mfa/postgres", "capability/postgres/identity"}, "migration_legacy_ban_admin_0001")
	if err := adminFeatures.Initialize(ctx); err != nil {
		t.Fatal("MFA-cookie administrative graph readiness", err)
	}
	serverConfig := referenceDisabledDeviceUseServerConfiguration(admin)
	serverConfig.HTTP.Document.Title = "Legacy USER owner-ban reference"
	adminServer, err := reference.NewServer(serverConfig, deps, adminFeatures)
	if err != nil {
		t.Fatal(err)
	}
	network.Config.Handler = adminServer.Handler()
	network.StartTLS()
	client := network.Client()
	client.Timeout = 5 * time.Second
	actorCookies, actorCSRF := referenceImpersonationAdmin(t, ctx, client, network.URL, origin, adminFeatures, workers, messages, "legacy-ban-administrator")
	sessions, err := adminFeatures.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	actor := organizationHumanFromSession(t, ctx, sessions, actorCookies, actorCSRF)
	target := registerReferenceOrganizationHuman(t, ctx, client, network.URL, origin, adminFeatures, workers, messages, "legacy-ban-target")
	control := registerReferenceOrganizationHuman(t, ctx, client, network.URL, origin, adminFeatures, workers, messages, "legacy-ban-control")
	if actor.user == target.user || actor.user == control.user || target.user == control.user {
		t.Fatal("owner ban requires independently authenticated administrator, target and control")
	}
	policy.admin.actor, policy.admin.target = actor.user, target.user
	leanStores, features := composeReferenceAPIKeyGraph(t, lean, deps, []deliverypg.WorkerConfig{worker})
	fixture.install(t, ctx, leanStores, live.pool)
	apply(leanStores, []reference.ModuleID{"identity/apikey/postgres", "rate-limit/postgres", "oauth-server/postgres"}, "migration_legacy_ban_bearer_0001")
	fixture.bootstrap(t, ctx, leanStores)
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("same-database bearer/legacy OAuth graph readiness", err)
	}
	var cachedFeatures [2]reference.FeatureSet
	for i := range cachedFeatures {
		cachedConfig := lean
		exchangeConfig := *lean.OAuthUserAPIKeyExchange
		verification := *exchangeConfig.ResourceVerification
		verification.Cache = oauth.ResourceCachePolicy{Capacity: 8, ClockUncertainty: time.Millisecond, DecisionRaceBudget: time.Millisecond}
		exchangeConfig.ResourceVerification = &verification
		cachedConfig.OAuthUserAPIKeyExchange = &exchangeConfig
		_, cachedFeatures[i] = composeReferenceAPIKeyGraph(t, cachedConfig, deps, []deliverypg.WorkerConfig{worker})
		if err := cachedFeatures[i].Initialize(ctx); err != nil {
			t.Fatal("independent cache-enabled Reference graph readiness", i, err)
		}
	}
	leanServerConfig := serverConfig
	leanServerConfig.HTTP.Network.Limits.MaximumBodyBytes = 65536
	leanServerConfig.HTTP.Network.Limits.MaximumFields = 128
	leanServer, err := reference.NewServer(leanServerConfig, deps, features)
	if err != nil {
		t.Fatal("same-database lean OAuth HTTPS composition", err)
	}
	api := httptest.NewTLSServer(leanServer.Handler())
	t.Cleanup(api.Close)
	apiClient := api.Client()
	apiClient.Timeout = 5 * time.Second
	directory, err := kernel.NewRepository(live.pool, kernel.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := features.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	// This helper reads the original lifetime, not a mounted HTTP owner. Keep
	// its fixture input separate from the already composed lean configuration.
	bearerFixtureConfig := lean
	bearerFixtureConfig.HTTPPreAuth = admin.HTTPPreAuth
	importKey := func(human organizationTestHuman, id apikey.KeyID, name string) (string, apikey.Owner) {
		t.Helper()
		caller := referenceAPIKeyBearer(t, ctx, features, bearerFixtureConfig, origin, human.user, name+"@example.invalid")
		status, err := directory.GetStatus(ctx, identity.UserStatusQuery{TenantID: otpTenant, UserID: human.user})
		if err != nil || status.User.Status != identity.StatusActive {
			t.Fatal("ordinary legacy owner is not currently active", err)
		}
		owner, err := apikey.NewOwner(apikey.OwnerSpec{TenantID: otpTenant, Kind: apikey.OwnerUser, UserID: human.user, Version: status.AuthorityVersion})
		if err != nil {
			t.Fatal(err)
		}
		random, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		raw := " synthetic-legacy-owner-ban+%&=" + string(random) + "\t "
		digest, err := apikey.NewLegacyDigest(sha256.Sum256([]byte(raw)))
		if err != nil {
			t.Fatal(err)
		}
		spec := lean.APIKey.LegacyConfiguration.Spec()
		record := apikey.Record{ID: id, Owner: owner, Version: 3, AuthorityVersion: 2, ConfigurationID: spec.ID, ConfigurationRevision: spec.Revision, Status: apikey.KeyActive, Grant: []string{"invoice.read", "invoice.write"}, CreatedAt: time.Now().UTC().Add(-500 * 24 * time.Hour).Truncate(time.Microsecond), ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), RootID: id, RootVersion: 2, Issuer: spec.Issuer, Environment: spec.Environment, Audience: spec.Audience}
		key, err := identity.NewIdempotencyKey([]byte(name + "-import"))
		if err != nil {
			t.Fatal(err)
		}
		out, err := keys.Import(ctx, apikey.ImportRequest{Authentication: caller, IdempotencyKey: key, Record: record, Digest: digest, SourceID: "reference-import-source", SourceVersion: 7, Network: "127.0.0.1"})
		if err != nil || out.Outcome != identity.CommitOutcomeCommitted || out.Binding.RecordID != string(id) {
			t.Fatal("actual imported ordinary legacy USER key", err)
		}
		return raw, owner
	}
	targetRaw, targetOwner := importKey(target, targetKey, "legacy-ban-target")
	controlRaw, controlOwner := importKey(control, controlKey, "legacy-ban-control")
	issuer, err := url.Parse(origin)
	if err != nil {
		t.Fatal(err)
	}
	post := func(path string, form url.Values, key string, want int) []byte {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, api.URL+path, bytes.NewBufferString(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		request.Host = issuer.Host
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.SetBasicAuth(url.QueryEscape(fixture.client.ID), url.QueryEscape(fixture.secret))
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		response, err := apiClient.Do(request)
		if err != nil {
			t.Fatal("actual owner-ban legacy OAuth HTTPS", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 131073))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(body) > 131072 || response.StatusCode != want || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
			t.Fatal("owner-ban HTTPS response", path, response.StatusCode)
		}
		if response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 || bytes.Contains(body, []byte(targetRaw)) || bytes.Contains(body, []byte(controlRaw)) || bytes.Contains(body, []byte(fixture.secret)) {
			t.Fatal("owner-ban HTTPS response custody")
		}
		return body
	}
	form := func(subject, kind, scope string) url.Values {
		return url.Values{"grant_type": {string(oauth.TokenExchangeGrant)}, "subject_token": {subject}, "subject_token_type": {kind}, "requested_token_type": {oauth.AccessTokenType}, "resource": {fixture.client.Resource}, "scope": {scope}}
	}
	type access struct {
		AccessToken     string `json:"access_token"`
		Scope           string `json:"scope"`
		TokenType       string `json:"token_type"`
		IssuedTokenType string `json:"issued_token_type"`
		RefreshToken    string `json:"refresh_token"`
		IDToken         string `json:"id_token"`
		ExpiresIn       int    `json:"expires_in"`
	}
	exchange := func(subject, kind, scope, key string) access {
		t.Helper()
		body := post("/oauth2/token", form(subject, kind, scope), key, http.StatusOK)
		var result access
		if json.Unmarshal(body, &result) != nil || result.AccessToken == "" || result.AccessToken == subject || result.Scope != scope || result.TokenType != "Bearer" || result.IssuedTokenType != oauth.AccessTokenType || result.RefreshToken != "" || result.IDToken != "" || result.ExpiresIn < 1 || result.ExpiresIn > 60 {
			t.Fatal("owner-ban exchange did not return bounded access-only custody")
		}
		return result
	}
	root := exchange(targetRaw, oauth.APIKeyTokenType, "invoice.read invoice.write", "legacy-owner-ban-target-root")
	child := exchange(root.AccessToken, oauth.AccessTokenType, "invoice.read", "legacy-owner-ban-target-child")
	controlRoot := exchange(controlRaw, oauth.APIKeyTokenType, "invoice.read invoice.write", "legacy-owner-ban-control-root")
	controlChild := exchange(controlRoot.AccessToken, oauth.AccessTokenType, "invoice.read", "legacy-owner-ban-control-child")
	introspect := func(token access, owner apikey.Owner, active bool) {
		t.Helper()
		body := post("/oauth2/introspect", url.Values{"token": {token.AccessToken}, "token_type_hint": {"access_token"}}, "", http.StatusOK)
		var result struct {
			Active   bool   `json:"active"`
			Subject  string `json:"sub"`
			ClientID string `json:"client_id"`
			Scope    string `json:"scope"`
			Audience string `json:"aud"`
			Issuer   string `json:"iss"`
		}
		if json.Unmarshal(body, &result) != nil || result.Active != active {
			t.Fatal("owner-ban strict introspection state")
		}
		if active {
			if len(result.Subject) != 43 || strings.Contains(result.Subject, string(owner.Spec().UserID)) || result.ClientID != fixture.client.ID || result.Scope != token.Scope || result.Audience != fixture.client.Resource || result.Issuer != origin {
				t.Fatal("independently identified legacy USER introspection changed authority")
			}
		} else {
			var fields map[string]json.RawMessage
			if json.Unmarshal(body, &fields) != nil || len(fields) != 1 || string(fields["active"]) != "false" {
				t.Fatal("banned legacy USER introspection retained metadata")
			}
		}
	}
	authorize := func(token access, owner apikey.Owner, key apikey.KeyID) oauth.UserAPIKeyResourceLineage {
		t.Helper()
		introspect(token, owner, true)
		principal, err := features.VerifyOAuthUserAPIKeyAccess(ctx, oauth.ResourceVerifyRequest{AccessToken: token.AccessToken, Scope: "invoice.read"})
		if err != nil || principal.Owner().Spec() != owner.Spec() || principal.APIKeyActor() != key || principal.TenantID() != otpTenant || principal.ClientID() != fixture.client.ID || principal.Resource() != fixture.client.Resource || principal.RequireScope("invoice.read") != nil {
			t.Fatal("strict independently identified legacy USER resource authority", err)
		}
		if token.Scope == "invoice.read" && principal.RequireScope("invoice.write") == nil {
			t.Fatal("legacy child retained write authority")
		}
		return principal.Lineage()
	}
	rootLineage := authorize(root, targetOwner, targetKey)
	childLineage := authorize(child, targetOwner, targetKey)
	controlLineage := authorize(controlRoot, controlOwner, controlKey)
	controlChildLineage := authorize(controlChild, controlOwner, controlKey)
	if rootLineage.RootID != targetKey || rootLineage.ParentID != string(targetKey) || rootLineage.ParentTokenType != oauth.APIKeyTokenType || rootLineage.Depth != 1 || childLineage.ParentID != rootLineage.TokenID || childLineage.ParentTokenType != oauth.AccessTokenType || childLineage.Depth != 2 || controlLineage.RootID != controlKey || controlChildLineage.ParentID != controlLineage.TokenID || rootLineage.TokenID == controlLineage.TokenID {
		t.Fatal("owner-ban witness did not create independent genuine parent/child lineages")
	}
	// Capture immutable source records; the public ban must not revoke keys or
	// OAuth artifacts, and the still-live tokens distinguish owner denial from TTL.
	readKeys := func() string {
		t.Helper()
		var snapshot string
		if err := live.pool.Raw().QueryRow(ctx, `SELECT jsonb_agg(record ORDER BY key_id)::text FROM identity_api_keys.keys WHERE tenant_id=$1 AND key_id IN($2,$3)`, otpTenant, string(targetKey), string(controlKey)).Scan(&snapshot); err != nil {
			t.Fatal("read unchanged imported legacy source evidence", err)
		}
		return snapshot
	}
	beforeKeys := readKeys()
	status, err := directory.GetStatus(ctx, identity.UserStatusQuery{TenantID: otpTenant, UserID: target.user})
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := session.ParseCSRFToken(actorCSRF)
	if err != nil {
		t.Fatal(err)
	}
	banKey, err := identity.NewIdempotencyKey([]byte("reference-legacy-owner-ban"))
	if err != nil {
		t.Fatal(err)
	}
	administrator, err := adminFeatures.UserStatusAdministration()
	if err != nil {
		t.Fatal(err)
	}
	type cachedBanWindow struct {
		features reference.FeatureSet
		token    access
		original oauth.UserAPIKeyResourcePrincipal
		copies   []oauth.UserAPIKeyResourcePrincipal
	}
	var windows []cachedBanWindow
	var latestCutoff time.Time
	for i, cached := range cachedFeatures {
		for _, token := range []access{root, child} {
			readBefore := time.Now().UTC().Truncate(time.Microsecond)
			principal, err := cached.VerifyOAuthUserAPIKeyAccess(ctx, oauth.ResourceVerifyRequest{AccessToken: token.AccessToken, Scope: "invoice.read"})
			readAfter := time.Now().UTC()
			if err != nil || principal.Owner().Spec() != targetOwner.Spec() || principal.APIKeyActor() != targetKey || principal.TenantID() != otpTenant || principal.ClientID() != fixture.client.ID || principal.ClientVersion() != fixture.client.Version || principal.Resource() != fixture.client.Resource || principal.RequireScope("invoice.read") != nil {
				t.Fatal("independent Reference cache did not warm genuine target authority", i, err)
			}
			wantLineage := rootLineage
			if token.Scope == "invoice.read" {
				wantLineage = childLineage
				if principal.RequireScope("invoice.write") == nil {
					t.Fatal("cached child broadened its genuine scope")
				}
			}
			if principal.Lineage() != wantLineage || principal.ReadStartedAt().Before(readBefore) || principal.ReadStartedAt().After(readAfter) || !principal.ValidUntil().After(readAfter) || principal.ValidUntil().After(principal.ReadStartedAt().Add(20*time.Second)) {
				t.Fatal("Reference cache did not retain a real original twenty-second evidence window", i)
			}
			windows = append(windows, cachedBanWindow{features: cached, token: token, original: principal, copies: []oauth.UserAPIKeyResourcePrincipal{principal}})
			if principal.ValidUntil().After(latestCutoff) {
				latestCutoff = principal.ValidUntil()
			}
		}
	}
	if !windows[2].original.ReadStartedAt().After(windows[0].original.ReadStartedAt()) || !windows[3].original.ReadStartedAt().After(windows[1].original.ReadStartedAt()) {
		t.Fatal("independent Reference caches did not obtain their own wall-clock observations")
	}
	banStartedAt := time.Now().UTC()
	banned, err := administrator.AdminUserBan(ctx, reference.AdminUserStatusRequest{TenantID: otpTenant, Bearer: auth.NewBearerCredential(actorCookies[0].Value), CSRF: csrf, Key: banKey, UserID: target.user, ExpectedVersion: status.User.Version, ExpectedAuthorityVersion: status.AuthorityVersion, Reason: "security"})
	if err != nil || banned.CommitOutcome != identity.CommitOutcomeCommitted || banned.User.ID != target.user || banned.User.Status != identity.StatusBanned || banned.User.Version != status.User.Version+1 || banned.Revocation.Status != identity.RevocationPending || banned.Revocation.AuthorityVersion != status.AuthorityVersion+1 {
		t.Fatal("genuine MFA-cookie public AdminUserBan did not commit target authority", err)
	}
	if !latestCutoff.After(time.Now()) || latestCutoff.After(banStartedAt.Add(30*time.Second)) {
		t.Fatal("actual ban did not leave the original evidence cutoff inside its thirty-second withdrawal window")
	}
	for i := range windows {
		window := &windows[i]
		for range 2 {
			if !time.Now().Before(window.original.ValidUntil()) {
				t.Fatal("public ban setup consumed the original warm evidence window", i)
			}
			warm, err := window.features.VerifyOAuthUserAPIKeyAccess(ctx, oauth.ResourceVerifyRequest{AccessToken: window.token.AccessToken, Scope: "invoice.read"})
			original := window.original
			if err != nil || warm.Owner() != original.Owner() || warm.APIKeyActor() != original.APIKeyActor() || warm.TenantID() != original.TenantID() || warm.ClientID() != original.ClientID() || warm.ClientVersion() != original.ClientVersion() || warm.Resource() != original.Resource() || warm.Lineage() != original.Lineage() || warm.ReadStartedAt() != original.ReadStartedAt() || warm.ValidUntil() != original.ValidUntil() || warm.RequireScope("invoice.read") != nil {
				t.Fatal("undelivered ban invalidation renewed or discarded independent Reference cache evidence", i, err)
			}
			window.copies = append(window.copies, warm)
		}
	}
	// No lifecycle consumer is run after ban. Strict consumers must consult
	// current owner authority without a delivered invalidation or explicit revoke.
	for _, token := range []access{root, child} {
		principal, err := features.VerifyOAuthUserAPIKeyAccess(ctx, oauth.ResourceVerifyRequest{AccessToken: token.AccessToken, Scope: "invoice.read"})
		if !errors.Is(err, oauth.ErrInvalidResourceToken) || principal.Owner().Spec().UserID != "" || principal.APIKeyActor() != "" {
			t.Fatal("banned ordinary USER retained strict legacy resource authority", err)
		}
		introspect(token, targetOwner, false)
	}
	for i, input := range []struct{ subject, kind string }{{targetRaw, oauth.APIKeyTokenType}, {root.AccessToken, oauth.AccessTokenType}} {
		key := "legacy-owner-ban-fresh-source"
		if i == 1 {
			key = "legacy-owner-ban-fresh-child"
		}
		body := post("/oauth2/token", form(input.subject, input.kind, "invoice.read"), key, http.StatusBadRequest)
		var denied map[string]string
		if json.Unmarshal(body, &denied) != nil || len(denied) != 1 || denied["error"] != "invalid_grant" {
			t.Fatal("banned owner fresh legacy HTTPS exchange lacked definitive denial")
		}
	}
	if authorize(controlRoot, controlOwner, controlKey).TokenID != controlLineage.TokenID || authorize(controlChild, controlOwner, controlKey).TokenID != controlChildLineage.TokenID {
		t.Fatal("target ban changed independent control lineage")
	}
	freshControl := exchange(controlRaw, oauth.APIKeyTokenType, "invoice.read", "legacy-owner-ban-control-fresh-source")
	authorize(freshControl, controlOwner, controlKey)
	if organizationHumanFromSession(t, ctx, sessions, actorCookies, actorCSRF).user != actor.user || readKeys() != beforeKeys {
		t.Fatal("target ban changed administrator identity or imported key records")
	}
	// Reference requires clock.System. Wait once for the latest genuine cache
	// deadline rather than replacing clocks or waiting a fixed thirty seconds.
	deadline := time.NewTimer(time.Until(latestCutoff))
	defer deadline.Stop()
	select {
	case <-deadline.C:
	case <-ctx.Done():
		t.Fatal("waiting for actual Reference cache evidence expiry", ctx.Err())
	}
	if now := time.Now(); now.Before(latestCutoff) || now.After(banStartedAt.Add(30*time.Second)) {
		t.Fatal("Reference evidence expiry was not observed within thirty seconds of the actual ban")
	}
	for i, window := range windows {
		for _, retained := range window.copies {
			if !errors.Is(retained.RequireScope("invoice.read"), oauth.ErrInvalidResourceToken) {
				t.Fatal("retained Reference principal authorized past its original cutoff", i)
			}
		}
		principal, err := window.features.VerifyOAuthUserAPIKeyAccess(ctx, oauth.ResourceVerifyRequest{AccessToken: window.token.AccessToken, Scope: "invoice.read"})
		if !errors.Is(err, oauth.ErrInvalidResourceToken) || principal.Owner().Spec().UserID != "" || principal.APIKeyActor() != "" {
			t.Fatal("hot Reference cache retained banned owner authority after its original cutoff", i, err)
		}
		if time.Now().After(banStartedAt.Add(30 * time.Second)) {
			t.Fatal("Reference owner withdrawal exceeded thirty seconds from the actual ban", i)
		}
	}
	for i, cached := range cachedFeatures {
		for _, token := range []access{controlRoot, controlChild} {
			principal, err := cached.VerifyOAuthUserAPIKeyAccess(ctx, oauth.ResourceVerifyRequest{AccessToken: token.AccessToken, Scope: "invoice.read"})
			if err != nil || principal.Owner().Spec() != controlOwner.Spec() || principal.APIKeyActor() != controlKey || principal.RequireScope("invoice.read") != nil {
				t.Fatal("expired target evidence denied the unrelated owner on a Reference instance", i, err)
			}
		}
	}
	if readKeys() != beforeKeys {
		t.Fatal("Reference cache expiry or refresh changed imported source records")
	}
	for _, lineage := range []oauth.UserAPIKeyResourceLineage{rootLineage, childLineage, controlLineage, controlChildLineage} {
		var state string
		var expires time.Time
		if err := live.pool.Raw().QueryRow(ctx, `SELECT state,expires_at FROM oauth_store.artifacts WHERE artifact_id=$1`, lineage.TokenID).Scan(&state, &expires); err != nil || state != "active" || !expires.After(time.Now()) {
			t.Fatal("owner-ban proof relied on explicit artifact revocation or expiry", err)
		}
	}
}
