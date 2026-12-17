//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresSSOProviderDeletionSession(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true,
		ssoProviderDeletionHTTPS: true, ssoProviderDeletionSession: true})
}

func proveReferenceSSOProviderDeletionSessionHTTPS(t *testing.T, ctx context.Context, f liveStores,
	c reference.StoreConfiguration, deps reference.ReferenceDependencies, config reference.ReferenceConfig, workers []deliverypg.WorkerConfig,
	originalFeatures reference.FeatureSet, org organization.ID, proof organization.DomainProof,
	policy referenceSSOProviderDeletionAuthorization, contracts map[string]kernel.StatusConsumerContract,
	operator organization.Authentication, originalCookie *http.Cookie, originalCSRF string,
	cacheSelection ...bool,
) {
	t.Helper()
	if port, err := originalFeatures.SSOProviderDeletionSession(); port != nil || err == nil {
		t.Fatal("original graph exposed an unselected session consumer")
	}
	api := httptest.NewUnstartedServer(nil)
	t.Cleanup(api.Close)
	origin := "https://" + api.Listener.Addr().String()
	// The selected fixture serves its own TLS origin. The deleting owner still
	// presents the actual password cookie issued by the base graph.
	sessionConfig, otpConfig, signinConfig := *c.Session, *c.OTP, *c.PasswordSignin
	otpSignin, preAuth, httpSession := *c.OTP.Signin, *c.OTP.PreAuth, *c.HTTPSession
	otpConfig.Signin, otpConfig.PreAuth = &otpSignin, &preAuth
	bindOrigin := func(p reference.PasswordPreAuthConfiguration) *reference.PasswordPreAuthConfiguration {
		if suffix, ok := strings.CutPrefix(p.CallbackURL, p.Origin+"/"); ok {
			p.CallbackURL = origin + "/" + suffix
		}
		p.Origin = origin
		return &p
	}
	signinConfig.PreAuth = bindOrigin(*signinConfig.PreAuth)
	signinConfig.Native.Origins = append(slices.Clone(signinConfig.Native.Origins), origin)
	if !slices.Contains(signinConfig.Native.CallbackURLs, signinConfig.PreAuth.CallbackURL) {
		signinConfig.Native.CallbackURLs = append(slices.Clone(signinConfig.Native.CallbackURLs), signinConfig.PreAuth.CallbackURL)
	}
	signupConfig := *c.PasswordSignup
	signupConfig.PreAuth = bindOrigin(*signupConfig.PreAuth)
	signupConfig.Native.Origins = append(slices.Clone(signupConfig.Native.Origins), origin)
	if !slices.Contains(signupConfig.Native.CallbackURLs, signupConfig.PreAuth.CallbackURL) {
		signupConfig.Native.CallbackURLs = append(slices.Clone(signupConfig.Native.CallbackURLs), signupConfig.PreAuth.CallbackURL)
	}
	preAuth.Origin = origin
	httpSession.TrustedOrigins = []identityhttp.Origin{identityhttp.Origin(origin)}
	c.Session, c.OTP, c.PasswordSignin, c.HTTPSession = &sessionConfig, &otpConfig, &signinConfig, &httpSession
	c.PasswordSignup = &signupConfig
	provider := configureReferenceEnterpriseOIDC(t, &c, origin)
	prepareReferenceEnterpriseJITMapping(&c, provider)
	configureReferenceEnterpriseJIT(t, &c, provider)
	provider.mux.Lock()
	provider.assertedClaims["work_mail"] = "deletion-session@" + proof.Domain
	provider.mux.Unlock()
	setup := referenceSSOProviderNativeSetup(t, f, c, deps, operator.Bearer)
	mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 1, SubjectClaim: "sub",
		EmailClaim: "work_mail", VerifiedEmailClaim: "verified_work_mail"})
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := sso.NewOIDCStaticMetadata(provider.metadata())
	if err != nil {
		t.Fatal(err)
	}
	registered, err := setup.ProviderRegisterOidc(ctx, sso.ProviderRegisterOidcRequest{OrganizationID: string(org), CommandID: enterpriseCommand(t),
		Issuer: provider.server.URL, StaticMetadata: metadata, Mapping: mapping, Domains: []string{proof.Domain},
		IdempotencyKey: enterpriseKey(t, "provider-deletion-session-register")})
	if err != nil || registered.Provider.ID == "" || registered.Provider.Version != 1 || registered.Provider.Enabled {
		t.Fatal("register the actual session-issuing provider through the existing native owner", err)
	}
	providerID := sso.ProviderID(registered.Provider.ID)
	enableReferenceSSOProviderDeletionSessionProvider(t, ctx, deps, setup, org, providerID, proof, provider.secret)
	profile := c.EnterpriseOIDC.Login.Profiles[0]
	profile.OrganizationID, profile.ProviderID, profile.Domain = org, providerID, proof.Domain
	c.EnterpriseOIDC.Login.Profiles = []ssopg.StaticOIDCLoginProfile{profile}
	c.EnterpriseOIDC.Completion.Profiles[0].OrganizationID, c.EnterpriseOIDC.Completion.Profiles[0].ProviderID = org, providerID
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x71, 0x85})
	if err != nil {
		t.Fatal(err)
	}
	signing := ssopg.ProviderDeletionSessionAcknowledgementConfig{CurrentKeyVersion: 7,
		Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key}}
	c.HTTPOrganization, c.HTTPDirectorySync = nil, nil
	c.SSOProviderDeletion = &reference.SSOProviderDeletionConfiguration{TenantID: otpTenant, OrganizationID: string(org),
		PolicyID: "reference-provider-deletion", KeyReference: "issue-envelope", Session: &signing, SessionProviderID: providerID,
		Deletion: ssopg.ProviderDeletionConfig{Authorization: policy, ConsumerContracts: contracts, MaximumCascadeDuration: time.Hour}}
	c.HTTPSSOProviderDeletion = &reference.HTTPSSOProviderDeletionConfiguration{Origins: []identityhttp.Origin{identityhttp.Origin(origin)},
		AdminNamespace: "ref-deletion-session", AdminKey: [32]byte{0xe3},
		Denied: func(ctx context.Context, _ organizationhttp.AdminRateEvent) error { return ctx.Err() }}
	var cacheProof *referenceSessionCacheProof
	if len(cacheSelection) > 0 && cacheSelection[0] {
		cacheProof = newReferenceSessionCacheProof(t)
		cacheProof.configure(t, &c)
		deps.PostgreSQL = cacheProof.tracePrimary(t, ctx, deps.PostgreSQL)
		c.SSOProviderDeletionSessionCacheHistory = true
		c.SSOProviderDeletionSessionCache = &reference.SSOProviderDeletionSessionCacheConfiguration{Apply: true}
	}
	stores, features := composeReferenceAPIKeyGraph(t, c, deps, workers)
	apply := applyRequest(t, ctx, stores, []reference.ModuleID{"identity/postgres", "identity/session/postgres", "identity/mfa/postgres",
		"identity/risk/postgres", "organization/postgres", "sso/postgres", "rate-limit/postgres"})
	apply.CommandID, apply.IdempotencyKey = enterpriseCommand(t), enterpriseKey(t, "provider-deletion-session-migrations")
	if result, err := stores.ReferenceMigrationApply(ctx, apply); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("apply the genuine selected source, session owner and consumer histories", err)
	}
	installReferenceSSOProviderDeletionSessionIndex(t, ctx, f, stores, features)
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("initialize original source-bound session continuation", err)
	}
	server, err := reference.NewServer(config, deps, features)
	if err != nil {
		t.Fatal(err)
	}
	if ready := server.Readiness(ctx); !ready.Ready {
		t.Fatal("selected original session graph is not ready", ready.Failures)
	}
	api.Config.Handler = server.Handler()
	api.StartTLS()
	client := api.Client()
	client.Timeout, client.Jar = 5*time.Second, nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	targetCookie := issueReferenceSSOProviderDeletionSession(t, ctx, client, origin, provider, providerID)
	reader, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(targetCookie.Value)
	if err != nil {
		t.Fatal("retain only the genuinely issued enterprise session")
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	read, err := reader.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !read.Authenticated || read.ValidateAt(time.Now()) != nil {
		t.Fatal("the actual original enterprise callback did not issue a current native session", err)
	}
	target, err := read.Session.Bindings()
	if err != nil || target.Authentication.Proof.Method != "sso-oidc" {
		t.Fatal("session source lacks genuine enterprise callback provenance", err)
	}
	posts := provider.posts.Load()
	wire, err := json.Marshal(map[string]any{"providerID": string(providerID), "expectedVersion": 3})
	if err != nil {
		t.Fatal(err)
	}
	deletion, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+"/v1/sso/provider/delete", bytes.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	deletion.AddCookie(originalCookie)
	deletion.Header.Set("Origin", origin)
	deletion.Header.Set("Content-Type", "application/json")
	deletion.Header.Set("X-CSRF-Token", originalCSRF)
	response, err := client.Do(deletion)
	if err != nil {
		t.Fatal("original browser deletion request failed")
	}
	var deleted struct {
		Cascade struct {
			ID         string `json:"cascadeID"`
			Generation uint64 `json:"generation"`
			Status     string `json:"status"`
		} `json:"cascade"`
	}
	err = json.NewDecoder(response.Body).Decode(&deleted)
	_ = response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK || deleted.Cascade.Status != "deletion-pending" || deleted.Cascade.Generation != 1 {
		t.Fatal("original browser did not admit its exact source-bound pending generation", response.StatusCode, err)
	}
	cascadeID, err := identity.ParseCascadeID(deleted.Cascade.ID)
	if err != nil {
		t.Fatal("the browser acknowledgement omitted a canonical cascade ID")
	}
	port, err := features.SSOProviderDeletionSession()
	if err != nil {
		t.Fatal("public selected graph omitted its session continuation", err)
	}
	scope := reference.SSOProviderDeletionSessionScope{Authentication: operator, Network: netip.MustParseAddr("127.0.0.1"),
		ProviderID: providerID, CascadeID: organization.CascadeID(cascadeID), Generation: deleted.Cascade.Generation}
	if cacheProof != nil {
		denyReferenceSSOProviderDeletionCacheBeforeSessionApplication(t, ctx, features, scope)
	}
	manifest, err := port.Manifest(ctx, scope)
	if err != nil || manifest.Version != 1 || !manifest.SP || manifest.IDP || manifest.CascadeID != scope.CascadeID || manifest.Generation != scope.Generation {
		t.Fatal("continuation did not retain the original browser's immutable SP source manifest", err)
	}
	if ack, err := port.Acknowledge(ctx, scope, ""); err == nil || ack.Receipt.Acknowledgement.Valid() {
		t.Fatal("unsettled issued source fabricated a session receipt", err)
	}
	page, err := port.Candidates(ctx, scope, ssopg.ProviderDeletionSessionCandidateQuery{Source: ssopg.ProviderDeletionSessionSP, Limit: 1})
	if err != nil || len(page.Candidates) != 1 || page.Candidates[0].State != ssopg.ProviderDeletionSessionIssued || page.NextAfter != "" {
		t.Fatal("native bounded inventory did not retain the one genuine issuance", err)
	}
	issuance := page.Candidates[0].IssuanceCommandID
	withdrawn, err := port.Withdraw(ctx, scope, issuance)
	if err != nil || withdrawn.Outcome != identity.CommitOutcomeCommitted || withdrawn.Binding.UserID == target.UserID {
		t.Fatal("independent current original owner did not withdraw the actual enterprise session", err)
	}
	if repeated, err := port.Withdraw(ctx, scope, issuance); err != nil || repeated.Binding != withdrawn.Binding || repeated.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("exact withdrawal retry did not retain the same native command", err)
	}
	if cacheProof == nil {
		if read, err := reader.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential}); err != nil || read.Authenticated {
			t.Fatal("the actual issued enterprise credential survived its exact withdrawal", err)
		}
	}
	stale, err := port.Settle(ctx, scope, reference.SSOProviderDeletionSessionSettlementQuery{Source: ssopg.ProviderDeletionSessionSP, Limit: 1, ExpectedRevision: 1})
	if !errors.Is(err, sso.ErrConflict) || stale.Progress.Revision != 0 {
		t.Fatal("stale caller revision did not preserve the native checkpoint conflict", err)
	}
	settled, err := port.Settle(ctx, scope, reference.SSOProviderDeletionSessionSettlementQuery{Source: ssopg.ProviderDeletionSessionSP, Limit: 1})
	if err != nil || !settled.Progress.Exhausted || settled.Progress.Revision != 1 || settled.Progress.SettledCount != 1 || settled.UnresolvedSource != "" {
		t.Fatal("settlement did not prove the actual issued-and-withdrawn source", err)
	}
	ack, err := port.Acknowledge(ctx, scope, "")
	if err != nil || ack.Command.Outcome != identity.CommitOutcomeCommitted || !ack.Receipt.Acknowledgement.Valid() || ack.Receipt.SPRevision != 1 || ack.Receipt.IDPRevision != 0 {
		t.Fatal("native session owner did not retain a signed terminal source receipt", err)
	}
	signed, err := ack.Receipt.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(signed)
	verified, err := identity.ParseLifecycleAcknowledgementV1(signed, key)
	if err != nil || verified.Record().ConsumerID != "identity/session" || verified.Record().CascadeID != identity.CascadeID(scope.CascadeID) {
		t.Fatal("authenticate the exact real session receipt", err)
	}
	applied, err := port.Apply(ctx, scope, "")
	if err != nil || applied.Command.Outcome != identity.CommitOutcomeCommitted || applied.AcknowledgementCommandID != ack.Command.Binding.CommandID || applied.AppliedAt.IsZero() {
		t.Fatal("native provider owner did not apply only its signed session receipt", err)
	}
	state := referenceSSOProviderDeletionState(t, ctx, f, string(org), string(providerID))
	if state.pending != 8 || state.consumers != 9 || state.cascadeState != "pending" || state.terminal != 0 || provider.posts.Load() != posts {
		t.Fatal("session continuation completed another consumer, finalized the provider or contacted the provider")
	}
	if repeated, err := port.Apply(ctx, scope, ""); err != nil || repeated.Command.Binding != applied.Command.Binding || repeated.AcknowledgementCommandID != applied.AcknowledgementCommandID {
		t.Fatal("exact session receipt application retry changed its native outcome", err)
	}
	if cacheProof != nil {
		proveReferenceSSOProviderDeletionSessionCache(t, ctx, f, c, deps, workers, stores, features, scope,
			credential, originalCookie, issuance, cacheProof)
	}
}

func installReferenceSSOProviderDeletionSessionIndex(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet, features reference.FeatureSet) {
	t.Helper()
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("session continuation initialized without its published concurrent inventory index")
	}
	source, err := stores.SSOProviderDeletionSessionIndexMigrations(ctx)
	if err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	namespace, err := backend.ForNamespace(reference.SSOProviderDeletionSessionIndexNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, namespace)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("install the exact native concurrent source inventory index", err)
	}
}

func enableReferenceSSOProviderDeletionSessionProvider(t *testing.T, ctx context.Context, deps reference.ReferenceDependencies,
	setup *ssopg.ProviderService, org organization.ID, provider sso.ProviderID, proof organization.DomainProof, secret []byte,
) {
	t.Helper()
	scoped, err := setup.ForOrganization(string(org))
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(deps.EnvelopeKeys)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	binding := sso.CredentialReferenceContext{TenantID: otpTenant, OrganizationID: string(org), ProviderID: string(provider), Protocol: "oidc", Purpose: "client-secret",
		Generation: 1, ProviderVersion: 1, Audience: "identity.sso.provider.credentials-rotate", EnvelopeKeyID: "issue-envelope", IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	aad, err := binding.EncryptionContext()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: secret, KeyReference: "issue-envelope", Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	reference, err := sso.NewEncryptedCredentialReference(ctx, crypto, wire, binding)
	if err != nil {
		t.Fatal(err)
	}
	policy := referenceEnterpriseOIDCPolicy{}
	credentials, err := ssopg.NewProviderCredentialsService(scoped, ssopg.ProviderCredentialsConfig{Authorization: policy, IngressKeyID: "issue-envelope", MaximumReferenceLifetime: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if rotated, err := credentials.ProviderCredentialsRotate(ctx, sso.ProviderCredentialsRotateRequest{ProviderID: string(provider), ExpectedVersion: 1,
		CommandID: enterpriseCommand(t), CredentialReference: reference, OverlapPolicy: sso.NewNoCredentialOverlapPolicy()}); err != nil || rotated.Version != 2 {
		t.Fatal("install the actual controlled provider secret through native custody", err)
	}
	scoped, err = scoped.WithProviderEnableAuthorization(policy)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, err := scoped.ObserveProviderCredentialCheckpoint(ctx, string(provider), 2)
	if err != nil {
		t.Fatal(err)
	}
	if enabled, err := scoped.ProviderEnable(ctx, sso.ProviderEnableRequest{ProviderID: string(provider), ExpectedVersion: 2,
		CredentialCheckpoint: checkpoint, DomainProofCheckpoint: sso.DomainProofCheckpoint{Key: organization.DomainProofKey(proof), ProofVersion: proof.ProofVersion},
		IdempotencyKey: enterpriseKey(t, "provider-deletion-session-enable")}); err != nil || !enabled.Provider.Enabled || enabled.Provider.Version != 3 {
		t.Fatal("enable the real source provider against the actual domain and credential checkpoints", err)
	}
}

func issueReferenceSSOProviderDeletionSession(t *testing.T, ctx context.Context, base *http.Client, origin string, provider *referenceEnterpriseIssuer, providerID sso.ProviderID) *http.Cookie {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := *base
	client.Jar = jar
	flowResponse := referenceLinkPOST(t, ctx, &client, origin, "/v1/session/preauth-issue", "", "", map[string]string{"method": "sso-oidc"})
	var flow struct{ FlowID string }
	err = json.NewDecoder(flowResponse.Body).Decode(&flow)
	_ = flowResponse.Body.Close()
	if err != nil || flowResponse.StatusCode != http.StatusOK || flow.FlowID == "" {
		t.Fatal("issue original enterprise pre-auth through the selected public graph", flowResponse.StatusCode, err)
	}
	started := referenceLinkPOST(t, ctx, &client, origin, "/v1/sso/signin-start", "deletion-session-original-signin", "", map[string]string{
		"flowID": flow.FlowID, "commandID": string(enterpriseCommand(t)), "providerID": string(providerID),
		"callback": origin + "/enterprise/complete", "errorCallback": origin + "/enterprise/error"})
	var start struct{ AuthorizationURL, TransactionID string }
	err = json.NewDecoder(started.Body).Decode(&start)
	_ = started.Body.Close()
	if err != nil || started.StatusCode != http.StatusOK || start.TransactionID == "" || start.AuthorizationURL == "" {
		t.Fatal("commit the genuine original enterprise source", started.StatusCode, err)
	}
	external := *provider.server.Client()
	external.CheckRedirect = client.CheckRedirect
	authorized, err := external.Get(start.AuthorizationURL)
	if err != nil {
		t.Fatal("controlled provider authorization failed")
	}
	callback := authorized.Header.Get("Location")
	_ = authorized.Body.Close()
	if authorized.StatusCode != http.StatusSeeOther || callback == "" {
		t.Fatal("controlled provider did not return the original callback")
	}
	completed, err := client.Get(callback)
	if err != nil {
		t.Fatal("actual original enterprise callback failed")
	}
	_ = completed.Body.Close()
	if completed.StatusCode != http.StatusSeeOther || completed.Header.Get("Location") != origin+"/enterprise/complete" || provider.posts.Load() != 1 {
		t.Fatal("actual original callback did not commit its session", completed.StatusCode)
	}
	for _, cookie := range completed.Cookies() {
		if cookie.HttpOnly && cookie.Secure && cookie.Value != "" {
			return cookie
		}
	}
	t.Fatal("committed enterprise callback did not release its actual session cookie")
	return nil
}
