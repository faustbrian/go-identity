//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
	"github.com/faustbrian/go-sso"
	domainverification "github.com/faustbrian/go-sso/domain-verification"
	ssopg "github.com/faustbrian/go-sso/postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	"github.com/miekg/dns"
)

func TestReferencePostgresSSODomainVerificationHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, ssoDomainVerificationHTTPS: true})
}

type referenceSSODomainSetupPolicy struct{}

func (referenceSSODomainSetupPolicy) Decide(ctx context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := dc.Request
	if dc.PolicyRevision == 9 && r.Tenant == otpTenant && r.Subject.Kind == authorization.SubjectUser {
		switch r.Action {
		case authorization.Action(organization.ReserveDomain), authorization.Action(organization.GetDomainClaim), authorization.Action(organization.ApplyDomainProof):
			if r.Resource.Type == "organization" && r.Resource.ID != "" ||
				r.Resource.Type == "identity.user" && r.Resource.ID == authorization.ResourceID(r.Subject.ID) ||
				r.Resource.Type == "identity.request-admission" && r.Resource.ID == authorization.ResourceID(r.Action) {
				return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
			}
		}
	}
	return (referenceEnterpriseOIDCPolicy{}).Decide(ctx, dc)
}

func referenceSSODomainOrganization(t *testing.T, c reference.StoreConfiguration) *reference.OrganizationConfiguration {
	t.Helper()
	configuration := referenceOrganizationCore(t, c)
	configuration.Core.Domains = organization.DomainConfig{Version: 1, MaximumClaims: 4, EvidenceMaximumAge: 15 * time.Minute}
	return configuration
}

type referenceSSODomainAuthorization struct {
	referenceSSOProviderUpdateAuthorization
}

func (p referenceSSODomainAuthorization) ObserveDomainChallengeAuthorization(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
	return p.ObserveProviderUpdateAuthorization(ctx, dc, epoch)
}

func (p referenceSSODomainAuthorization) ObserveProviderRegistrationAuthorization(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderRegistrationAuthorizationEvidence, error) {
	return p.ObserveProviderUpdateAuthorization(ctx, dc, epoch)
}

func proveReferenceSSODomainVerificationHTTPS(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies,
	config reference.ReferenceConfig, features reference.FeatureSet, workers []deliverypg.WorkerConfig, originalClient *http.Client, originalBase, origin string, cookies []*http.Cookie, csrf string,
) {
	t.Helper()
	if len(cookies) != 1 || cookies[0] == nil || !cookies[0].HttpOnly || csrf == "" {
		t.Fatal("domain verification requires the genuine original browser cookie and synchronizer")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(cookies[0].Value)
	if err != nil {
		t.Fatal("parse original domain browser token")
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	read, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !read.Authenticated || read.ValidateAt(time.Now()) != nil {
		t.Fatal("original domain browser session is not current", err)
	}
	actor, err := read.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	ownerFixture := referenceEnforcementAdminFixture{configuration: c, owner: actor.UserID}
	bearer := ownerFixture.enforcementProviderBearer(t, ctx, f, features)
	organizations, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	created, err := organizations.Create(ctx, organization.CreateOperationRequest{Authentication: organization.Authentication{TenantID: otpTenant, Bearer: bearer},
		IdempotencyKey: enterpriseKey(t, "domain-organization"), Name: "Domain verification", Slug: "domain-verification", CorrelationID: "domain-organization"}, "127.0.0.1")
	if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted || created.OrganizationID == "" {
		t.Fatal("genuine signed-in owner did not create its organization", err)
	}
	read, err = sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !read.Authenticated || read.ValidateAt(time.Now()) != nil {
		t.Fatal("organization creation lost current browser authority", err)
	}
	actor, err = read.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	authority, err := actor.Authority.Bindings()
	if err != nil || authority.Authorization.Version == 0 {
		t.Fatal("domain browser has no independently observed native authorization epoch", err)
	}
	policy := referenceSSODomainAuthorization{referenceSSOProviderUpdatePolicy(t, actor.UserID, created.OrganizationID, authority.Authorization.Version, time.Now().Add(2*time.Minute))}
	// Registration is the real existing pre-verification bootstrap profile. Its
	// original disabled result supplies the provider identity selected below.
	bootstrap := c
	bootstrap.SSOProviderRegisterOIDC = &reference.SSOProviderRegisterOIDCConfiguration{TenantID: otpTenant, OrganizationID: string(created.OrganizationID), PolicyID: "reference-domain-register", KeyReference: "issue-envelope", Authorization: policy}
	registrationStores, registrationFeatures := composeReferenceAPIKeyGraph(t, bootstrap, deps, workers)
	referenceSSODomainMigrate(t, ctx, registrationStores, "domain-register-migrations")
	if err := registrationFeatures.Initialize(ctx); err != nil {
		t.Fatal("initialize real disabled-provider registration graph", err)
	}
	var exchanges atomic.Int32
	idp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { exchanges.Add(1); w.WriteHeader(http.StatusBadGateway) }))
	t.Cleanup(idp.Close)
	metadata, err := sso.NewOIDCStaticMetadata(sso.OIDCStaticMetadataSpec{Issuer: idp.URL, AuthorizationEndpoint: idp.URL + "/authorize", TokenEndpoint: idp.URL + "/token", JWKSURI: idp.URL + "/keys"})
	if err != nil {
		t.Fatal(err)
	}
	mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 1, SubjectClaim: "sub"})
	if err != nil {
		t.Fatal(err)
	}
	const domain, httpsDomain = "reference-domain.example.com", "reference-https.example.com"
	setup := referenceSSOProviderNativeSetup(t, f, bootstrap, deps, bearer)
	registered, err := setup.ProviderRegisterOidc(ctx, sso.ProviderRegisterOidcRequest{OrganizationID: string(created.OrganizationID), CommandID: enterpriseCommand(t), Issuer: idp.URL, StaticMetadata: metadata, Mapping: mapping, Domains: []string{domain}, IdempotencyKey: enterpriseKey(t, "domain-register-provider")})
	if err != nil || registered.Provider.Enabled || registered.Provider.ID == "" || registered.Provider.Version != 1 || len(registered.Provider.VerifiedDomains) != 0 {
		t.Fatal("actual pending provider registration required", err)
	}
	c.Organization = referenceSSODomainOrganization(t, c)
	if rejected, err := reference.ComposeStores(c, deps); err == nil {
		_ = rejected.Close(ctx)
		t.Fatal("domain policy was enabled without the explicit selected domain owner")
	} else {
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) || invalid.Field != "reference_organization" {
			t.Fatal("opt-out denial did not come from the original Organization profile guard", err)
		}
	}
	engine, zone := referenceSSODomainDNS(t)
	httpsEngine, site := referenceSSODomainHTTPS(t, httpsDomain)
	ratePolicy, err := ratelimit.NewPolicy(ratelimit.PolicySpec{ID: "reference-domain-observation", Revision: "1", Algorithm: ratelimit.TokenBucket, Capacity: 20, Period: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	issuer := c.PasswordSignup.Issuer
	issuer.Audience = "identity-sso-domain"
	issuer.Crypto.Limits.MaxLifetime = time.Hour
	c.SSODomainVerification = &reference.SSODomainVerificationConfiguration{TenantID: otpTenant, OrganizationID: string(created.OrganizationID), ProviderID: registered.Provider.ID,
		PolicyID: "reference-domain", KeyReference: "issue-envelope", Authorization: policy, Issuer: issuer, Preparation: c.PasswordSignup.Preparation,
		Engine: engine, HTTPSEngine: httpsEngine, ObservationPolicy: ratePolicy, ObservationKey: [32]byte{0xac}, ChallengeTTL: time.Hour}
	type graph struct {
		client       *http.Client
		base, origin string
	}
	compose := func(migrate bool) graph {
		t.Helper()
		api := httptest.NewUnstartedServer(nil)
		t.Cleanup(api.Close)
		selectedOrigin := "https://" + api.Listener.Addr().String()
		selected := c
		selected.HTTPSSODomainVerification = &reference.HTTPSSODomainVerificationConfiguration{Origins: []identityhttp.Origin{identityhttp.Origin(selectedOrigin)}, AdminNamespace: "reference-domain-admin", AdminKey: [32]byte{0xad}, Denied: func(ctx context.Context, _ organizationhttp.AdminRateEvent) error {
			t.Error("healthy domain journey unexpectedly exhausted administrative admission")
			return ctx.Err()
		}}
		stores, selectedFeatures := composeReferenceAPIKeyGraph(t, selected, deps, workers)
		if migrate {
			referenceSSODomainMigrate(t, ctx, stores, "domain-selected-migrations")
		}
		if err := selectedFeatures.Initialize(ctx); err != nil {
			t.Fatal("initialize actual domain graph", err)
		}
		server, err := reference.NewServer(config, deps, selectedFeatures)
		if err != nil {
			t.Fatal("compose canonical domain server", err)
		}
		if ready := server.Readiness(ctx); !ready.Ready {
			t.Fatal("domain server is not ready", ready.Failures)
		}
		api.Config.Handler = server.Handler()
		api.StartTLS()
		client := api.Client()
		client.Timeout = 5 * time.Second
		client.Jar = nil
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		return graph{client, api.URL, selectedOrigin}
	}
	selected := compose(true)
	claim, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	claimID := organization.ID(claim)
	ownership := referenceSSODomainReserve(t, ctx, f, c, bearer, created.OrganizationID, claimID, domain)
	body := map[string]any{"method": "dns-txt", "providerID": registered.Provider.ID, "providerVersion": uint64(1), "claimID": string(claimID), "domain": domain, "expectedOwnershipVersion": ownership, "claimVersion": uint64(1)}
	type result struct {
		status int
		body   []byte
	}
	post := func(g graph, path, key, synchronizer string, input map[string]any) result {
		t.Helper()
		wire, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, g.base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		request.AddCookie(cookies[0])
		request.Header.Set("Origin", g.origin)
		request.Header.Set("X-CSRF-Token", synchronizer)
		request.Header.Set("Content-Type", "application/json")
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		response, err := g.client.Do(request)
		if err != nil {
			t.Fatal("actual canonical HTTPS domain request", err)
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(data) > 4096 || response.TLS == nil || !response.TLS.HandshakeComplete {
			t.Fatal("bounded TLS response lost", readErr, closeErr)
		}
		if response.StatusCode != http.StatusNotFound && (response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "") {
			t.Fatal("domain response cached or issued browser custody")
		}
		for _, secret := range []string{cookies[0].Value, csrf, synchronizer} {
			if secret != "" && bytes.Contains(data, []byte(secret)) {
				t.Fatal("domain response disclosed browser custody")
			}
		}
		return result{response.StatusCode, data}
	}
	const challengePath, verifyPath = "/v1/sso/domain-challenge", "/v1/sso/domain-verify"
	if out := post(graph{originalClient, originalBase, origin}, challengePath, "", csrf, body); out.status != http.StatusNotFound {
		t.Fatal("unselected original graph exposed domain route", out.status)
	}
	counts := func() [5]int {
		t.Helper()
		var out [5]int
		err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM sso.domain_challenge_generation_history WHERE tenant_id=$1 AND claim_id=$2),
 (SELECT count(*) FROM organization.domain_evidence WHERE tenant_id=$1 AND claim_id=$2),
 (SELECT count(*) FROM public.capability_identity_one_use WHERE purpose='identity.sso.domain-verify' AND state='finalized' AND uses=1),
 (SELECT count(*) FROM audit.records WHERE action='identity.organization.verify_domain' AND outcome=1),
 (SELECT count(*) FROM public.outbox_messages WHERE topic='domain_claim.verified.v1')`, otpTenant, string(claimID)).Scan(&out[0], &out[1], &out[2], &out[3], &out[4])
		if err != nil {
			t.Fatal("read exact selected native effects", err)
		}
		return out
	}
	before := counts()
	wrongSynchronizer, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	wrongCSRF, err := wrongSynchronizer.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	if out := post(selected, challengePath, "", wrongCSRF, body); out.status == http.StatusOK || counts() != before {
		t.Fatal("wrong original synchronizer issued a challenge", out.status)
	}
	issued := post(selected, challengePath, "", csrf, body)
	var publication struct {
		Owner, Value, ProviderID          string
		ProviderVersion, ChallengeVersion uint64
	}
	if issued.status != http.StatusOK || json.Unmarshal(issued.body, &publication) != nil || publication.ProviderID != registered.Provider.ID || publication.ProviderVersion != 1 || publication.ChallengeVersion != 1 || publication.Owner != "_golib-sso."+domain+"." || !strings.HasPrefix(publication.Value, "golib-sso=") {
		t.Fatal("actual HTTPS native challenge did not commit", issued.status, string(issued.body))
	}
	if counts() != ([5]int{1, 0, 0, 0, 0}) || zone.queries.Load() != 0 {
		t.Fatal("challenge issuance created proof or queried DNS")
	}
	body["challengeVersion"] = uint64(1)
	if out := post(selected, verifyPath, "domain-wrong-synchronizer", wrongCSRF, body); out.status == http.StatusOK || zone.queries.Load() != 0 || counts() != ([5]int{1, 0, 0, 0, 0}) {
		t.Fatal("wrong original synchronizer observed DNS or committed a proof", out.status)
	}
	wrongProvider := make(map[string]any, len(body))
	for k, v := range body {
		wrongProvider[k] = v
	}
	wrongProvider["providerID"] = "foreign-provider"
	if out := post(selected, verifyPath, "domain-wrong-provider", csrf, wrongProvider); out.status == http.StatusOK || zone.queries.Load() != 0 {
		t.Fatal("foreign provider reached DNS or proof", out.status)
	}
	wrongVersion := make(map[string]any, len(body))
	for k, v := range body {
		wrongVersion[k] = v
	}
	wrongVersion["providerVersion"] = uint64(2)
	if out := post(selected, verifyPath, "domain-wrong-version", csrf, wrongVersion); out.status == http.StatusOK || zone.queries.Load() != 0 {
		t.Fatal("stale provider version reached DNS or proof", out.status)
	}
	wrongGeneration := make(map[string]any, len(body))
	for k, v := range body {
		wrongGeneration[k] = v
	}
	wrongGeneration["challengeVersion"] = uint64(2)
	if out := post(selected, verifyPath, "domain-wrong-generation", csrf, wrongGeneration); out.status == http.StatusOK || zone.queries.Load() != 0 {
		t.Fatal("unselected generation reached DNS or proof", out.status)
	}
	zone.publish(publication.Owner, "golib-sso="+strings.Repeat("0", 64))
	if out := post(selected, verifyPath, "domain-wrong-publication", csrf, body); out.status == http.StatusOK || counts() != ([5]int{1, 0, 0, 0, 0}) {
		t.Fatal("wrong DNS publication created proof", out.status)
	}
	if zone.queries.Load() == 0 {
		t.Fatal("negative publication did not exercise actual DNS")
	}
	zone.publish(publication.Owner, publication.Value)
	verified := post(selected, verifyPath, "domain-original-proof", csrf, body)
	var proof struct {
		ProviderID                    string
		ProviderVersion, ProofVersion uint64
		ObservedAt, ExpiresAt         time.Time
	}
	if verified.status != http.StatusOK || json.Unmarshal(verified.body, &proof) != nil || proof.ProviderID != registered.Provider.ID || proof.ProviderVersion != 1 || proof.ProofVersion != 1 || !proof.ExpiresAt.After(proof.ObservedAt) {
		t.Fatal("actual HTTPS native proof did not commit", verified.status, string(verified.body))
	}
	if counts() != ([5]int{1, 1, 1, 1, 1}) {
		t.Fatal("proof did not atomically finalize one original grant/proof/audit/event")
	}
	queries := zone.queries.Load()
	zone.publish(publication.Owner, "removed")
	retry := post(compose(false), verifyPath, "domain-original-proof", csrf, body)
	if retry.status != http.StatusOK || !bytes.Equal(retry.body, verified.body) || zone.queries.Load() != queries || counts() != ([5]int{1, 1, 1, 1, 1}) {
		t.Fatal("reconstructed historical key changed proof, effects or repeated DNS", retry.status, string(retry.body))
	}
	if out := post(selected, verifyPath, "domain-second-proof", csrf, body); out.status == http.StatusOK || counts() != ([5]int{1, 1, 1, 1, 1}) {
		t.Fatal("used generation granted a second proof", out.status)
	}
	if exchanges.Load() != 0 {
		t.Fatal("registration or domain verification exchanged with provider")
	}
	// The HTTPS well-known method over the same real routes: the challenge is
	// bound to its method, a redirect or a 500 never proves the domain, and
	// only the exact published body commits an HTTPS proof.
	// A provider holds exactly one pending domain, so the HTTPS method uses a
	// second disabled provider and a graph selecting it.
	httpsIssuer := idp.URL + "/https"
	httpsMetadata, err := sso.NewOIDCStaticMetadata(sso.OIDCStaticMetadataSpec{Issuer: httpsIssuer, AuthorizationEndpoint: httpsIssuer + "/authorize", TokenEndpoint: httpsIssuer + "/token", JWKSURI: httpsIssuer + "/keys"})
	if err != nil {
		t.Fatal(err)
	}
	httpsRegistered, err := setup.ProviderRegisterOidc(ctx, sso.ProviderRegisterOidcRequest{OrganizationID: string(created.OrganizationID), CommandID: enterpriseCommand(t), Issuer: httpsIssuer, StaticMetadata: httpsMetadata, Mapping: mapping, Domains: []string{httpsDomain}, IdempotencyKey: enterpriseKey(t, "domain-register-https-provider")})
	if err != nil || httpsRegistered.Provider.Enabled || httpsRegistered.Provider.ID == "" {
		t.Fatal("second pending provider registration required", err)
	}
	httpsScope := *c.SSODomainVerification
	httpsScope.ProviderID = httpsRegistered.Provider.ID
	c.SSODomainVerification = &httpsScope
	selected = compose(false)
	httpsClaim, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	httpsOwnership := referenceSSODomainReserve(t, ctx, f, c, bearer, created.OrganizationID, organization.ID(httpsClaim), httpsDomain)
	httpsBody := map[string]any{"method": "https-well-known", "providerID": httpsRegistered.Provider.ID, "providerVersion": uint64(1), "claimID": string(httpsClaim), "domain": httpsDomain, "expectedOwnershipVersion": httpsOwnership, "claimVersion": uint64(1)}
	issuedHTTPS := post(selected, challengePath, "", csrf, httpsBody)
	var httpsPublication struct{ Method, Owner, Value string }
	if issuedHTTPS.status != http.StatusOK || json.Unmarshal(issuedHTTPS.body, &httpsPublication) != nil || httpsPublication.Method != "https-well-known" ||
		httpsPublication.Owner != "https://"+httpsDomain+"/.well-known/golib-sso" || !strings.HasPrefix(httpsPublication.Value, "golib-sso=") || site.requests.Load() != 0 {
		t.Fatal("HTTPS challenge did not commit its well-known publication", issuedHTTPS.status, string(issuedHTTPS.body))
	}
	httpsBody["challengeVersion"] = uint64(1)
	asDNS := make(map[string]any, len(httpsBody))
	for k, v := range httpsBody {
		asDNS[k] = v
	}
	asDNS["method"] = "dns-txt"
	if out := post(selected, verifyPath, "https-as-dns", csrf, asDNS); out.status != http.StatusConflict || site.requests.Load() != 0 {
		t.Fatal("a DNS verification of the HTTPS challenge did not conflict before observing", out.status)
	}
	// Proof rows, the claim's state and the organization version, so a failed
	// verification is shown to leave ownership untouched.
	httpsState := func() (proofs int, claimState string, ownership uint64) {
		t.Helper()
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM organization.domain_evidence WHERE tenant_id=$1 AND claim_id=$2),
 (SELECT state FROM organization.domain_claims WHERE tenant_id=$1 AND organization_id=$3 AND claim_id=$2),
 (SELECT version FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$3)`, otpTenant, httpsClaim, string(created.OrganizationID)).Scan(&proofs, &claimState, &ownership); err != nil {
			t.Fatal("read HTTPS claim ownership state", err)
		}
		return proofs, claimState, ownership
	}
	if proofs, state, version := httpsState(); proofs != 0 || state != "requested" || version != httpsOwnership {
		t.Fatal("HTTPS claim was not pending before verification", proofs, state, version)
	}
	for _, mode := range []string{"cross-host-redirect", "server-error"} {
		site.mode.Store(mode)
		if out := post(selected, verifyPath, "https-"+mode, csrf, httpsBody); out.status != http.StatusServiceUnavailable {
			t.Fatal("HTTPS evidence that fails closed was not unavailable", mode, out.status)
		}
		if proofs, state, version := httpsState(); proofs != 0 || state != "requested" || version != httpsOwnership {
			t.Fatal("failed HTTPS verification changed proof or ownership state", mode, proofs, state, version)
		}
	}
	if site.requests.Load() != 2 {
		t.Fatal("each failed HTTPS verification did not fetch exactly once", site.requests.Load())
	}
	// A private answer for the domain never reaches the origin.
	site.private.Store(true)
	site.mode.Store("publish:" + httpsPublication.Value)
	if out := post(selected, verifyPath, "https-private-address", csrf, httpsBody); out.status != http.StatusServiceUnavailable || site.requests.Load() != 2 {
		t.Fatal("a private DNS answer reached the origin or proved the domain", out.status, site.requests.Load())
	}
	site.private.Store(false)
	site.mode.Store("publish:" + httpsPublication.Value)
	verifiedHTTPS := post(selected, verifyPath, "https-original-proof", csrf, httpsBody)
	var httpsProof struct {
		Method       string
		ProofVersion uint64
	}
	if verifiedHTTPS.status != http.StatusOK || json.Unmarshal(verifiedHTTPS.body, &httpsProof) != nil || httpsProof.Method != "https-well-known" || httpsProof.ProofVersion != 1 || site.requests.Load() != 3 {
		t.Fatal("the published well-known body did not commit an HTTPS proof", verifiedHTTPS.status, string(verifiedHTTPS.body))
	}
	site.mode.Store("server-error")
	if retry := post(selected, verifyPath, "https-original-proof", csrf, httpsBody); retry.status != http.StatusOK || !bytes.Equal(retry.body, verifiedHTTPS.body) || site.requests.Load() != 3 {
		t.Fatal("the historical HTTPS key fetched again or changed its proof", retry.status)
	}
}

// referenceSSODomainSite is a TLS origin for one domain's well-known proof. Its
// mode selects the response: a redirect to another host, a server error, or
// the published body ("publish:<body>").
type referenceSSODomainSite struct {
	requests atomic.Int32
	mode     atomic.Value
	private  atomic.Bool
}

// referenceSSODomainHTTPS builds the real HTTPS engine against a local TLS
// origin: a local DNS server answers a public address and the dial is pinned
// to that address, so the fetcher's public-address and SNI checks still run.
func referenceSSODomainHTTPS(t *testing.T, domain string) (*domainverification.Engine, *referenceSSODomainSite) {
	t.Helper()
	const public = "93.184.216.34"
	site := &referenceSSODomainSite{}
	site.mode.Store("server-error")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: domain}, DNSNames: []string{domain}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		site.requests.Add(1)
		if r.Host != domain || r.URL.Path != "/.well-known/golib-sso" {
			t.Error("HTTPS proof fetched another host or path", r.Host, r.URL.Path)
		}
		mode := site.mode.Load().(string)
		switch {
		case mode == "cross-host-redirect":
			w.Header().Set("Location", "https://other.example.com/.well-known/golib-sso")
			w.WriteHeader(http.StatusFound)
		case strings.HasPrefix(mode, "publish:"):
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(strings.TrimPrefix(mode, "publish:")))
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	server.StartTLS()
	t.Cleanup(server.Close)
	packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	resolver := &dns.Server{PacketConn: packet, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg).SetReply(q)
		m.Authoritative = true
		if len(q.Question) == 1 && q.Question[0].Name == domain+"." && q.Question[0].Qtype == dns.TypeA {
			answer := public
			if site.private.Load() {
				answer = "10.0.0.7"
			}
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP(answer)}}
		}
		_ = w.WriteMsg(m)
	})}
	done := make(chan error, 1)
	go func() { done <- resolver.ActivateAndServe() }()
	t.Cleanup(func() { _ = resolver.Shutdown(); <-done })
	fetcher, err := domainverification.NewHTTPSFetcher(domainverification.HTTPSFetcherConfig{Timeout: time.Second, RootCAs: roots,
		Resolver: &net.Resolver{PreferGo: true, StrictErrors: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "udp4", packet.LocalAddr().String())
		}},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" || address != public+":443" {
				return nil, errors.New("HTTPS proof dial was not pinned to the vetted address")
			}
			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
			if err != nil {
				return nil, err
			}
			return referenceSSODomainPinnedConn{Conn: conn, remote: &net.TCPAddr{IP: net.ParseIP(public), Port: 443}}, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	profile, err := domainverification.NewProfile(domainverification.ProfileConfig{Clock: clock.System{}, MaximumDuration: time.Second, ObservationTTL: time.Minute, MaxConcurrent: 2})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := domainverification.NewHTTPSEngine(profile, fetcher)
	if err != nil {
		t.Fatal(err)
	}
	return engine, site
}

// referenceSSODomainPinnedConn reports the vetted public address as its peer.
type referenceSSODomainPinnedConn struct {
	net.Conn
	remote net.Addr
}

func (c referenceSSODomainPinnedConn) RemoteAddr() net.Addr { return c.remote }

func referenceSSODomainMigrate(t *testing.T, ctx context.Context, stores reference.StoreSet, key string) {
	t.Helper()
	apply := applyRequest(t, ctx, stores, []reference.ModuleID{"organization/postgres", "sso/postgres"})
	apply.CommandID = enterpriseCommand(t)
	apply.IdempotencyKey = enterpriseKey(t, key)
	if out, err := stores.ReferenceMigrationApply(ctx, apply); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("apply actual selected native domain prerequisites", err)
	}
}

// Only reservation is prepared here through the public native Organization
// owner. Verification below uses the selected Reference graph's real operation
// service; there is no controlled observation or alternate proof writer.
func referenceSSODomainReserve(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, bearer auth.BearerCredential, org, claim organization.ID, domain string) uint64 {
	t.Helper()
	n, e := *c.Organization, c.Session.Native.Execution
	validation := c.Session.Native.Validation
	validation.Clock = e.Clock
	profile := c.PasswordSignin.Native.Profile
	sessions, err := sessionpg.NewSessionService(f.pool, sessionpg.SessionServiceConfig{Repository: e.Repository, Profile: profile, Validation: validation})
	if err != nil {
		t.Fatal(err)
	}
	repository, err := organizationpg.NewRepository(f.pool, n.Repository)
	if err != nil {
		t.Fatal(err)
	}
	lookup := make(map[uint32]session.DigestKey)
	for _, key := range validation.LookupKeys {
		lookup[enterpriseLookupVersion(t, key)] = key
	}
	participant, err := organizationpg.NewContributor(repository, organizationpg.ContributorConfig{Session: e.Repository, Profile: profile, LookupKeys: lookup, PolicyID: n.Core.PolicyID, PolicyVersion: n.Core.PolicyVersion, MaximumMembers: n.Core.MaximumMembers, MaximumPerUser: n.Core.MaximumPerUser, MaximumPerTenant: n.Core.MaximumPerTenant, Domains: n.Core.Domains})
	if err != nil {
		t.Fatal(err)
	}
	counters, err := riskpg.NewRepository(n.Counters)
	if err != nil {
		t.Fatal(err)
	}
	directory, err := kernel.NewRepository(f.pool, kernel.Config{MaximumDuration: n.Repository.MaximumDuration})
	if err != nil {
		t.Fatal(err)
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{directory, audits, outbox, counters, participant})
	if err != nil {
		t.Fatal(err)
	}
	query := c.OTP.RequestKeys.Policy
	coordinatorConfig := c.OTP.Coordinator
	coordinatorConfig.QueryPolicy, coordinatorConfig.AdmissionPolicy = &query, &query
	coordinator, err := kernel.NewCoordinator(f.pool, registry, coordinatorConfig)
	if err != nil {
		t.Fatal(err)
	}
	n.Core.Clock = e.Clock
	service, err := organizationpg.NewService(participant, organizationpg.ServiceConfig{Core: n.Core, Sessions: sessions, Authorization: query.Authorization, Risk: counters, Coordinator: coordinator, Registry: registry})
	if err != nil {
		t.Fatal(err)
	}
	var versionText string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT version::text FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2`, otpTenant, string(org)).Scan(&versionText); err != nil {
		t.Fatal(err)
	}
	version, err := strconv.ParseUint(versionText, 10, 64)
	if err != nil || version == 0 {
		t.Fatal("invalid current Organization version", err)
	}
	prepared, err := service.PrepareReserveDomain(ctx, organization.DomainClaimRequest{Authentication: organization.Authentication{TenantID: otpTenant, Bearer: bearer}, CommandID: enterpriseCommand(t), OrganizationID: org, ClaimID: claim, Domain: domain, OrganizationVersion: version, CorrelationID: "reference-domain-reserve"}, "127.0.0.1")
	if err != nil {
		t.Fatal("prepare actual domain reservation", err)
	}
	reserved, err := service.Execute(ctx, prepared)
	if err != nil || reserved.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("commit actual domain reservation", err)
	}
	return version + 1
}

type referenceSSODomainZone struct {
	mu           sync.RWMutex
	owner, value string
	queries      atomic.Int32
}

func (z *referenceSSODomainZone) publish(owner, value string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.owner, z.value = owner, value
}

func referenceSSODomainDNS(t *testing.T) (*domainverification.Engine, *referenceSSODomainZone) {
	t.Helper()
	packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	zone := &referenceSSODomainZone{}
	server := &dns.Server{PacketConn: packet, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		zone.queries.Add(1)
		m := new(dns.Msg).SetReply(q)
		m.Authoritative = true
		zone.mu.RLock()
		defer zone.mu.RUnlock()
		if len(q.Question) != 1 || q.Question[0].Qtype != dns.TypeTXT {
			m.Rcode = dns.RcodeFormatError
		} else if q.Question[0].Name != zone.owner || zone.value == "" {
			m.Rcode = dns.RcodeNameError
		} else {
			m.Answer = []dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: zone.owner, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: []string{zone.value}}}
		}
		_ = w.WriteMsg(m)
	})}
	done := make(chan error, 1)
	go func() { done <- server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown(); <-done })
	resolver, err := domainverification.NewDNSResolver(packet.LocalAddr().String(), time.Second, 4096, 16)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := domainverification.NewProfile(domainverification.ProfileConfig{Clock: clock.System{}, MaximumDuration: time.Second, ObservationTTL: time.Minute, MaxConcurrent: 2})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := domainverification.NewEngine(profile, resolver)
	if err != nil {
		t.Fatal(err)
	}
	return engine, zone
}
