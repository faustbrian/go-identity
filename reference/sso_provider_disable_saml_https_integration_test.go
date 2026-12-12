//go:build integration

package reference_test

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/faustbrian/go-sso/saml"
)

func referenceSSOProviderDisableSAMLEnable(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies,
	bearer auth.BearerCredential, org organization.ID, origin string, domain organization.DomainProof, selectedIDP ...referenceSAMLIdPFixture,
) (*ssopg.ProviderService, string) {
	t.Helper()
	setup, err := referenceSSOProviderNativeSetup(t, f, c, deps, bearer).WithSAMLRegistration(origin, saml.ValidateRegistration)
	if err != nil {
		t.Fatal(err)
	}
	if len(selectedIDP) > 1 {
		t.Fatal("SAML enable accepts at most one retained IdP signer")
	}
	var idp referenceSAMLIdPFixture
	if len(selectedIDP) == 1 {
		idp = selectedIDP[0]
	} else {
		idp = newReferenceSAMLIdPFixture(t, time.Now().UTC())
	}
	configuration, err := sso.NewSAMLConfiguration(sso.SAMLConfigurationSpec{EntityID: "https://saml-enable-idp.example",
		RedirectEndpoint: "https://saml-enable-idp.example/login", SigningCertificates: [][]byte{idp.certificateDER}})
	if err != nil {
		t.Fatal(err)
	}
	mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 1, SubjectClaim: "name_id"})
	if err != nil {
		t.Fatal(err)
	}
	registered, err := setup.ProviderRegisterSaml(ctx, sso.ProviderRegisterSamlRequest{OrganizationID: string(org), CommandID: enterpriseCommand(t),
		Configuration: configuration, Mapping: mapping, Domains: []string{domain.Domain}, IdempotencyKey: enterpriseKey(t, "disable-register-saml-"+domain.Domain)})
	if err != nil || registered.Completion.Outcome != identity.CommitOutcomeCommitted || registered.Provider.ID == "" || registered.Provider.Protocol != "saml" || registered.Provider.Version != 1 || registered.Provider.Enabled {
		t.Fatal("register the exact disabled SAML predecessor through native ownership", err)
	}
	provider := registered.Provider.ID
	setup, err = setup.WithSAMLSigningCredentialValidator(saml.ValidateSPSigningCredential)
	if err != nil {
		t.Fatal(err)
	}
	setup, err = setup.ForOrganization(string(org))
	if err != nil {
		t.Fatal(err)
	}
	referenceSSOProviderEnableSAMLInstall(t, ctx, setup, deps, org, provider)
	policy := referenceEnterpriseOIDCPolicy{allowSAML: true}
	setup, err = setup.WithProviderEnableAuthorization(policy)
	if err != nil {
		t.Fatal(err)
	}
	setup, err = setup.WithProviderDisableAuthorization(policy)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, err := setup.ObserveSAMLProviderCredentialCheckpoint(ctx, provider, 2)
	if err != nil {
		t.Fatal("observe the real installed SAML SP signing credential", err)
	}
	enabled, err := setup.ProviderEnable(ctx, sso.ProviderEnableRequest{ProviderID: provider, ExpectedVersion: 2, CredentialCheckpoint: checkpoint,
		DomainProofCheckpoint: sso.DomainProofCheckpoint{Key: organization.DomainProofKey(domain), ProofVersion: domain.ProofVersion},
		IdempotencyKey:        enterpriseKey(t, "disable-enable-saml-"+domain.Domain)})
	if err != nil || enabled.Completion.Outcome != identity.CommitOutcomeCommitted || !enabled.Provider.Enabled || enabled.Provider.Version != 3 || enabled.Provider.Protocol != "saml" {
		t.Fatal("enable the exact SAML provider from native verified-domain and signer custody", err)
	}
	return setup, provider
}

func referenceSSOProviderDisableSAMLSelection(t *testing.T, c *reference.StoreConfiguration, origin string, profile ssopg.StaticSAMLLoginProfile) {
	t.Helper()
	// The general SAML fixture selects its cookie policy through these shared
	// pointers. Keep that selection local to this new server, not the original
	// MFA-backed administrator browser or the other shutdown dispositions.
	sessionConfig, otpConfig, signinConfig := *c.Session, *c.OTP, *c.PasswordSignin
	otpSignin := *otpConfig.Signin
	otpConfig.Signin = &otpSignin
	c.Session, c.OTP, c.PasswordSignin = &sessionConfig, &otpConfig, &signinConfig
	httpSession := *c.HTTPSession
	httpSession.TrustedOrigins = append(slices.Clone(httpSession.TrustedOrigins), identityhttp.Origin(origin))
	c.HTTPSession = &httpSession
	configureReferenceEnterpriseSAML(t, c, origin)
	c.EnterpriseSAML.Profile = profile
	c.HTTPEnterpriseSAML.IdentityProviderOrigin = "https://saml-enable-idp.example"
	c.HTTPEnterpriseSAML.AuthorizationEndpoint = "https://saml-enable-idp.example/login"
	c.HTTPEnterpriseSAML.Metadata = false
}

func referenceSSOProviderDisableSAMLStart(t *testing.T, ctx context.Context, f liveStores, client *http.Client, base, provider string, enabled bool) {
	t.Helper()
	var before int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM sso_providers.login_transactions WHERE tenant_id=$1 AND provider_id=$2`, otpTenant, provider).Scan(&before); err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/saml2/"+provider+"/login", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "navigate")
	request.Header.Set("Sec-Fetch-Dest", "document")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal("start SAML through the real native Reference admission", err)
	}
	_, readErr := io.Copy(io.Discard, io.LimitReader(response.Body, 4097))
	closeErr := response.Body.Close()
	if readErr != nil || closeErr != nil || response.TLS == nil || !response.TLS.HandshakeComplete {
		t.Fatal("SAML admission lost TLS response ownership", readErr, closeErr)
	}
	var total, active int
	var providerVersion, protocol string
	var expires time.Time
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE completed_at IS NULL AND expires_at>clock_timestamp()),
		COALESCE(max(provider_version)::text,''),COALESCE(max(protocol),''),COALESCE(max(expires_at),'epoch'::timestamptz)
		FROM sso_providers.login_transactions WHERE tenant_id=$1 AND provider_id=$2`, otpTenant, provider).
		Scan(&total, &active, &providerVersion, &protocol, &expires); err != nil {
		t.Fatal("read the genuinely admitted SAML login transaction", err)
	}
	if !enabled {
		if response.StatusCode != http.StatusForbidden || response.Header.Get("Location") != "" || total != before || active != 1 {
			t.Fatal("disabled SAML provider admitted a new transaction or lost its retained disposition", response.StatusCode)
		}
		return
	}
	location, err := url.Parse(response.Header.Get("Location"))
	if err != nil || response.StatusCode != http.StatusSeeOther || location.Scheme != "https" || location.Host != "saml-enable-idp.example" ||
		location.Path != "/login" || location.Query().Get("SAMLRequest") == "" || location.Query().Get("Signature") == "" ||
		total != before+1 || active != 1 || providerVersion != "3" || protocol != "saml" || !expires.After(time.Now()) {
		t.Fatalf("native SAML start did not retain one unexpired predecessor transaction and signed redirect: status=%d before=%d total=%d active=%d", response.StatusCode, before, total, active)
	}
	cookies := response.Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].Path != "/saml2/"+provider+"/acs" || cookies[0].SameSite != http.SameSiteNoneMode {
		t.Fatal("native SAML admission did not establish exact-path original browser custody")
	}
}
