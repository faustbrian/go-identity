//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type referenceSAMLMetadataRefreshFixture struct {
	owner    *ssopg.ProviderCredentialsService
	idp      referenceSAMLIdPFixture
	document []byte
	approved [32]byte
}

func TestReferencePostgresEnterpriseSAMLMetadataRefresh(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, organization: true,
		enterpriseSAML: true, enterpriseSAMLIDP: true, enterpriseSAMLMetadataRefresh: &referenceSAMLMetadataRefreshFixture{}})
}

func (f *referenceSAMLMetadataRefreshFixture) configure(t *testing.T, c *reference.StoreConfiguration, previous referenceSAMLIdPFixture) {
	t.Helper()
	f.idp = newReferenceSAMLIdPFixture(t, time.Now().UTC())
	document, _ := referenceSAMLApprovedIDPMetadata(previous.certificateDER, c.HTTPEnterpriseSAML.AuthorizationEndpoint)
	added := []byte(`<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + base64.StdEncoding.EncodeToString(f.idp.certificateDER) + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`)
	f.document = bytes.Replace(document, []byte("<md:SingleSignOnService"), append(added, []byte("\n<md:SingleSignOnService")...), 1)
	// This local deployment fixture independently selects the overlap document
	// before any request is built; a request's own digest cannot approve itself.
	f.approved = sha256.Sum256(f.document)
}

func (f *referenceSAMLMetadataRefreshFixture) captureOwner(owner *ssopg.ProviderCredentialsService) {
	f.owner = owner
}

func (f *referenceSAMLMetadataRefreshFixture) prove(t *testing.T, ctx context.Context, browser *http.Client, origin string,
	c reference.StoreConfiguration, deps reference.ReferenceDependencies, selected enterpriseProvisioned,
	publish func(*reference.EnterpriseSAMLConfiguration) reference.FeatureSet) {
	t.Helper()
	original := *c.EnterpriseSAML
	sameSelection := func(a, b reference.EnterpriseSAMLConfiguration) bool {
		return reflect.DeepEqual(a.Profile, b.Profile) && a.IDPInitiated == b.IDPInitiated && a.Logout == b.Logout && a.LogoutStart == b.LogoutStart && a.RoleSync == b.RoleSync
	}
	approval := ssopg.SAMLMetadataRefreshApproval{ProviderID: string(selected.provider), ProviderVersion: original.Profile.ProviderVersion, SHA256: f.approved}
	toolkit, err := reference.NewEnterpriseSAMLMetadataRefresh(original, f.owner, approval)
	if err != nil {
		t.Fatal("select existing native metadata owner", err)
	}
	request := f.request(t, ctx, c, deps, f.document)
	foreign := original
	foreign.Login.TenantID = "other-tenant"
	foreignToolkit, err := reference.NewEnterpriseSAMLMetadataRefresh(foreign, f.owner, approval)
	if err != nil {
		t.Fatal("select fixture foreign tenant snapshot", err)
	}
	if next, out, err := foreignToolkit.Refresh(ctx, request); next != nil || out.Active || !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("native receipt could select a different tenant configuration", err)
	}
	unapprovedDocument := append(bytes.Clone(f.document), '\n')
	unapproved := f.request(t, ctx, c, deps, unapprovedDocument)
	if next, out, err := toolkit.Refresh(ctx, unapproved); next != nil || out.Active || !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("request-supplied digest supplied deployment approval or successor", err)
	}
	wrongVersion := request
	wrongVersion.ExpectedVersion++
	if next, out, err := toolkit.Refresh(ctx, wrongVersion); next != nil || out.Active || !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("foreign selected version exposed successor", err)
	}
	if !sameSelection(original, *c.EnterpriseSAML) {
		t.Fatal("denied refresh changed original graph configuration")
	}
	next, committed, err := toolkit.Refresh(ctx, request)
	if err != nil || next == nil || !committed.Active || committed.Completion.Outcome != identity.CommitOutcomeCommitted || next.Profile.ProviderVersion != original.Profile.ProviderVersion+1 {
		t.Fatal("actual native commit did not return selected successor", err)
	}
	recovered, completion, err := toolkit.Refresh(ctx, request)
	if err != nil || recovered == nil || !sameSelection(*next, *recovered) || !reflect.DeepEqual(committed, completion) {
		t.Fatal("original request recovery changed committed successor", err)
	}
	if !sameSelection(original, *c.EnterpriseSAML) || next.IDPInitiated != original.IDPInitiated || next.Logout != original.Logout || next.LogoutStart != original.LogoutStart || next.Profile.CredentialGeneration != original.Profile.CredentialGeneration || next.Profile.MappingVersion != original.Profile.MappingVersion {
		t.Fatal("metadata adoption changed immutable original graph or SP/IdP references")
	}
	stale := request
	stale.CommandID = enterpriseCommand(t)
	if successor, out, err := toolkit.Refresh(ctx, stale); successor != nil || out.Active || !errors.Is(err, sso.ErrConflict) {
		t.Fatal("new old-version command selected a successor", err)
	}
	// The old graph remains selected at its original version. Native commit
	// alone must not silently mutate its SP/IdP owners or disclose a new flow.
	start, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/saml2/"+string(selected.provider)+"/login", nil)
	if err != nil {
		t.Fatal(err)
	}
	start.Header.Set("Sec-Fetch-Site", "same-origin")
	start.Header.Set("Sec-Fetch-Mode", "navigate")
	start.Header.Set("Sec-Fetch-Dest", "document")
	response, err := browser.Do(start)
	if err != nil {
		t.Fatal("read unchanged predecessor graph", err)
	}
	_ = response.Body.Close()
	if response.StatusCode == http.StatusSeeOther || response.Header.Get("Location") != "" {
		t.Fatal("native commit silently selected successor in predecessor graph", response.StatusCode)
	}
	features := publish(recovered)
	f.proveSelectedSP(t, ctx, browser, origin, features, c.HTTPEnterpriseSAML, selected)
	proveReferenceEnterpriseSAMLIDPJourney(t, ctx, browser, origin, features, c.HTTPEnterpriseSAML, selected, f.idp, "")
}

func (f *referenceSAMLMetadataRefreshFixture) proveSelectedSP(t *testing.T, ctx context.Context, base *http.Client, origin string,
	features reference.FeatureSet, policy *reference.HTTPEnterpriseSAMLConfiguration, selected enterpriseProvisioned) {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := *base
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	path := "/saml2/" + string(selected.provider)
	do := func(method, route, body string) *http.Response {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, origin+route, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if method == http.MethodPost {
			request.Header.Set("Origin", string(policy.IdentityProviderOrigin))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		} else {
			request.Header.Set("Sec-Fetch-Site", "same-origin")
			request.Header.Set("Sec-Fetch-Mode", "navigate")
			request.Header.Set("Sec-Fetch-Dest", "document")
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("selected rollover SP HTTPS request", err)
		}
		t.Cleanup(func() { _ = response.Body.Close() })
		return response
	}
	checkReferenceSAMLIDPMetadata(t, do(http.MethodGet, path+"/metadata", ""), origin+path+"/metadata", origin+path+"/acs", origin+path+"/idp-init")
	certificate := referenceSelectedRolloverSPCertificate(t, do(http.MethodGet, path+"/metadata", ""), origin+path+"/metadata", origin+path+"/acs", f.idp.certificateDER)
	start := do(http.MethodGet, path+"/login", "")
	if start.StatusCode != http.StatusSeeOther || !strings.HasPrefix(start.Header.Get("Location"), policy.AuthorizationEndpoint+"?") {
		t.Fatal("successor graph did not admit its selected SP start", start.StatusCode)
	}
	cookies := start.Cookies()
	if len(cookies) != 1 || cookies[0].Name != "__Secure-identity_frontchannel" || cookies[0].Path != path+"/acs" || cookies[0].SameSite != http.SameSiteNoneMode || !cookies[0].Secure || !cookies[0].HttpOnly {
		t.Fatal("successor graph changed original SP correlation custody")
	}
	location := start.Header.Get("Location")
	requestID, entity, relay := originalReferenceSAMLRequest(t, location, origin+path+"/acs")
	if entity != origin+path+"/metadata" {
		t.Fatal("successor graph changed original SP identity")
	}
	verifyReferenceSAMLRedirectSignature(t, certificate, location)
	wire := f.idp.signedPOSTResponse(t, referenceSAMLResponseInput{RequestID: requestID, Issuer: referenceSAMLIdPEntity,
		Audience: entity, ACS: origin + path + "/acs", NameID: enterpriseProviderSubject,
		ResponseID: "_metadata_rollover_sp_response", AssertionID: "_metadata_rollover_sp_assertion", Now: time.Now().UTC()})
	form := url.Values{"SAMLResponse": {wire}, "RelayState": {relay}}.Encode()
	completed := do(http.MethodPost, path+"/acs", form)
	if completed.StatusCode != http.StatusSeeOther || completed.Header.Get("Location") != policy.SuccessCallback || len(completed.Cookies()) != 3 {
		t.Fatal("successor certificate did not complete real SP callback", completed.StatusCode)
	}
	var credential *http.Cookie
	for _, cookie := range completed.Cookies() {
		if cookie.Name == cookies[0].Name {
			if cookie.Path != path+"/acs" || cookie.MaxAge >= 0 {
				t.Fatal("successor callback retained original correlation custody")
			}
			continue
		}
		if cookie.Path != "/" || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode || cookie.Value == "" {
			t.Fatal("successor callback relaxed ordinary session cookie policy")
		}
		if cookie.HttpOnly {
			credential = cookie
		}
	}
	public := do(http.MethodGet, "/v1/session/get", "")
	var result sessionhttp.GetResponse
	if credential == nil || public.StatusCode != http.StatusOK || json.NewDecoder(public.Body).Decode(&result) != nil || !result.Authenticated || result.Session == nil || result.Principal == nil || result.Principal.UserID != selected.user || result.Principal.TenantID != otpTenant {
		t.Fatal("successor SP callback did not authenticate exact linked tenant user")
	}
	checkReferenceEnterpriseOrganization(t, ctx, features, credential.Value, result.Session.ID, "sso-saml", selected)
}

func referenceSelectedRolloverSPCertificate(t *testing.T, response *http.Response, entity, sp string, idpDER []byte) *rsa.PublicKey {
	t.Helper()
	defer response.Body.Close()
	var document struct {
		Entity string `xml:"entityID,attr"`
		SP     []struct {
			Signed      bool `xml:"AuthnRequestsSigned,attr"`
			WantsSigned bool `xml:"WantAssertionsSigned,attr"`
			Keys        []struct {
				Use string `xml:"use,attr"`
				DER string `xml:"KeyInfo>X509Data>X509Certificate"`
			} `xml:"KeyDescriptor"`
			ACS []struct {
				Location string `xml:"Location,attr"`
				Binding  string `xml:"Binding,attr"`
				Index    int    `xml:"index,attr"`
				Default  bool   `xml:"isDefault,attr"`
			} `xml:"AssertionConsumerService"`
		} `xml:"SPSSODescriptor"`
	}
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "application/samlmetadata+xml" || response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 || xml.NewDecoder(io.LimitReader(response.Body, 96<<10)).Decode(&document) != nil || document.Entity != entity || len(document.SP) != 1 {
		t.Fatal("selected successor did not expose exact uncached SP metadata")
	}
	p := document.SP[0]
	if !p.Signed || !p.WantsSigned || len(p.Keys) != 1 || p.Keys[0].Use != "signing" || len(p.ACS) != 2 || p.ACS[0].Location != sp || p.ACS[0].Index != 0 || !p.ACS[0].Default || p.ACS[0].Binding != "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" {
		t.Fatal("selected successor changed original default SP endpoint or signer")
	}
	der, err := base64.StdEncoding.DecodeString(p.Keys[0].DER)
	if err != nil || bytes.Equal(der, idpDER) {
		t.Fatal("selected successor published missing or IdP signing material")
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal("selected successor SP certificate", err)
	}
	key, ok := certificate.PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatal("selected successor changed original RSA SP signing profile")
	}
	return key
}

func (f *referenceSAMLMetadataRefreshFixture) request(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, document []byte) ssopg.ProviderSAMLMetadataRefreshRequest {
	t.Helper()
	crypto, err := envelope.NewService(deps.EnvelopeKeys)
	if err != nil {
		t.Fatal(err)
	}
	p := c.EnterpriseSAML.Profile
	at := c.Session.Native.Execution.Clock.Now().UTC().Truncate(time.Microsecond)
	binding := sso.CredentialReferenceContext{TenantID: otpTenant, OrganizationID: string(p.OrganizationID), ProviderID: string(p.ProviderID),
		Protocol: "saml", Purpose: sso.SAMLIDPMetadataPurpose, ProviderVersion: p.ProviderVersion, Generation: p.ProviderVersion + 1,
		Audience: "identity.sso.provider.credentials-rotate", EnvelopeKeyID: c.EnterpriseSAML.Login.KeyReference,
		IssuedAt: at, ExpiresAt: at.Add(time.Minute), MetadataSHA256: sha256.Sum256(document)}
	aad, err := binding.MetadataEncryptionContext()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: document, KeyReference: binding.EnvelopeKeyID, Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	metadata, err := sso.NewSAMLIDPMetadataReference(ctx, crypto, wire, binding)
	if err != nil {
		t.Fatal(err)
	}
	return ssopg.ProviderSAMLMetadataRefreshRequest{CommandID: enterpriseCommand(t), ProviderID: string(p.ProviderID), ExpectedVersion: p.ProviderVersion, MetadataReference: metadata}
}
