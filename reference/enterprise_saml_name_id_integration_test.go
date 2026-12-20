//go:build integration

package reference_test

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-sso/saml"
)

type referenceSAMLNameIDFixture struct{ idpInitiated bool }

func TestReferencePostgresEnterpriseSAMLNameIDPolicy(t *testing.T) {
	for _, idp := range []bool{false, true} {
		name := "sp"
		if idp {
			name = "idp"
		}
		t.Run(name, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, organization: true, enterpriseSAML: true, enterpriseSAMLIDP: idp, enterpriseSAMLNameID: &referenceSAMLNameIDFixture{idpInitiated: idp}})
		})
	}
}

func (f *referenceSAMLNameIDFixture) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	policy, err := saml.NewNameIDFormatPolicy([]string{saml.NameIDFormatPersistent})
	if err != nil {
		t.Fatal(err)
	}
	c.EnterpriseSAML.Profile.NameIDPolicy = policy
}

func (f *referenceSAMLNameIDFixture) prove(t *testing.T, ctx context.Context, base *http.Client, origin string, features reference.FeatureSet, deps reference.ReferenceDependencies,
	selection *reference.HTTPEnterpriseSAMLConfiguration, selected enterpriseProvisioned, idp referenceSAMLIdPFixture) {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := *base
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	path := "/saml2/" + string(selected.provider)
	postPath := path + "/acs"
	input := referenceSAMLResponseInput{Issuer: referenceSAMLIdPEntity, Audience: origin + path + "/metadata", ACS: origin + postPath,
		NameID: enterpriseProviderSubject, NameIDFormat: saml.NameIDFormatEmailAddress, ResponseID: "_nameid_denied_response", AssertionID: "_nameid_denied_assertion", Now: time.Now().UTC()}
	form := url.Values{}
	if f.idpInitiated {
		postPath = path + "/idp-init"
		input.ACS = origin + postPath
		form.Set("SAMLResponse", idp.signedUnsolicitedPOSTResponse(t, input))
	} else {
		start, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+path+"/login", nil)
		if err != nil {
			t.Fatal(err)
		}
		start.Header.Set("Sec-Fetch-Site", "same-origin")
		start.Header.Set("Sec-Fetch-Mode", "navigate")
		start.Header.Set("Sec-Fetch-Dest", "document")
		response, err := client.Do(start)
		if err != nil {
			t.Fatal("start original selected SAML transaction", err)
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusSeeOther || len(response.Cookies()) != 1 || response.Cookies()[0].Name != "__Secure-identity_frontchannel" || response.Cookies()[0].Path != postPath {
			t.Fatal("native SAML start did not retain original frontchannel custody", response.StatusCode)
		}
		requestID, entity, relay := originalReferenceSAMLRequest(t, response.Header.Get("Location"), origin+postPath)
		if entity != input.Audience {
			t.Fatal("original request selected another SP")
		}
		input.RequestID = requestID
		form.Set("SAMLResponse", idp.signedPOSTResponse(t, input))
		form.Set("RelayState", relay)
	}
	type effects struct{ sessions, issuances, replay int }
	counts := func() effects {
		t.Helper()
		var out effects
		err := deps.PostgreSQL.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM session_store.sessions WHERE tenant_id=$1),
 (SELECT count(*) FROM session_store.session_issuances WHERE tenant_id=$1),
 (SELECT count(*) FROM sso_providers.saml_replay_members WHERE tenant_id=$1 AND provider_id=$2)`, otpTenant, string(selected.provider)).Scan(&out.sessions, &out.issuances, &out.replay)
		if err != nil {
			t.Fatal("read exact selected NameID admission effects", err)
		}
		return out
	}
	before := counts()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+postPath, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", string(selection.IdentityProviderOrigin))
	denied, err := client.Do(request)
	if err != nil {
		t.Fatal("submit valid signed but unselected NameID format", err)
	}
	_ = denied.Body.Close()
	if denied.StatusCode != http.StatusForbidden || len(denied.Cookies()) != 0 || denied.Header.Get("Location") != "" || counts() != before {
		t.Fatal("selected persistent-only policy allowed emailAddress or produced authority/replay effects", denied.StatusCode)
	}
	// The unchanged existing journeys prove actual persistent-format login and
	// session authority through the same selected graph, not a bypass verifier.
	if f.idpInitiated {
		proveReferenceEnterpriseSAMLIDPJourney(t, ctx, base, origin, features, selection, selected, idp, "")
	} else {
		proveReferenceEnterpriseSAMLJourney(t, ctx, base, origin, features, deps, selection, selected, idp, nil, false)
	}
}
