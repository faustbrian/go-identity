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
)

const referenceSAMLAuthenticationContext = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"

type referenceSAMLAuthenticationContextFixture struct{ idpInitiated bool }

func TestReferencePostgresEnterpriseSAMLSignedAuthenticationContext(t *testing.T) {
	for _, idp := range []bool{false, true} {
		name := "sp"
		if idp {
			name = "idp"
		}
		t.Run(name, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, organization: true,
				enterpriseSAML: true, enterpriseSAMLIDP: idp, enterpriseSAMLAuthenticationContext: &referenceSAMLAuthenticationContextFixture{idpInitiated: idp}})
		})
	}
}

func (*referenceSAMLAuthenticationContextFixture) configure(c *reference.StoreConfiguration) {
	c.EnterpriseSAML.Profile.RequiredAuthenticationContext = referenceSAMLAuthenticationContext
}

func (f *referenceSAMLAuthenticationContextFixture) prove(t *testing.T, ctx context.Context, base *http.Client, origin string,
	features reference.FeatureSet, deps reference.ReferenceDependencies, selection *reference.HTTPEnterpriseSAMLConfiguration,
	selected enterpriseProvisioned, idp referenceSAMLIdPFixture) {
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
		NameID: enterpriseProviderSubject, ResponseID: "_context_denied_response", AssertionID: "_context_denied_assertion", Now: time.Now().UTC()}
	form := url.Values{}
	if f.idpInitiated {
		postPath = path + "/idp-init"
		input.ACS = origin + postPath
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
			t.Fatal("start original selected context transaction", err)
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusSeeOther || len(response.Cookies()) != 1 || response.Cookies()[0].Name != "__Secure-identity_frontchannel" || response.Cookies()[0].Path != postPath {
			t.Fatal("selected context lost original frontchannel custody", response.StatusCode)
		}
		requestID, entity, relay := originalReferenceSAMLRequest(t, response.Header.Get("Location"), origin+postPath)
		if entity != input.Audience {
			t.Fatal("selected context substituted original SP")
		}
		input.RequestID = requestID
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
			t.Fatal("read selected context authority effects", err)
		}
		return out
	}
	before := counts()
	for _, class := range []string{"urn:example:unselected:authentication", ""} {
		input.AuthenticationContextClassRef = &class
		encoded := ""
		if f.idpInitiated {
			encoded = idp.signedUnsolicitedPOSTResponse(t, input)
		} else {
			encoded = idp.signedPOSTResponse(t, input)
		}
		form.Set("SAMLResponse", encoded)
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+postPath, strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Origin", string(selection.IdentityProviderOrigin))
		denied, err := client.Do(request)
		if err != nil {
			t.Fatal("submit authentic but unselected signed context", err)
		}
		_ = denied.Body.Close()
		if denied.StatusCode != http.StatusForbidden || len(denied.Cookies()) != 0 || denied.Header.Get("Location") != "" || counts() != before {
			t.Fatal("foreign or absent signed context produced authority or consumed replay", denied.StatusCode)
		}
	}
	if f.idpInitiated {
		proveReferenceEnterpriseSAMLIDPJourney(t, ctx, base, origin, features, selection, selected, idp, "")
	} else {
		proveReferenceEnterpriseSAMLJourney(t, ctx, base, origin, features, deps, selection, selected, idp, nil, false)
	}
}
