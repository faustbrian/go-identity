//go:build integration

package reference_test

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-sso/saml"
)

type referenceSAMLNoRelayFixture struct{}

func TestReferencePostgresEnterpriseSAMLNoRelayHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, organization: true,
		enterpriseSAML: true, enterpriseSAMLNoRelay: &referenceSAMLNoRelayFixture{}})
}

func (*referenceSAMLNoRelayFixture) configure(c *reference.StoreConfiguration) {
	c.EnterpriseSAML.Profile.OmitRelayState = true
}

func (*referenceSAMLNoRelayFixture) prove(t *testing.T, ctx context.Context, base *http.Client, origin string,
	deps reference.ReferenceDependencies, policy *reference.HTTPEnterpriseSAMLConfiguration, selected enterpriseProvisioned, idp referenceSAMLIdPFixture) {
	t.Helper()
	path := "/saml2/" + string(selected.provider)
	acs := path + "/acs"
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := *base
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	plain := client
	plain.Jar = nil
	request := func(using *http.Client, method, route, form string, cookie *http.Cookie) *http.Response {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, method, origin+route, strings.NewReader(form))
		if err != nil {
			t.Fatal(err)
		}
		if method == http.MethodPost {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Origin", string(policy.IdentityProviderOrigin))
		} else if route == path+"/login" {
			r.Header.Set("Sec-Fetch-Site", "same-origin")
			r.Header.Set("Sec-Fetch-Mode", "navigate")
			r.Header.Set("Sec-Fetch-Dest", "document")
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		response, err := using.Do(r)
		if err != nil {
			t.Fatal("selected no-relay HTTPS request failed", err)
		}
		t.Cleanup(func() { _ = response.Body.Close() })
		return response
	}
	metadata := request(&client, http.MethodGet, path+"/metadata", "", nil)
	spKey := referenceSAMLMetadataCertificate(t, metadata, origin+path+"/metadata", origin+acs, "", idp.certificateDER)
	start := request(&client, http.MethodGet, path+"/login", "", nil)
	_ = start.Body.Close()
	if start.StatusCode != http.StatusSeeOther || len(start.Cookies()) != 1 {
		t.Fatal("selected no-relay start did not disclose one native redirect/correlation", start.StatusCode)
	}
	correlation := start.Cookies()[0]
	if correlation.Name != "__Secure-identity_frontchannel" || correlation.Path != acs || !correlation.Secure || !correlation.HttpOnly || correlation.SameSite != http.SameSiteNoneMode {
		t.Fatal("omitted wire relay weakened original frontchannel custody")
	}
	requestID, entity := originalReferenceSAMLNoRelayRequest(t, start.Header.Get("Location"), origin+acs, spKey)
	input := referenceSAMLResponseInput{RequestID: requestID, Issuer: referenceSAMLIdPEntity, Audience: entity, ACS: origin + acs,
		NameID: enterpriseProviderSubject, ResponseID: "_no_relay_response", AssertionID: "_no_relay_assertion", Now: time.Now().UTC()}
	form := url.Values{"SAMLResponse": {idp.signedPOSTResponse(t, input)}}.Encode()
	type effects struct{ sessions, issuances, replay int }
	counts := func() effects {
		t.Helper()
		var value effects
		err := deps.PostgreSQL.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM session_store.sessions WHERE tenant_id=$1),
 (SELECT count(*) FROM session_store.session_issuances WHERE tenant_id=$1),
 (SELECT count(*) FROM sso_providers.saml_replay_members WHERE tenant_id=$1 AND provider_id=$2)`, otpTenant, string(selected.provider)).Scan(&value.sessions, &value.issuances, &value.replay)
		if err != nil {
			t.Fatal("read exact selected no-relay effects", err)
		}
		return value
	}
	before := counts()
	deny := func(response *http.Response, status int) {
		t.Helper()
		_ = response.Body.Close()
		if response.StatusCode != status || len(response.Cookies()) != 0 || response.Header.Get("Location") != "" || counts() != before {
			t.Fatal("denied no-relay callback changed authority or replay state", response.StatusCode)
		}
	}
	deny(request(&plain, http.MethodPost, acs, form, nil), http.StatusForbidden)
	foreignCookie := *correlation
	foreignCookie.Value = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	deny(request(&plain, http.MethodPost, acs, form, &foreignCookie), http.StatusForbidden)
	deny(request(&client, http.MethodPost, acs, form+"&RelayState=", nil), http.StatusBadRequest)
	deny(request(&client, http.MethodPost, acs, form+"&RelayState=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", nil), http.StatusBadRequest)
	deny(request(&client, http.MethodPost, acs, form+"&SAMLResponse=duplicate", nil), http.StatusBadRequest)
	otherID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	for _, variant := range []string{"missing-request", "wrong-request", "wrong-issuer", "wrong-signature"} {
		t.Log("selected no-relay denial:", variant)
		candidate, signer := input, idp
		switch variant {
		case "missing-request":
			candidate.RequestID = ""
		case "wrong-request":
			candidate.RequestID = "_" + string(otherID)
		case "wrong-issuer":
			candidate.Issuer = "urn:example:foreign-idp"
		case "wrong-signature":
			signer = newReferenceSAMLIdPFixture(t, time.Now().UTC())
		}
		var encoded string
		if variant == "missing-request" {
			encoded = signer.signedUnsolicitedPOSTResponse(t, candidate)
		} else {
			encoded = signer.signedPOSTResponse(t, candidate)
		}
		denied := url.Values{"SAMLResponse": {encoded}}.Encode()
		deny(request(&client, http.MethodPost, acs, denied, nil), http.StatusForbidden)
	}
	accepted := request(&client, http.MethodPost, acs, form, nil)
	_ = accepted.Body.Close()
	issued := accepted.Cookies()
	if accepted.StatusCode != http.StatusSeeOther || accepted.Header.Get("Location") != policy.SuccessCallback || len(issued) != 3 {
		t.Fatal("fresh selected no-relay settlement did not issue the exact normal session and clear original correlation", accepted.StatusCode)
	}
	var sessions, csrfCookies, deleted int
	for _, cookie := range issued {
		if cookie.Name == correlation.Name {
			if cookie.Path != acs || cookie.MaxAge >= 0 {
				t.Fatal("selected no-relay settlement did not delete original exact-path correlation")
			}
			deleted++
			continue
		}
		if !cookie.Secure || cookie.Path != "/" || cookie.SameSite != http.SameSiteLaxMode || cookie.Value == "" {
			t.Fatal("selected no-relay settlement weakened configured normal session/CSRF cookies")
		}
		if cookie.HttpOnly {
			sessions++
		} else if cookie.Name == "__Host-identity_csrf" {
			csrfCookies++
		}
	}
	if sessions != 1 || csrfCookies != 1 || deleted != 1 {
		t.Fatal("selected no-relay settlement did not separate session, CSRF and original correlation")
	}
	after := counts()
	if after.sessions != before.sessions+1 || after.issuances != before.issuances+1 || after.replay != before.replay+2 {
		t.Fatal("selected no-relay callback did not settle one session and atomic replay pair")
	}
	read := request(&client, http.MethodGet, "/v1/session/get", "", nil)
	var session sessionhttp.GetResponse
	if read.StatusCode != http.StatusOK || json.NewDecoder(read.Body).Decode(&session) != nil || !session.Authenticated || session.Principal == nil || session.Principal.UserID != selected.user || session.Principal.TenantID != otpTenant {
		t.Fatal("no-relay callback did not produce the original linked local session", read.StatusCode)
	}
	_ = read.Body.Close()
	before = after
	deny(request(&plain, http.MethodPost, acs, form, correlation), http.StatusForbidden)
	second := request(&client, http.MethodGet, path+"/login", "", nil)
	_ = second.Body.Close()
	if second.StatusCode != http.StatusSeeOther {
		t.Fatal("prepare distinct original request for replay denial", second.StatusCode)
	}
	input.RequestID, _ = originalReferenceSAMLNoRelayRequest(t, second.Header.Get("Location"), origin+acs, spKey)
	input.Now = time.Now().UTC()
	// The unchanged native owner terminal-releases the unused callback grant on
	// known noncommit and returns unavailable without disclosing any session.
	deny(request(&client, http.MethodPost, acs, url.Values{"SAMLResponse": {idp.signedPOSTResponse(t, input)}}.Encode(), nil), http.StatusServiceUnavailable)
}

func originalReferenceSAMLNoRelayRequest(t *testing.T, location, acs string, key *rsa.PublicKey) (string, string) {
	t.Helper()
	u, err := url.Parse(location)
	if err != nil {
		t.Fatal("invalid selected no-relay redirect")
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(query) != 3 || query.Has("RelayState") || query.Get("SigAlg") != saml.SignatureAlgorithmRSAPSSSHA256 {
		t.Fatal("selected no-relay redirect changed its closed signed wire fields")
	}
	for _, name := range []string{"SAMLRequest", "SigAlg", "Signature"} {
		if len(query[name]) != 1 || query.Get(name) == "" {
			t.Fatal("selected no-relay redirect contains ambiguous binding fields")
		}
	}
	signed := "SAMLRequest=" + url.QueryEscape(query.Get("SAMLRequest")) + "&SigAlg=" + url.QueryEscape(query.Get("SigAlg"))
	digest := sha256.Sum256([]byte(signed))
	signature, err := base64.StdEncoding.Strict().DecodeString(query.Get("Signature"))
	if err != nil || rsa.VerifyPSS(key, crypto.SHA256, digest[:], signature, &rsa.PSSOptions{SaltLength: sha256.Size, Hash: crypto.SHA256}) != nil {
		t.Fatal("selected no-relay AuthnRequest was not signed by the installed SP key")
	}
	compressed, err := base64.StdEncoding.Strict().DecodeString(query.Get("SAMLRequest"))
	if err != nil {
		t.Fatal("invalid original no-relay request encoding")
	}
	inflated := flate.NewReader(bytes.NewReader(compressed))
	defer inflated.Close()
	var request struct {
		XMLName xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol AuthnRequest"`
		ID      string   `xml:"ID,attr"`
		ACS     string   `xml:"AssertionConsumerServiceURL,attr"`
		Issuer  string   `xml:"Issuer"`
	}
	if err := xml.NewDecoder(io.LimitReader(inflated, 16<<10)).Decode(&request); err != nil || request.ID == "" || request.ACS != acs || request.Issuer == "" {
		t.Fatal("selected no-relay request lost its original SP/ACS identity", err)
	}
	return request.ID, request.Issuer
}
