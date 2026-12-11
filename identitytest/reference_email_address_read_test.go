package identitytest_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

// TestReferenceEmailAddressReadLoopback receives disposable password inputs
// through the isolated native Reference fixture's bounded private pipe. Neither
// credentials nor native address projections are included in diagnostics.
func TestReferenceEmailAddressReadLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_EMAIL_ADDRESS_READ_STDIN") != "1" {
		t.Skip("no isolated Reference self email-address fixture supplied")
	}
	fixture := readReferencePasswordLoopbackFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal("cannot create isolated Reference signin browser")
	}
	browser := *fixture.client
	browser.Jar = jar
	signin, err := identitytest.IdentitytestLogin(t, ctx, identitytest.PasswordLoginRequest{
		Client: &browser, Origin: fixture.origin.String(), Identifier: fixture.identifier,
		Password: fixture.password, CallbackURL: fixture.origin.String() + "/reset",
	})
	if err != nil || signin == nil {
		t.Fatal("real Reference password signin did not return a response")
	}
	var signed referenceSigninProjection
	if readReferenceConsumerJSON(signin, &signed) != nil || signin.StatusCode != http.StatusOK || signin.TLS == nil || len(signin.TLS.VerifiedChains) == 0 ||
		!referenceConsumerSigninRequestMatches(signin.Request, referenceDriverPasswordSignin) || signin.Request.URL.Host != fixture.origin.Host ||
		!signed.SignedIn || signed.CommitOutcome != "committed" || signed.SessionID == "" || signed.CommandID == "" || signed.ChallengeRequired || signed.Error != "" {
		t.Fatal("real Reference password signin did not commit an ordinary session")
	}
	adopted, err := identitytest.NewSessionFixture(t, signin, fixture.policy)
	if err != nil {
		t.Fatal("cannot adopt original Reference password session")
	}
	cookies, err := identitytest.IdentitytestCookies(ctx, identitytest.IdentitytestCookiesRequest{Session: adopted})
	if err != nil {
		t.Fatal("cannot construct original Reference cookie jar")
	}
	browser.Jar = cookies.Jar
	original := cookies.Jar.OriginalCookies()
	if len(original) != 1 || original[0].Name != fixture.cookieName {
		t.Fatal("adopted Reference session did not retain its original ordinary cookie")
	}

	// Anchor the self projection to the principal authenticated by the original
	// session, not merely to matching IDs in two independent address responses.
	currentRequest, err := http.NewRequestWithContext(ctx, http.MethodGet, fixture.origin.String()+"/v1/session/get", nil)
	if err != nil {
		t.Fatal("cannot construct native current-session request")
	}
	currentResponse, err := browser.Do(currentRequest)
	if err != nil || currentResponse == nil {
		t.Fatal("original Reference session read did not return a response")
	}
	var current referenceSessionProjection
	if readReferenceConsumerJSON(currentResponse, &current) != nil || currentResponse.StatusCode != http.StatusOK || currentResponse.TLS == nil || len(currentResponse.TLS.VerifiedChains) == 0 ||
		currentResponse.Request == nil || currentResponse.Request.URL == nil || currentResponse.Request.URL.String() != currentRequest.URL.String() ||
		!current.Authenticated || current.Session == nil || current.Session.ID != signed.SessionID || current.Principal == nil || current.Principal.UserID == "" || current.Principal.TenantID == "" {
		t.Fatal("original Reference cookie did not authenticate its exact native session and principal")
	}

	// These are assertion-only projections of http/email.AddressView. They do
	// not introduce a production transport dependency or a second wire protocol.
	type addressView struct {
		IdentifierID        identity.IdentifierID `json:"identifierID"`
		UserID              identity.UserID       `json:"userID"`
		Canonical           string                `json:"canonical,omitempty"`
		Display             string                `json:"display,omitempty"`
		Primary             bool                  `json:"primary"`
		Verified            bool                  `json:"verified"`
		IdentifierVersion   uint64                `json:"identifierVersion"`
		VerificationVersion uint64                `json:"verificationVersion"`
	}
	read := func(response *http.Response, path string, target any, authenticated bool) {
		t.Helper()
		if response == nil || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Request == nil || response.Request.URL == nil ||
			response.Request.Method != http.MethodGet || response.Request.URL.String() != fixture.origin.String()+path || response.Request.ContentLength != 0 ||
			response.Request.Header.Get("Origin") != fixture.origin.String() {
			t.Fatal("real Reference email read did not retain its exact verified bodyless GET")
		}
		for _, header := range []string{"Authorization", "X-API-Key", "X-CSRF-Token", "Idempotency-Key", "Content-Type"} {
			if len(response.Request.Header.Values(header)) != 0 {
				t.Fatal("real Reference email read introduced alternate authority or mutation metadata")
			}
		}
		if authenticated {
			actual := response.Request.Cookies()
			if len(actual) != 1 || actual[0].Name != original[0].Name || actual[0].Value != original[0].Value {
				t.Fatal("real Reference email read changed original cookie custody")
			}
		} else if len(response.Request.Header.Values("Cookie")) != 0 {
			t.Fatal("anonymous Reference email read borrowed ambient browser custody")
		}
		for _, header := range []string{"Set-Cookie", "X-CSRF-Token", "Authorization", "Location"} {
			if len(response.Header.Values(header)) != 0 {
				t.Fatal("real Reference email read produced credentials, proof or a redirect")
			}
		}
		var payload json.RawMessage
		if readReferenceConsumerJSON(response, &payload) != nil {
			t.Fatal("real Reference email read did not preserve its bounded private JSON projection")
		}
		defer clear(payload)
		decoder := json.NewDecoder(bytes.NewReader(payload))
		decoder.DisallowUnknownFields()
		if decoder.Decode(target) != nil || decoder.Decode(new(any)) != io.EOF {
			t.Fatal("real Reference email read changed its native projection or disclosed extra fields")
		}
	}
	listRequest := identitytest.EmailAddressListRequest{Client: &browser, Origin: fixture.origin.String(), Session: &adopted, Limit: 1}
	listedResponse, err := identitytest.IdentitytestEmailAddressList(t, ctx, listRequest)
	if err != nil || listedResponse == nil {
		t.Fatal("real Reference self email-address list did not return a response")
	}
	var listed struct {
		Addresses  []addressView `json:"addresses"`
		NextCursor string        `json:"nextCursor,omitempty"`
	}
	read(listedResponse, "/v1/email/address-list?limit=1", &listed, true)
	if listedResponse.StatusCode != http.StatusOK || len(listed.Addresses) != 1 || listed.NextCursor != "" {
		t.Fatal("real Reference self list did not return its single bounded native address")
	}
	want := listed.Addresses[0]
	// Registration verification does not also designate a primary address.
	if _, err := identity.ParseIdentifierID(string(want.IdentifierID)); err != nil || want.UserID != current.Principal.UserID || want.Canonical != fixture.identifier || !want.Verified || want.Primary || want.IdentifierVersion != 2 || want.VerificationVersion != 2 {
		t.Fatal("real Reference self list changed its verified address ownership or original native history")
	}
	getResponse, err := identitytest.IdentitytestEmailAddressGet(t, ctx, identitytest.EmailAddressGetRequest{
		Client: &browser, Origin: fixture.origin.String(), Session: &adopted, AddressID: string(want.IdentifierID),
	})
	if err != nil || getResponse == nil {
		t.Fatal("real Reference self email-address get did not return a response")
	}
	var got struct {
		Address *addressView `json:"address"`
	}
	read(getResponse, "/v1/email/address-get?addressID="+url.QueryEscape(string(want.IdentifierID)), &got, true)
	if getResponse.StatusCode != http.StatusOK || got.Address == nil || *got.Address != want {
		t.Fatal("real Reference self get changed the exact native list view or its versions")
	}
	listRequest.Session = nil
	deniedResponse, err := identitytest.IdentitytestEmailAddressList(t, ctx, listRequest)
	if err != nil || deniedResponse == nil {
		t.Fatal("anonymous Reference email list did not return its native denial")
	}
	var denied struct {
		Error string `json:"error"`
	}
	read(deniedResponse, "/v1/email/address-list?limit=1", &denied, false)
	if deniedResponse.StatusCode != http.StatusForbidden || denied.Error != "denied" {
		t.Fatal("anonymous Reference email list did not deny without address metadata")
	}
	t.Log("identitytest self email addresses verified")
}
