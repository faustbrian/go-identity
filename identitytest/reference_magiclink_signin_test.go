package identitytest_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

// TestReferenceMagicLinkSigninLoopback receives only disposable native Reference
// inputs through its parent's private pipe. The parent owns the verified account,
// native delivery worker and private mailbox; this child has no store authority.
func TestReferenceMagicLinkSigninLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_MAGICLINK_STDIN") != "1" {
		t.Skip("no isolated Reference magic-link signin fixture supplied")
	}
	var fixture struct {
		Origin              string
		Certificate         string
		Recipient           string
		Mailbox             string
		CallbackURL         string
		DeliveryEndpointURL string
		CookieName          string
		ExpectedUserID      identity.UserID
		ExpectedTenantID    identity.TenantID
	}
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, 16385))
	defer clear(wire)
	if err != nil || len(wire) > 16384 || json.Unmarshal(wire, &fixture) != nil || fixture.Recipient == "" || fixture.Mailbox == "" || fixture.ExpectedUserID == "" || fixture.ExpectedTenantID == "" {
		t.Fatal("invalid isolated Reference magic-link fixture input")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid Reference loopback trust")
	}
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: fixture.CookieName, SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal("invalid original Reference session cookie policy")
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost: 2, MaxIdleConns: 2,
		TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal("cannot create isolated Reference magic-link browser")
	}
	client := &http.Client{Transport: transport, Jar: jar, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	capture, err := identitytest.NewVerificationMailCapture(t, fixture.Mailbox)
	if err != nil {
		t.Fatal("cannot open isolated Reference delivery capture")
	}
	requestID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal("cannot generate native magic-link request command")
	}
	consumeID, err := identity.NewCommandID()
	if err != nil || consumeID == requestID {
		t.Fatal("cannot generate distinct native magic-link consume command")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	response, err := identitytest.IdentitytestMagicLinkLogin(t, ctx, identitytest.MagicLinkLoginRequest{
		Client: client, Origin: origin.String(), Recipient: fixture.Recipient,
		CallbackURL: fixture.CallbackURL, DeliveryEndpointURL: fixture.DeliveryEndpointURL,
		RequestKey: "identitytest-magic-link-" + string(requestID), RequestCommandID: requestID,
		ConsumeCommandID: consumeID, Capture: capture,
	})
	if err != nil || response == nil {
		t.Fatal("real Reference magic-link signin did not return a response:", err)
	}
	defer response.Body.Close()
	var signed referenceSigninProjection
	if readReferenceConsumerJSON(response, &signed) != nil || response.StatusCode != http.StatusOK || response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 ||
		response.Request == nil || response.Request.URL == nil || response.Request.Method != http.MethodPost || response.Request.URL.String() != origin.String()+"/v1/magic-link/consume" || response.Request.Header.Get("Origin") != origin.String() ||
		!signed.SignedIn || signed.CommitOutcome != "committed" || signed.CommandID != consumeID || signed.SessionID == "" || signed.ChallengeRequired || signed.Error != "" || response.Header.Get("X-MFA-Token") != "" || response.Header.Get("X-CSRF-Token") == "" {
		t.Fatal("real Reference magic-link signin did not commit the exact ordinary session")
	}
	adopted, err := identitytest.NewSessionFixture(t, response, policy)
	if err != nil {
		t.Fatal("cannot adopt original strict Reference magic-link session cookie")
	}
	cookies, err := identitytest.IdentitytestCookies(ctx, identitytest.IdentitytestCookiesRequest{Session: adopted})
	if err != nil {
		t.Fatal("cannot isolate original Reference magic-link session cookie")
	}
	client.Jar = cookies.Jar
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.String()+"/v1/session/get", nil)
	if err != nil {
		t.Fatal("cannot construct native current-session request")
	}
	currentResponse, err := client.Do(request)
	if err != nil || currentResponse == nil {
		t.Fatal("real Reference magic-link session read failed")
	}
	var current referenceSessionProjection
	if readReferenceConsumerJSON(currentResponse, &current) != nil || currentResponse.StatusCode != http.StatusOK || currentResponse.TLS == nil || !currentResponse.TLS.HandshakeComplete || len(currentResponse.TLS.VerifiedChains) == 0 ||
		currentResponse.Request == nil || currentResponse.Request.URL == nil || currentResponse.Request.Method != http.MethodGet || currentResponse.Request.URL.String() != request.URL.String() || len(currentResponse.Header.Values("Set-Cookie")) != 0 ||
		!current.Authenticated || current.Principal == nil || current.Principal.TenantID != fixture.ExpectedTenantID || current.Principal.UserID != fixture.ExpectedUserID || current.Session == nil || current.Session.ID != signed.SessionID {
		t.Fatal("real Reference did not authenticate the exact issued magic-link session and expected principal")
	}
	t.Log("identitytest magic-link signin verified")
}
